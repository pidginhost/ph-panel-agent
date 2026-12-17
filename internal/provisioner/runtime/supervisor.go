package runtime

import (
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"regexp"
	"sync"
	"time"
)

// backoff implements simple exponential backoff with a cap.
type backoff struct {
	initial time.Duration
	max     time.Duration
	current time.Duration
}

func newBackoff(initial, max time.Duration) *backoff {
	return &backoff{initial: initial, max: max, current: initial}
}

func (b *backoff) Next() time.Duration {
	d := b.current
	b.current *= 2
	if b.current > b.max {
		b.current = b.max
	}
	return d
}

func (b *backoff) Reset() { b.current = b.initial }

const defaultMaxFailures = 5

// Supervisor monitors a child process and restarts it on crash with backoff.
type Supervisor struct {
	launcher    Launcher
	onDegraded  func() // called when the supervisor gives up; may be nil
	tenantID    string
	username    string
	runtimeName string
	runtimeVer  string
	req         LaunchRequest
	maxFailures int

	mu         sync.Mutex
	proc       Process
	generation uint64 // successful launches, including crash restarts
	failures   int
	stopCh     chan struct{}
	stopped    bool
	backoff    *backoff
	stopOnce   sync.Once
	stopMu     sync.Mutex
	killed     bool
	// shutdownErr records cleanup failure for a process returned after Stop
	// had already observed no current process. Stop itself cannot report that
	// asynchronous error, so lifecycle callers retrieve it through WaitStopped.
	shutdownErr error
	lateProc    Process

	startedOnce sync.Once
	startedCh   chan struct{}
	doneOnce    sync.Once
	doneCh      chan struct{}

	// orphanPatterns overrides the default username-derived pkill
	// patterns. Pool supervisors set pool-scoped patterns so reaping
	// one pool's orphans can never kill a sibling pool's processes.
	orphanPatterns []string
}

// NewSupervisor creates a Supervisor that watches a child process.
// onDegraded runs once if the supervisor gives up after maxFailures
// consecutive failures; nil disables the report.
func NewSupervisor(
	launcher Launcher,
	onDegraded func(),
	tenantID, username, runtimeName, runtimeVer string,
	req LaunchRequest,
) *Supervisor {
	return &Supervisor{
		launcher:    launcher,
		onDegraded:  onDegraded,
		tenantID:    tenantID,
		username:    username,
		runtimeName: runtimeName,
		runtimeVer:  runtimeVer,
		req:         req,
		maxFailures: defaultMaxFailures,
		stopCh:      make(chan struct{}),
		backoff:     newBackoff(1*time.Second, 60*time.Second),
		startedCh:   make(chan struct{}),
		doneCh:      make(chan struct{}),
	}
}

// Start begins the supervision loop. Blocks until stopped or max failures reached.
func (s *Supervisor) Start(ctx context.Context) error {
	defer s.signalDone()
	// Release any Started() waiter on every return path, including the
	// paths that give up before a process is ever launched, so a caller
	// blocked on Started() (the Provision health check) is never stuck.
	defer s.signalStarted()

	// Reap any orphan tenant runtime that survived a previous agent
	// process exit. Without this an agent restart leaves the old
	// php-fpm master holding the unix socket, and every subsequent
	// supervisor spawn fails with exit 78 ("FPM initialization
	// failed: bind") until the supervisor's max-failures cap fires
	// and gives up. The kill is best-effort — if there is no orphan
	// (the common case) pkill exits non-zero and we ignore it.
	s.killOrphans()

	for {
		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()

		proc, err := s.launcher.Start(ctx, s.req)
		if err != nil {
			s.mu.Lock()
			s.failures++
			failures := s.failures
			s.mu.Unlock()

			slog.Error("failed to start process",
				"tenant", s.username,
				"runtime", s.runtimeName,
				"error", err,
				"failures", failures,
			)

			if failures >= s.maxFailures {
				s.reportDegraded()
				return fmt.Errorf("max failures (%d) reached for %s", s.maxFailures, s.username)
			}

			delay := s.backoff.Next()
			select {
			case <-time.After(delay):
				continue
			case <-s.stopCh:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			// Stop fired while launcher.Start was in flight, so Stop saw
			// a nil proc and could not kill it. Kill the process we just
			// created here and wait for it so it is not left running or
			// unreaped.
			err := s.killAndReapStartedAfterStop(proc)
			if err != nil {
				s.mu.Lock()
				s.shutdownErr = err
				s.lateProc = proc
				s.mu.Unlock()
			}
			return err
		}
		s.proc = proc
		s.generation++
		s.mu.Unlock()

		// A process is up; release any Started() waiter so the caller's
		// socket health check races socket readiness, not launch latency.
		s.signalStarted()

		slog.Info("process started", "tenant", s.username, "pid", proc.PID())
		launchedAt := time.Now()

		// Wait for process exit.
		waitErr := proc.Wait()

		s.mu.Lock()
		s.proc = nil

		if s.stopped {
			s.mu.Unlock()
			return nil
		}

		// A run that outlasted the longest restart delay is not part of a
		// crash loop, so its exit starts a new failure sequence. Without
		// this, crashes days apart add up to the failure cap.
		if time.Since(launchedAt) >= s.backoff.max {
			s.failures = 0
			s.backoff.Reset()
		}
		s.failures++
		failures := s.failures
		s.mu.Unlock()

		slog.Warn("process exited",
			"tenant", s.username,
			"error", waitErr,
			"failures", failures,
		)

		if failures >= s.maxFailures {
			s.reportDegraded()
			return fmt.Errorf("max failures (%d) reached for %s", s.maxFailures, s.username)
		}

		delay := s.backoff.Next()
		select {
		case <-time.After(delay):
		case <-s.stopCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// killOrphans terminates any process whose command line references
// the tenant's runtime config or pool name. Targets the per-tenant
// pool conf path (rendered under /etc/phpanel/runtime/<tenant>/) so
// host-level php-fpm services running their own /etc/php/8.x/fpm/
// pools are NOT swept up — only the agent-managed per-tenant pool is
// killed. Used at supervisor startup to guarantee no stale process
// is holding the unix socket the new launcher is about to bind.
func (s *Supervisor) killOrphans() {
	if s.username == "" {
		return
	}
	patterns := s.orphanPatterns
	if len(patterns) == 0 {
		patterns = orphanKillPatterns(s.username)
	}
	for _, pattern := range patterns {
		cmd := exec.Command("pkill", "-9", "-f", pattern) // #nosec G204 -- pattern is derived from the tenant username, agent-internal
		if out, err := cmd.CombinedOutput(); err != nil {
			// pkill exits 1 when no processes match — the common case.
			// Anything else worth a debug log.
			slog.Debug("supervisor: orphan reap returned non-zero",
				"tenant", s.username, "pattern", pattern, "error", err,
				"output", string(out))
		}
	}
}

func orphanKillPatterns(username string) []string {
	quoted := regexp.QuoteMeta(username)
	return []string{
		// Master process: "php-fpm: master process (.../<tenant>.conf)".
		fmt.Sprintf("/%s\\.conf", quoted),
		// Workers can outlive the master during agent restarts; they no
		// longer carry the config path but still hold the tenant socket.
		fmt.Sprintf("php-fpm: pool %s($|[[:space:]])", quoted),
	}
}

// Stop kills the current process and stops the supervision loop.
func (s *Supervisor) Stop() error {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopped = true
		close(s.stopCh)
		s.mu.Unlock()
	})

	// Serialize kill attempts, but retry a previous failure. A transient
	// signal error must not become permanent through sync.Once: lifecycle
	// reconciliation relies on a later Stop call being able to converge.
	s.stopMu.Lock()
	defer s.stopMu.Unlock()
	s.mu.Lock()
	proc := s.proc
	killed := s.killed
	lateProc := s.lateProc
	s.mu.Unlock()
	if lateProc != nil {
		if err := lateProc.Kill(); err != nil {
			s.mu.Lock()
			s.shutdownErr = fmt.Errorf("retry kill process started after supervisor stop for %s: %w", s.username, err)
			s.mu.Unlock()
			return err
		}
		if err := lateProc.Wait(); err != nil {
			slog.Debug("late process reaped after supervisor stop", "tenant", s.username, "pid", lateProc.PID(), "error", err)
		}
		s.mu.Lock()
		s.lateProc = nil
		s.shutdownErr = nil
		s.mu.Unlock()
		return nil
	}
	if proc == nil || killed {
		return nil
	}
	if err := proc.Kill(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.proc == proc {
		s.killed = true
	}
	s.mu.Unlock()
	return nil
}

func (s *Supervisor) killAndReapStartedAfterStop(proc Process) error {
	if err := proc.Kill(); err != nil {
		return fmt.Errorf("kill process started after supervisor stop for %s: %w", s.username, err)
	}
	if err := proc.Wait(); err != nil {
		slog.Debug("process reaped after supervisor stop", "tenant", s.username, "pid", proc.PID(), "error", err)
	}
	return nil
}

// Started returns a channel that is closed once the supervisor has
// launched its first process, or has returned without launching one.
// Provision waits on it before the socket health check so the readiness
// timeout measures socket startup rather than the supervisor's orphan
// reap and launch latency.
func (s *Supervisor) Started() <-chan struct{} { return s.startedCh }

func (s *Supervisor) signalStarted() {
	s.startedOnce.Do(func() { close(s.startedCh) })
}

// Done returns a channel closed after the supervision loop has exited and
// any cleanup attempt for an in-flight launch has completed. WaitStopped
// reports when that asynchronous cleanup could not kill the process.
func (s *Supervisor) Done() <-chan struct{} { return s.doneCh }

// WaitStopped waits for the supervision loop and asynchronous launch cleanup
// to finish, then returns any cleanup error that Stop could not observe.
func (s *Supervisor) WaitStopped() error {
	<-s.doneCh
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shutdownErr
}

func (s *Supervisor) signalDone() {
	s.doneOnce.Do(func() { close(s.doneCh) })
}

// SetOrphanPatterns replaces the default username-derived orphan-reap
// patterns. Must be called before Start.
func (s *Supervisor) SetOrphanPatterns(patterns []string) {
	s.orphanPatterns = patterns
}

// Request returns the LaunchRequest this supervisor (re)launches. The
// provisioner compares it against a freshly rendered request to decide
// whether a running pool may be left alone.
func (s *Supervisor) Request() LaunchRequest { return s.req }

// IsRunning returns whether a child process is currently alive.
func (s *Supervisor) IsRunning() bool {
	return s.runningGeneration() != 0
}

// runningGeneration identifies the current child, or zero during backoff
// and after exit. PIDs can be reused and the failure count can reset.
func (s *Supervisor) runningGeneration() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.proc == nil {
		return 0
	}
	return s.generation
}

// IsStopped reports whether Stop has disabled the supervision loop. A
// process may remain momentarily running after a failed kill, but that
// supervisor is no longer healthy enough to satisfy a reconcile skip guard.
func (s *Supervisor) IsStopped() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopped
}

// Failures returns the consecutive failure count.
func (s *Supervisor) Failures() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures
}

// reportDegraded tells the owner the supervisor gave up. A supervisor
// that Stop disabled while its last attempt failed is being replaced on
// purpose and reports nothing. It runs without s.mu held: the owner's
// callback may inspect other supervisors.
func (s *Supervisor) reportDegraded() {
	s.mu.Lock()
	stopped := s.stopped
	s.mu.Unlock()
	if stopped {
		return
	}
	slog.Error("runtime supervisor gave up",
		"tenant_id", s.tenantID,
		"tenant", s.username,
		"runtime", s.runtimeName,
		"version", s.runtimeVer,
		"failures", s.maxFailures,
	)
	if s.onDegraded != nil {
		s.onDegraded()
	}
}
