package runtime_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

// blockingLauncher blocks inside Start until release is closed, so a
// test can drive the Stop-during-Start window deterministically. It
// signals enteredOnce as soon as Start is called.
type blockingLauncher struct {
	enteredOnce sync.Once
	entered     chan struct{}
	release     chan struct{}

	mu     sync.Mutex
	proc   *trackingProcess
	starts int
}

func newBlockingLauncher() *blockingLauncher {
	return &blockingLauncher{entered: make(chan struct{}), release: make(chan struct{})}
}

func (l *blockingLauncher) Sandboxed() bool { return false }

func (l *blockingLauncher) Start(_ context.Context, _ runtime.LaunchRequest) (runtime.Process, error) {
	l.enteredOnce.Do(func() { close(l.entered) })
	l.mu.Lock()
	l.starts++
	l.mu.Unlock()
	<-l.release
	p := newTrackingProcess(1234)
	l.mu.Lock()
	l.proc = p
	l.mu.Unlock()
	return p, nil
}

func (l *blockingLauncher) Starts() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.starts
}

func (l *blockingLauncher) Process() *trackingProcess {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.proc
}

type trackingProcess struct {
	pid    int
	waitCh chan error

	mu     sync.Mutex
	killed bool
	waited bool
}

type retryKillProcess struct {
	*trackingProcess
	killCalls int
}

func (p *retryKillProcess) Kill() error {
	p.mu.Lock()
	p.killCalls++
	call := p.killCalls
	p.mu.Unlock()
	if call == 1 {
		return fmt.Errorf("temporary kill failure")
	}
	return p.trackingProcess.Kill()
}

func (p *retryKillProcess) KillCalls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killCalls
}

type fixedProcessLauncher struct {
	proc runtime.Process
}

func (l *fixedProcessLauncher) Sandboxed() bool { return false }
func (l *fixedProcessLauncher) Start(context.Context, runtime.LaunchRequest) (runtime.Process, error) {
	return l.proc, nil
}

type blockingFixedProcessLauncher struct {
	entered chan struct{}
	release chan struct{}
	proc    runtime.Process
}

func (l *blockingFixedProcessLauncher) Sandboxed() bool { return false }
func (l *blockingFixedProcessLauncher) Start(context.Context, runtime.LaunchRequest) (runtime.Process, error) {
	close(l.entered)
	<-l.release
	return l.proc, nil
}

type permanentKillErrorProcess struct {
	*trackingProcess
}

func (p *permanentKillErrorProcess) Kill() error { return fmt.Errorf("cannot kill process") }

func newTrackingProcess(pid int) *trackingProcess {
	return &trackingProcess{pid: pid, waitCh: make(chan error, 1)}
}

func (p *trackingProcess) PID() int { return p.pid }

func (p *trackingProcess) Wait() error {
	err := <-p.waitCh
	p.mu.Lock()
	p.waited = true
	p.mu.Unlock()
	return err
}

func (p *trackingProcess) Kill() error {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	select {
	case p.waitCh <- fmt.Errorf("killed"):
	default:
	}
	return nil
}

func (p *trackingProcess) Killed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killed
}

func (p *trackingProcess) Waited() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waited
}

func TestSupervisorRestartsOnCrash(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	sv := runtime.NewSupervisor(launcher, nil, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- sv.Start(ctx) }()

	// Wait for first launch.
	require.Eventually(t, func() bool { return launcher.Launches() == 1 && sv.IsRunning() },
		5*time.Second, 10*time.Millisecond)

	// Simulate crash.
	launcher.LastProcess().SimulateExit(fmt.Errorf("crashed"))

	// Wait for restart (backoff starts at 1s).
	require.Eventually(t, func() bool { return launcher.Launches() == 2 }, 5*time.Second, 20*time.Millisecond)

	require.NoError(t, sv.Stop())
	require.NoError(t, <-done)
}

func TestSupervisorStopsAfterMaxFailures(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	// Make launcher always fail.
	launcher.SetNextError(fmt.Errorf("cannot start"))

	var degraded atomic.Int32
	sv := runtime.NewSupervisor(launcher, func() { degraded.Add(1) }, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})

	err := sv.Start(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "max failures")
	assert.Equal(t, 5, sv.Failures())

	// The owner is told exactly once that the supervisor gave up.
	assert.Equal(t, int32(1), degraded.Load())
}

// failingLauncher refuses every start. Its blockAt-th attempt waits for
// release first, so a test can stop the supervisor while that attempt is
// in flight.
type failingLauncher struct {
	blockAt int
	entered chan struct{}
	release chan struct{}

	mu       sync.Mutex
	attempts int
}

func (l *failingLauncher) Sandboxed() bool { return false }

func (l *failingLauncher) Start(_ context.Context, _ runtime.LaunchRequest) (runtime.Process, error) {
	l.mu.Lock()
	l.attempts++
	attempt := l.attempts
	l.mu.Unlock()
	if attempt == l.blockAt {
		close(l.entered)
		<-l.release
	}
	return nil, fmt.Errorf("cannot start")
}

// A supervisor stopped while its last attempt was failing is being
// replaced on purpose. Reporting it degraded would report a runtime the
// provisioner is already restarting.
func TestSupervisorStoppedDuringLastAttemptReportsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		launcher := &failingLauncher{blockAt: 5, entered: make(chan struct{}), release: make(chan struct{})}
		var degraded atomic.Int32
		// Empty username skips host orphan reaping.
		sv := runtime.NewSupervisor(launcher, func() { degraded.Add(1) }, "t1", "", "php", "8.3", runtime.LaunchRequest{})
		done := make(chan error, 1)
		go func() { done <- sv.Start(context.Background()) }()

		<-launcher.entered
		require.NoError(t, sv.Stop())
		close(launcher.release)

		require.ErrorContains(t, <-done, "max failures")
		assert.Zero(t, degraded.Load())
	})
}

func TestSupervisorFailureSequences(t *testing.T) {
	type attempt struct {
		uptime       time.Duration
		startError   bool
		wantFailures int
		wantDelay    time.Duration // zero means the supervisor must give up
	}
	for _, tc := range []struct {
		name     string
		attempts []attempt
	}{
		{
			name: "immediate crashes reach the failure cap",
			attempts: []attempt{
				{wantFailures: 1, wantDelay: time.Second},
				{wantFailures: 2, wantDelay: 2 * time.Second},
				{wantFailures: 3, wantDelay: 4 * time.Second},
				{wantFailures: 4, wantDelay: 8 * time.Second},
				{wantFailures: 5},
			},
		},
		{
			name: "runs just below the backoff cap remain a crash loop",
			attempts: []attempt{
				{uptime: time.Minute - time.Nanosecond, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Minute - time.Nanosecond, wantFailures: 2, wantDelay: 2 * time.Second},
				{uptime: time.Minute - time.Nanosecond, wantFailures: 3, wantDelay: 4 * time.Second},
				{uptime: time.Minute - time.Nanosecond, wantFailures: 4, wantDelay: 8 * time.Second},
				{uptime: time.Minute - time.Nanosecond, wantFailures: 5},
			},
		},
		{
			name: "run at the backoff cap resets count and delay",
			attempts: []attempt{
				{wantFailures: 1, wantDelay: time.Second},
				{wantFailures: 2, wantDelay: 2 * time.Second},
				{wantFailures: 3, wantDelay: 4 * time.Second},
				{wantFailures: 4, wantDelay: 8 * time.Second},
				{uptime: time.Minute, wantFailures: 1, wantDelay: time.Second},
				{wantFailures: 2, wantDelay: 2 * time.Second},
				{wantFailures: 3, wantDelay: 4 * time.Second},
				{wantFailures: 4, wantDelay: 8 * time.Second},
				{wantFailures: 5},
			},
		},
		{
			name: "stable runs repeatedly reset mixed failure sequences",
			attempts: []attempt{
				{startError: true, wantFailures: 1, wantDelay: time.Second},
				{startError: true, wantFailures: 2, wantDelay: 2 * time.Second},
				{uptime: time.Minute + time.Nanosecond, wantFailures: 1, wantDelay: time.Second},
				{startError: true, wantFailures: 2, wantDelay: 2 * time.Second},
				{startError: true, wantFailures: 3, wantDelay: 4 * time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
				{uptime: time.Hour, wantFailures: 1, wantDelay: time.Second},
			},
		},
		{
			name: "short runs do not forgive startup errors",
			attempts: []attempt{
				{startError: true, wantFailures: 1, wantDelay: time.Second},
				{startError: true, wantFailures: 2, wantDelay: 2 * time.Second},
				{uptime: time.Minute - time.Nanosecond, wantFailures: 3, wantDelay: 4 * time.Second},
				{startError: true, wantFailures: 4, wantDelay: 8 * time.Second},
				{startError: true, wantFailures: 5},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var degraded atomic.Int32
			synctest.Test(t, func(t *testing.T) {
				launcher := runtime.NewFakeLauncher()
				// Empty username skips host orphan reaping. All process exits and
				// restart timers stay inside the deterministic clock's bubble.
				sv := runtime.NewSupervisor(launcher, func() { degraded.Add(1) }, "t1", "", "php", "8.3", runtime.LaunchRequest{})
				setStartError := func(fail bool) {
					launcher.ClearError()
					if fail {
						launcher.SetNextError(fmt.Errorf("cannot start"))
					}
				}
				setStartError(tc.attempts[0].startError)
				done := make(chan error, 1)
				go func() { done <- sv.Start(context.Background()) }()
				defer func() {
					require.NoError(t, sv.Stop())
					synctest.Wait()
				}()
				synctest.Wait()

				for i, step := range tc.attempts {
					require.Equal(t, i+1, launcher.Launches())
					if !step.startError {
						require.True(t, sv.IsRunning())
						time.Sleep(step.uptime)
						launcher.LastProcess().SimulateExit(fmt.Errorf("crashed"))
						synctest.Wait()
					}
					assert.Equal(t, step.wantFailures, sv.Failures(), "attempt %d", i+1)
					assert.False(t, sv.IsRunning())
					if step.wantDelay == 0 {
						select {
						case err := <-done:
							require.ErrorContains(t, err, "max failures")
						default:
							t.Fatal("supervisor did not give up at the failure cap")
						}
						assert.Equal(t, int32(1), degraded.Load())
						return
					}
					assert.Zero(t, degraded.Load(), "a recovered runtime must not be reported degraded")
					if i+1 < len(tc.attempts) {
						setStartError(tc.attempts[i+1].startError)
					}
					// Assert both sides of the timer boundary: restarting too
					// early or failing to reset an accumulated delay must fail.
					time.Sleep(step.wantDelay - time.Nanosecond)
					synctest.Wait()
					require.Equal(t, i+1, launcher.Launches(), "restart was too early")
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					require.Equal(t, i+2, launcher.Launches(), "restart missed its deadline")
				}
				require.True(t, sv.IsRunning())
				require.NoError(t, sv.Stop())
				synctest.Wait()
				require.NoError(t, <-done)
			})
		})
	}
}

func TestSupervisorStartedSignalsAfterLaunch(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	sv := runtime.NewSupervisor(launcher, nil, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})

	done := make(chan error, 1)
	go func() { done <- sv.Start(context.Background()) }()

	select {
	case <-sv.Started():
	case <-time.After(3 * time.Second):
		t.Fatal("Started() was not signaled after launch")
	}
	assert.True(t, sv.IsRunning())

	require.NoError(t, sv.Stop())
	require.NoError(t, <-done)
}

func TestSupervisorStartedSignalsWhenStoppedBeforeLaunch(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	sv := runtime.NewSupervisor(launcher, nil, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})

	// Stop before the supervisor ever launches: Started() must still
	// fire (via the give-up path) so a waiter never blocks forever.
	require.NoError(t, sv.Stop())

	done := make(chan error, 1)
	go func() { done <- sv.Start(context.Background()) }()

	select {
	case <-sv.Started():
	case <-time.After(3 * time.Second):
		t.Fatal("Started() was not signaled when stopped before launch")
	}
	require.NoError(t, <-done)
	assert.Equal(t, 0, launcher.Launches())
}

func TestSupervisorStopDuringStartKillsAndWaitsStartedProcess(t *testing.T) {
	launcher := newBlockingLauncher()
	sv := runtime.NewSupervisor(launcher, nil, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})

	done := make(chan error, 1)
	go func() { done <- sv.Start(context.Background()) }()

	// Wait until the launcher's Start is in flight, then Stop while it
	// is blocked. The supervisor must kill the process the launcher is
	// about to return rather than leaking it unsupervised.
	<-launcher.entered
	require.NoError(t, sv.Stop())
	select {
	case <-sv.Done():
		t.Fatal("supervisor reported done before the in-flight process was cleaned up")
	default:
	}
	close(launcher.release)

	select {
	case <-sv.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("supervisor did not return after Stop during Start")
	}
	require.NoError(t, <-done)

	require.Eventually(t, func() bool {
		p := launcher.Process()
		return p != nil && p.Killed() && p.Waited()
	}, time.Second, 10*time.Millisecond, "process started during Stop must be killed and reaped")
	assert.False(t, sv.IsRunning())
}

func TestSupervisorWaitStoppedSurfacesInflightProcessKillFailure(t *testing.T) {
	proc := &permanentKillErrorProcess{trackingProcess: newTrackingProcess(1234)}
	launcher := &blockingFixedProcessLauncher{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		proc:    proc,
	}
	sv := runtime.NewSupervisor(launcher, nil, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})
	done := make(chan error, 1)
	go func() { done <- sv.Start(context.Background()) }()

	<-launcher.entered
	require.NoError(t, sv.Stop(), "Stop cannot see a process that Start has not returned yet")
	close(launcher.release)
	require.ErrorContains(t, sv.WaitStopped(), "cannot kill process")
	require.ErrorContains(t, <-done, "cannot kill process")
}

func TestSupervisorStopRetriesInflightProcessCleanupFailure(t *testing.T) {
	proc := &retryKillProcess{trackingProcess: newTrackingProcess(1234)}
	launcher := &blockingFixedProcessLauncher{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		proc:    proc,
	}
	sv := runtime.NewSupervisor(launcher, nil, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})
	done := make(chan error, 1)
	go func() { done <- sv.Start(context.Background()) }()

	<-launcher.entered
	require.NoError(t, sv.Stop())
	close(launcher.release)
	require.ErrorContains(t, sv.WaitStopped(), "temporary kill failure")
	require.ErrorContains(t, <-done, "temporary kill failure")

	require.NoError(t, sv.Stop(), "the next lifecycle pass must retry late process cleanup")
	require.NoError(t, sv.WaitStopped())
	assert.Equal(t, 2, proc.KillCalls())
	assert.True(t, proc.Waited())
}

func TestSupervisorStopIsIdempotentBeforeStart(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	sv := runtime.NewSupervisor(launcher, nil, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})

	require.NoError(t, sv.Stop())
	require.NoError(t, sv.Stop())

	done := make(chan error, 1)
	go func() { done <- sv.Start(context.Background()) }()

	select {
	case <-sv.Started():
	case <-time.After(3 * time.Second):
		t.Fatal("Started() was not signaled after repeated Stop")
	}

	require.NoError(t, <-done)
	assert.Equal(t, 0, launcher.Launches())
}

func TestSupervisorStopRetriesFailedProcessKill(t *testing.T) {
	proc := &retryKillProcess{trackingProcess: newTrackingProcess(1234)}
	sv := runtime.NewSupervisor(&fixedProcessLauncher{proc: proc}, nil, "t1", "alice", "php", "8.3", runtime.LaunchRequest{
		Command: []string{"/usr/sbin/php-fpm8.3"},
	})
	done := make(chan error, 1)
	go func() { done <- sv.Start(context.Background()) }()

	select {
	case <-sv.Started():
	case <-time.After(time.Second):
		t.Fatal("supervisor did not start process")
	}
	require.ErrorContains(t, sv.Stop(), "temporary kill failure")
	require.NoError(t, sv.Stop(), "a later reconcile must retry a transient kill failure")
	assert.Equal(t, 2, proc.KillCalls())

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("supervisor did not exit after retrying the kill")
	}
}

func TestSupervisorStopKillsProcess(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	sv := runtime.NewSupervisor(launcher, nil, "t1", "bob", "node", "22", runtime.LaunchRequest{
		Command: []string{"/usr/bin/node"},
	})

	ctx := context.Background()
	done := make(chan error, 1)
	go func() { done <- sv.Start(ctx) }()

	select {
	case <-sv.Started():
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor did not start process")
	}
	assert.True(t, sv.IsRunning())

	require.NoError(t, sv.Stop())
	require.NoError(t, <-done)

	assert.False(t, sv.IsRunning())
}
