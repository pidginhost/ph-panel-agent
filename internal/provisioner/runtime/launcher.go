package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// Process represents a running child process.
type Process interface {
	PID() int
	Wait() error
	Kill() error
}

// LaunchRequest describes what to launch.
type LaunchRequest struct {
	Command []string // [binary, arg1, arg2, ...]
	// Env is the runtime env of a direct launch. Only the direct launcher
	// accepts it: for nsjail the launched process is root nsjail, so runtime
	// env travels in the jail config instead.
	Env []string // KEY=VALUE pairs
	Dir string   // working directory
	// CgroupDir is the tenant cgroup directory. On Linux the child is created
	// inside it atomically with clone3(CLONE_INTO_CGROUP), before it can exec
	// or fork descendants.
	CgroupDir string
	// Tenant is the account the direct launcher runs the runtime as when
	// the agent is root. The nsjail launcher leaves it nil: the jail config
	// maps the tenant's ids and the launched process is nsjail itself.
	Tenant *tenantcmd.Credential
	// ExtraFiles are inherited by the launched process from fd 3 on. The
	// pool's listening socket, opened by the agent, travels here; the
	// caller keeps ownership and closes it when the pool is torn down.
	ExtraFiles []*os.File
	// Output sends the runtime's stdout and stderr to the tenant's runtime
	// log. Nil leaves them with the agent: php-fpm opens its own log.
	Output *RuntimeOutput
}

// Launcher starts processes.
type Launcher interface {
	Start(ctx context.Context, req LaunchRequest) (Process, error)

	// Sandboxed reports whether the launcher wraps the runtime in
	// an isolation layer (nsjail). When true, the manager builds
	// LaunchRequest.Command with the nsjail config path as the
	// first element and the binary + args after; when false, the
	// launcher expects [binary, args...] directly. Without this
	// the macOS dev path used `IsDarwin()` and the Linux-without-
	// nsjail fallback would feed nsjail-shaped commands to
	// DirectLauncher and try to exec the .cfg file (caught
	// during the first live smoke test).
	Sandboxed() bool
}

// --- DirectLauncher (macOS / dev fallback) ---

// DirectLauncher starts processes directly via exec, with no jail. The
// launched binary is the tenant's runtime, running tenant code, so a root
// agent starts it as the tenant (req.Tenant, which must clear the tenant id
// floor) and refuses the launch without one. An unprivileged agent has
// nothing to drop and no right to assume the tenant, so it runs the runtime
// as itself: that is the developer box.
type DirectLauncher struct {
	// euid reports the agent's effective uid; nil means os.Geteuid. Tests
	// set it to exercise the root decision without being root.
	euid func() int
}

// NewDirectLauncher returns a DirectLauncher.
func NewDirectLauncher() *DirectLauncher { return &DirectLauncher{} }

// Sandboxed returns false: DirectLauncher provides no namespace, seccomp or
// mount isolation, only the uid drop.
func (l *DirectLauncher) Sandboxed() bool { return false }

type directProcess struct {
	cmd *exec.Cmd
}

// Start launches a process directly.
func (l *DirectLauncher) Start(ctx context.Context, req LaunchRequest) (Process, error) {
	if len(req.Command) == 0 {
		return nil, fmt.Errorf("empty command")
	}
	euid := os.Geteuid
	if l.euid != nil {
		euid = l.euid
	}
	cred, err := tenantcmd.ProcessCredential(req.Tenant, euid())
	if err != nil {
		return nil, fmt.Errorf("direct launch: %w", err)
	}
	cmd := exec.CommandContext(ctx, req.Command[0], req.Command[1:]...) // #nosec G204 -- command is assembled by the runtime provisioner from registered runtime definitions, not user input
	if cred != nil {
		// The process is the tenant's, not the agent's. Like a jailed
		// runtime it gets the runtime env and nothing else: the agent's own
		// environment can carry its secrets. Its uid, gid and chdir apply
		// before exec and supplementary groups are cleared, so every file it
		// opens, error_log included, is opened as the tenant.
		cmd.Env = make([]string, 0, len(req.Env))
		cmd.Env = append(cmd.Env, req.Env...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	} else {
		cmd.Env = append(os.Environ(), req.Env...)
	}
	cmd.Dir = req.Dir
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = req.ExtraFiles
	if req.Output != nil {
		log, err := req.Output.open()
		if err != nil {
			return nil, fmt.Errorf("open runtime output: %w", err)
		}
		defer func() { _ = log.Close() }()
		cmd.Stdout, cmd.Stderr = log, log
	}
	closeCgroup, err := configureProcessCgroup(cmd, req.CgroupDir)
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(fmt.Errorf("start: %w", err), closeCgroup())
	}
	if err := closeCgroup(); err != nil {
		slog.Warn("close cgroup directory after process start", "cgroup", req.CgroupDir, "error", err)
	}
	return &directProcess{cmd: cmd}, nil
}

func (p *directProcess) PID() int    { return p.cmd.Process.Pid }
func (p *directProcess) Wait() error { return p.cmd.Wait() }
func (p *directProcess) Kill() error { return p.cmd.Process.Kill() }

// --- NsjailLauncher (Linux production) ---

// NsjailLauncher starts processes inside an nsjail sandbox.
type NsjailLauncher struct {
	nsjailBinary string
}

// NewNsjailLauncher returns an NsjailLauncher using the default nsjail binary.
func NewNsjailLauncher() *NsjailLauncher {
	return &NsjailLauncher{nsjailBinary: "nsjail"}
}

// Sandboxed returns true — NsjailLauncher wraps every spawn in
// nsjail's namespace + seccomp + cgroup confinement.
func (l *NsjailLauncher) Sandboxed() bool { return true }

// Start launches a process inside nsjail.
// req.Command[0] must be the nsjail config path; req.Command[1:] is the actual command.
func (l *NsjailLauncher) Start(ctx context.Context, req LaunchRequest) (Process, error) {
	if len(req.Command) < 2 {
		return nil, fmt.Errorf("nsjail launch requires at least [configPath, binary, ...]")
	}
	// The process started here is nsjail running as root. Env in its own
	// environment (LD_PRELOAD and the like) would act before any privilege
	// drop and never reach the child anyway; runtime env belongs in the
	// jail config's envar entries.
	if len(req.Env) > 0 {
		return nil, fmt.Errorf("nsjail launch env must be delivered through the jail config, not the nsjail process environment")
	}
	args := []string{"--config", req.Command[0]}
	extraFiles := req.ExtraFiles
	stdout, stderr := os.Stdout, os.Stderr
	if req.Output != nil {
		log, err := req.Output.open()
		if err != nil {
			return nil, fmt.Errorf("open runtime output: %w", err)
		}
		defer func() { _ = log.Close() }()
		stdout, stderr = log, log
		// nsjail's own messages stay in the agent's journal. The jail passes
		// only the listener on, so the runtime never holds this descriptor.
		extraFiles = append(slices.Clone(extraFiles), os.Stderr)
		args = append(args, "--log_fd", strconv.Itoa(2+len(extraFiles)))
	}
	args = append(append(args, "--"), req.Command[1:]...)

	cmd := exec.CommandContext(ctx, l.nsjailBinary, args...) // #nosec G204 -- nsjail binary + assembled args, path through the runtime provisioner not user input
	cmd.Env = os.Environ()
	cmd.Dir = req.Dir
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.ExtraFiles = extraFiles
	closeCgroup, err := configureProcessCgroup(cmd, req.CgroupDir)
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.Join(fmt.Errorf("nsjail start: %w", err), closeCgroup())
	}
	if err := closeCgroup(); err != nil {
		slog.Warn("close cgroup directory after nsjail start", "cgroup", req.CgroupDir, "error", err)
	}
	return &directProcess{cmd: cmd}, nil
}

// --- FakeLauncher (tests) ---

// FakeProcess is a test double for Process.
type FakeProcess struct {
	pid    int
	waitCh chan error
	killed bool
	mu     sync.Mutex
}

// NewFakeProcess creates a FakeProcess with the given PID.
func NewFakeProcess(pid int) *FakeProcess {
	return &FakeProcess{pid: pid, waitCh: make(chan error, 1)}
}

func (p *FakeProcess) PID() int { return p.pid }

func (p *FakeProcess) Wait() error {
	return <-p.waitCh
}

func (p *FakeProcess) Kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.killed = true
	select {
	case p.waitCh <- fmt.Errorf("killed"):
	default:
	}
	return nil
}

// Killed reports whether Kill was called.
func (p *FakeProcess) Killed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.killed
}

// SimulateExit makes Wait return with the given error.
func (p *FakeProcess) SimulateExit(err error) {
	p.waitCh <- err
}

// FakeLauncher is a test double for Launcher.
type FakeLauncher struct {
	mu        sync.Mutex
	launches  int
	processes []*FakeProcess
	nextErr   error
	requests  []LaunchRequest
	sandboxed bool
}

// NewFakeLauncher creates a FakeLauncher.
func NewFakeLauncher() *FakeLauncher {
	return &FakeLauncher{}
}

// SetSandboxed toggles the value FakeLauncher.Sandboxed returns.
// Manager tests that exercise the nsjail-shaped command branch
// flip this to true; the Linux-without-nsjail path uses false.
func (l *FakeLauncher) SetSandboxed(b bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sandboxed = b
}

// Sandboxed reports the configured value (default false).
func (l *FakeLauncher) Sandboxed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sandboxed
}

// Start records the launch and returns a FakeProcess or the configured error.
// If SetNextError was called, all subsequent calls return that error until ClearError.
func (l *FakeLauncher) Start(_ context.Context, req LaunchRequest) (Process, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.launches++
	l.requests = append(l.requests, req)
	if l.nextErr != nil {
		return nil, l.nextErr
	}
	p := NewFakeProcess(l.launches * 1000)
	l.processes = append(l.processes, p)
	return p, nil
}

// Launches returns the total number of Start calls.
func (l *FakeLauncher) Launches() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.launches
}

// LastProcess returns the most recently created FakeProcess.
func (l *FakeLauncher) LastProcess() *FakeProcess {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.processes) == 0 {
		return nil
	}
	return l.processes[len(l.processes)-1]
}

// Requests returns a copy of every LaunchRequest passed to Start, in
// launch order.
func (l *FakeLauncher) Requests() []LaunchRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]LaunchRequest, len(l.requests))
	copy(out, l.requests)
	return out
}

// Processes returns every fake process created by successful Start calls, in
// creation order. Its indexes align with Requests when every Start succeeds.
func (l *FakeLauncher) Processes() []*FakeProcess {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*FakeProcess, len(l.processes))
	copy(out, l.processes)
	return out
}

// LastRequest returns the most recent launch request.
func (l *FakeLauncher) LastRequest() LaunchRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.requests) == 0 {
		return LaunchRequest{}
	}
	return l.requests[len(l.requests)-1]
}

// SetNextError makes all subsequent Start calls return err until ClearError is called.
func (l *FakeLauncher) SetNextError(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nextErr = err
}

// ClearError stops returning errors from Start.
func (l *FakeLauncher) ClearError() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nextErr = nil
}

// IsDarwin returns true on macOS (used by main.go to select launcher).
func IsDarwin() bool {
	return runtime.GOOS == "darwin"
}
