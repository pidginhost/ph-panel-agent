package platform

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
)

// CmdResult holds the output of a command execution.
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Executor runs external commands.
type Executor interface {
	Run(ctx context.Context, command string, args ...string) (CmdResult, error)
}

// EnvExecutor extends Executor with an env-injected variant. Used
// by callers that must pass per-invocation secrets through the
// process environment instead of the command line — restic reads
// RESTIC_PASSWORD from env so /proc/<pid>/cmdline cannot leak the
// repository passphrase. Real and mock executors both implement
// it; consumers type-assert to keep the base Executor surface
// stable for callers that don't need env injection.
type EnvExecutor interface {
	Executor
	RunEnv(ctx context.Context, env []string, command string, args ...string) (CmdResult, error)
}

// InputExecutor extends Executor with stdin injection. Used by
// callers that must avoid shell pipelines while still passing one
// command's output into another command's standard input.
type InputExecutor interface {
	Executor
	RunInput(ctx context.Context, stdin string, command string, args ...string) (CmdResult, error)
}

// InputEnvExecutor runs a command with both its standard input and a
// replaced environment. Used to hand a secret to a tool that reads it
// only from its input while keeping the tool from writing state (such as
// a command history under $HOME) that would keep the secret.
type InputEnvExecutor interface {
	Executor
	RunInputEnv(ctx context.Context, env []string, stdin string, command string, args ...string) (CmdResult, error)
}

// CmdRecord captures a command invocation for test assertions.
type CmdRecord struct {
	Command string
	Args    []string
	// Env is populated only on RunEnv and RunInputEnv invocations.
	Env []string
	// Stdin is populated only on RunInput and RunInputEnv invocations.
	Stdin string
}

// RealExecutor runs commands via os/exec.
// A non-zero exit code is returned as CmdResult.ExitCode (not a Go error).
// A Go error is only returned for exec failures (binary not found, etc.).
type RealExecutor struct{}

// NewRealExecutor returns a RealExecutor.
func NewRealExecutor() *RealExecutor {
	return &RealExecutor{}
}

// Run executes the command and captures stdout/stderr.
func (r *RealExecutor) Run(ctx context.Context, command string, args ...string) (CmdResult, error) {
	cmd := exec.CommandContext(ctx, command, args...) // #nosec G204 -- command is the provisioner-chosen binary (systemctl, knotc, postmap, …); agent-internal, not user input
	var stdoutBuf, stderrBuf strings.Builder
	cmd.Stdout = &stdoutBuf //nolint:govet // strings.Builder implements io.Writer
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	result := CmdResult{
		Stdout: stdoutBuf.String(),
		Stderr: stderrBuf.String(),
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		// Binary not found or other exec failure
		return result, err
	}

	return result, nil
}

// RunEnv is the env-injected variant of Run. The supplied env
// slice fully replaces the child process environment so secrets
// in env do not leak via PATH lookups against an attacker-set
// PATH and well-known restic env vars (RESTIC_REPOSITORY,
// RESTIC_PASSWORD, AWS_*) are the only entries the child sees.
func (r *RealExecutor) RunEnv(ctx context.Context, env []string, command string, args ...string) (CmdResult, error) {
	cmd := exec.CommandContext(ctx, command, args...) // #nosec G204 -- command is the runner-chosen binary (restic, mariadb-dump, pg_dump); agent-internal, not user input
	cmd.Env = env
	var stdoutBuf, stderrBuf strings.Builder
	cmd.Stdout = &stdoutBuf //nolint:govet // strings.Builder implements io.Writer
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	result := CmdResult{
		Stdout: stdoutBuf.String(),
		Stderr: stderrBuf.String(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		return result, err
	}
	return result, nil
}

// RunInputEnv executes the command with stdin supplied by the caller
// and env fully replacing the child's environment.
func (r *RealExecutor) RunInputEnv(ctx context.Context, env []string, stdin string, command string, args ...string) (CmdResult, error) {
	cmd := exec.CommandContext(ctx, command, args...) // #nosec G204 -- command is the provisioner-chosen binary (knotc); agent-internal, not user input
	// A nil Cmd.Env would inherit the parent environment.
	cmd.Env = append([]string{}, env...)
	cmd.Stdin = strings.NewReader(stdin)
	var stdoutBuf, stderrBuf strings.Builder
	cmd.Stdout = &stdoutBuf //nolint:govet // strings.Builder implements io.Writer
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	result := CmdResult{
		Stdout: stdoutBuf.String(),
		Stderr: stderrBuf.String(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		return result, err
	}
	return result, nil
}

// RunInput executes the command with stdin supplied by the caller.
func (r *RealExecutor) RunInput(ctx context.Context, stdin string, command string, args ...string) (CmdResult, error) {
	cmd := exec.CommandContext(ctx, command, args...) // #nosec G204 -- command is the provisioner-chosen binary (rspamc, etc.); agent-internal, not user input
	cmd.Stdin = strings.NewReader(stdin)
	var stdoutBuf, stderrBuf strings.Builder
	cmd.Stdout = &stdoutBuf //nolint:govet // strings.Builder implements io.Writer
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	result := CmdResult{
		Stdout: stdoutBuf.String(),
		Stderr: stderrBuf.String(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
			return result, nil
		}
		return result, err
	}
	return result, nil
}

// FuncHandler is a function that returns a result based on command args.
type FuncHandler func(args []string) (CmdResult, error)

// MockExecutor records command invocations and returns pre-configured results.
type MockExecutor struct {
	mu      sync.Mutex
	results map[string]CmdResult
	errors  map[string]error
	funcs   map[string]FuncHandler
	inputs  sync.Map // Maps commands to InputFuncHandler. Handlers can register their next response.
	history []CmdRecord
}

// InputFuncHandler answers a command that reads its standard input.
type InputFuncHandler func(stdin string, args []string) (CmdResult, error)

// NewMockExecutor creates a MockExecutor with no pre-configured results.
func NewMockExecutor() *MockExecutor {
	return &MockExecutor{
		results: make(map[string]CmdResult),
		errors:  make(map[string]error),
		funcs:   make(map[string]FuncHandler),
	}
}

// Register sets the result and error to return when command is invoked.
// The key is the command binary name (args are not part of the key).
func (m *MockExecutor) Register(command string, result CmdResult, err error) {
	m.results[command] = result
	if err != nil {
		m.errors[command] = err
	}
}

// RegisterFunc sets an argument-aware handler for a command. Takes precedence
// over Register. Use this when you need different results based on args.
func (m *MockExecutor) RegisterFunc(command string, fn FuncHandler) {
	m.funcs[command] = fn
}

// Run records the invocation and returns the pre-configured result.
// If no result is registered for the command, it returns an error.
func (m *MockExecutor) Run(ctx context.Context, command string, args ...string) (CmdResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.history = append(m.history, CmdRecord{Command: command, Args: args})
	if fn, ok := m.funcs[command]; ok {
		return fn(args)
	}
	result, ok := m.results[command]
	if !ok {
		return CmdResult{}, fmt.Errorf("MockExecutor: unexpected command %q", command)
	}
	return result, m.errors[command]
}

// RunEnv records env-injected invocations. The env slice itself
// is captured verbatim onto the history entry so tests can
// assert on the secrets the runner passed (or did not pass).
func (m *MockExecutor) RunEnv(ctx context.Context, env []string, command string, args ...string) (CmdResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.history = append(m.history, CmdRecord{Command: command, Args: args, Env: env})
	if fn, ok := m.funcs[command]; ok {
		return fn(args)
	}
	result, ok := m.results[command]
	if !ok {
		return CmdResult{}, fmt.Errorf("MockExecutor: unexpected command %q", command)
	}
	return result, m.errors[command]
}

// RegisterInputFunc answers RunInput and RunInputEnv calls for command from
// fn, which sees the standard input.
func (m *MockExecutor) RegisterInputFunc(command string, fn InputFuncHandler) {
	m.inputs.Store(command, fn)
}

// RunInputEnv records stdin- and env-injected invocations. A command
// without an input handler is unexpected.
func (m *MockExecutor) RunInputEnv(ctx context.Context, env []string, stdin string, command string, args ...string) (CmdResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.history = append(m.history, CmdRecord{Command: command, Args: args, Env: env, Stdin: stdin})
	if fn, ok := m.inputs.Load(command); ok {
		return fn.(InputFuncHandler)(stdin, args)
	}
	return CmdResult{}, fmt.Errorf("MockExecutor: unexpected input command %q", command)
}

// RunInput records stdin-injected invocations. An input handler takes
// precedence over the argument-only handlers.
func (m *MockExecutor) RunInput(ctx context.Context, stdin string, command string, args ...string) (CmdResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.history = append(m.history, CmdRecord{Command: command, Args: args, Stdin: stdin})
	if fn, ok := m.inputs.Load(command); ok {
		return fn.(InputFuncHandler)(stdin, args)
	}
	if fn, ok := m.funcs[command]; ok {
		return fn(args)
	}
	result, ok := m.results[command]
	if !ok {
		return CmdResult{}, fmt.Errorf("MockExecutor: unexpected command %q", command)
	}
	return result, m.errors[command]
}

// History returns the ordered list of command invocations.
func (m *MockExecutor) History() []CmdRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.history
}
