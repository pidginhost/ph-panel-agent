// Package tenantcmd contains helpers for subprocesses launched on behalf of a
// tenant-facing operation. RPC contexts can arrive without deadlines, so callers
// use this package to put a local ceiling around commands that process tenant
// data or tenant-submitted input.
package tenantcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

var ErrOutputLimit = errors.New("command output limit exceeded")

// RunCombinedOutput runs command with args, captures combined stdout/stderr, and
// kills it when timeout elapses even if the parent context has no deadline.
func RunCombinedOutput(ctx context.Context, timeout time.Duration, command string, args ...string) ([]byte, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, command, args...) // #nosec G204 -- callers pass fixed agent-chosen binaries and validated args
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, wrapCommandError(cmdCtx, timeout, command, err)
	}
	return out, nil
}

// RunBuffered runs command with args, capturing stdout and stderr separately.
func RunBuffered(ctx context.Context, timeout time.Duration, command string, args ...string) (stdout, stderr string, err error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, command, args...) // #nosec G204 -- callers pass fixed agent-chosen binaries and validated args
	return runBufferedCommand(cmdCtx, cancel, timeout, cmd, command, 0, 0)
}

// RunBufferedEnv mirrors RunBuffered but replaces the child environment.
func RunBufferedEnv(ctx context.Context, timeout time.Duration, env []string, command string, args ...string) (stdout, stderr string, err error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, command, args...) // #nosec G204 -- callers pass fixed agent-chosen binaries and validated args
	cmd.Env = env
	return runBufferedCommand(cmdCtx, cancel, timeout, cmd, command, 0, 0)
}

// RunBufferedLimit mirrors RunBuffered but fails once stdout or stderr exceeds
// the supplied byte ceiling. A non-positive limit means unlimited.
func RunBufferedLimit(ctx context.Context, timeout time.Duration, stdoutLimit, stderrLimit int64, command string, args ...string) (stdout, stderr string, err error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, command, args...) // #nosec G204 -- callers pass fixed agent-chosen binaries and validated args
	return runBufferedCommand(cmdCtx, cancel, timeout, cmd, command, stdoutLimit, stderrLimit)
}

// RunBufferedEnvLimit mirrors RunBufferedEnv with output ceilings.
func RunBufferedEnvLimit(ctx context.Context, timeout time.Duration, env []string, stdoutLimit, stderrLimit int64, command string, args ...string) (stdout, stderr string, err error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, command, args...) // #nosec G204 -- callers pass fixed agent-chosen binaries and validated args
	cmd.Env = env
	return runBufferedCommand(cmdCtx, cancel, timeout, cmd, command, stdoutLimit, stderrLimit)
}

// RunBufferedInputEnvLimit mirrors RunBufferedEnvLimit and writes input to the
// child's stdin. Used for bounded tenant imports where the caller owns the
// payload and the command must not read from the agent process. input is a
// reader rather than a byte slice so a migration-sized dump streams from its
// node-local file into the client instead of being held in the agent.
func RunBufferedInputEnvLimit(ctx context.Context, timeout time.Duration, env []string, input io.Reader, stdoutLimit, stderrLimit int64, command string, args ...string) (stdout, stderr string, err error) {
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, command, args...) // #nosec G204 -- callers pass fixed agent-chosen binaries and validated args
	cmd.Env = env
	cmd.Stdin = input
	return runBufferedCommand(cmdCtx, cancel, timeout, cmd, command, stdoutLimit, stderrLimit)
}

func runBufferedCommand(ctx context.Context, cancel context.CancelFunc, timeout time.Duration, cmd *exec.Cmd, command string, stdoutLimit, stderrLimit int64) (stdout, stderr string, err error) {
	return runCommand(ctx, cancel, timeout, cmd, command, nil, stdoutLimit, stderrLimit, nil)
}

// runCommand runs cmd with stderr captured under its ceiling. Stdout goes to
// the caller's writer when one is given and is captured under its own ceiling
// otherwise. cancel ends cmdCtx; a captured stream that passes its ceiling
// calls it. killCgroup, when set, kills the cgroup the command runs in, which
// also reaches descendants that left its process group.
func runCommand(ctx context.Context, cancel context.CancelFunc, timeout time.Duration, cmd *exec.Cmd, command string, stdoutWriter io.Writer, stdoutLimit, stderrLimit int64, killCgroup func() error) (stdout, stderr string, err error) {
	if stdoutLimit > 0 || stderrLimit > 0 || killCgroup != nil {
		// A wrapper such as sudo or a shell may leave children holding the
		// pipes open. Stop its process group on overflow or cancellation and
		// bound the drain even if a descendant has left that group.
		if cmd.SysProcAttr == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{}
		}
		cmd.SysProcAttr.Setpgid = true
		cmd.Cancel = func() error {
			err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			if errors.Is(err, syscall.ESRCH) {
				err = os.ErrProcessDone
			}
			if killCgroup != nil {
				err = errors.Join(err, killCgroup())
			}
			return err
		}
		cmd.WaitDelay = time.Second
	}
	var stdoutBuf *limitedBuffer
	if stdoutWriter != nil {
		cmd.Stdout = stdoutWriter
	} else {
		stdoutBuf = &limitedBuffer{limit: stdoutLimit, cancel: cancel}
		cmd.Stdout = stdoutBuf
	}
	stderrBuf := &limitedBuffer{limit: stderrLimit, cancel: cancel}
	cmd.Stderr = stderrBuf
	err = cmd.Run()
	exceeded := stderrBuf.exceeded
	if stdoutBuf != nil {
		stdout = stdoutBuf.String()
		exceeded = exceeded || stdoutBuf.exceeded
	}
	stderr = stderrBuf.String()
	if exceeded {
		// The cancellation was ours: report the limit, not a misleading
		// caller-canceled message. Keep any underlying execution error.
		return stdout, stderr, errors.Join(ErrOutputLimit, err)
	}
	if err != nil {
		err = wrapCommandError(ctx, timeout, command, err)
	}
	return stdout, stderr, err
}

func wrapCommandError(ctx context.Context, timeout time.Duration, command string, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%s timed out after %s: %w", command, timeout, err)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return fmt.Errorf("%s canceled: %w", command, err)
	}
	return err
}

// ExitOutput returns a compact stderr/stdout fragment for command error text.
// The text is UTF-8: it ends up in gRPC messages, which refuse anything else.
func ExitOutput(output string) string {
	return strings.ToValidUTF8(strings.TrimSpace(output), "\uFFFD")
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int64
	exceeded bool
	cancel   context.CancelFunc
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return b.buf.Write(p)
	}
	remaining := b.limit - int64(b.buf.Len())
	if int64(len(p)) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		if !b.exceeded {
			b.exceeded = true
			b.cancel()
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}
