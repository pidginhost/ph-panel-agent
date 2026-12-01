package platform

import (
	"context"
	"errors"
	"io"
	"os/exec"
)

// maxStreamStderrBytes caps the stderr the streaming executor keeps
// in memory. stdout is streamed straight to the caller's writer, but
// stderr is buffered for the error message; a hostile or broken child
// could otherwise flood it, so the tail beyond this cap is dropped.
const maxStreamStderrBytes = 32 * 1024

// StreamResult holds the non-streamed outcome of a streaming exec:
// the child's exit code and captured stderr. Stdout is written to the
// caller-supplied io.Writer as it is produced, so it is not echoed
// here.
type StreamResult struct {
	Stderr   string
	ExitCode int
}

// StreamExecutor extends Executor with a variant that streams a
// command's stdout to a caller-supplied io.Writer instead of
// buffering it. Used by callers that move a potentially large
// payload (a restic `dump` tar stream) through the process without
// materialising it in memory. The env slice fully replaces the child
// environment, same as RunEnv, so per-invocation secrets stay off the
// command line.
type StreamExecutor interface {
	Executor
	RunEnvStream(ctx context.Context, env []string, stdout io.Writer, command string, args ...string) (StreamResult, error)
}

// RunEnvStream runs command with the supplied env, copying its stdout
// to the caller's writer as it is produced and buffering (a bounded
// prefix of) stderr for the error message. A non-zero exit is
// reported via StreamResult.ExitCode, not a Go error; a Go error is
// returned for startup failures, writer failures, or context cancellation.
func (r *RealExecutor) RunEnvStream(ctx context.Context, env []string, stdout io.Writer, command string, args ...string) (StreamResult, error) {
	if stdout == nil {
		return StreamResult{}, errors.New("stream stdout writer required")
	}
	cmdCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, command, args...) // #nosec G204 -- command is the runner-chosen binary (restic); agent-internal, not user input
	cmd.Env = env
	stdoutRecorder := &writeErrorRecorder{writer: stdout, cancel: cancel}
	cmd.Stdout = stdoutRecorder
	stderr := &boundedBuffer{limit: maxStreamStderrBytes}
	cmd.Stderr = stderr

	err := cmd.Run()
	result := StreamResult{Stderr: stderr.String()}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		result.ExitCode = exitErr.ExitCode()
	}
	if stdoutRecorder.err != nil {
		return result, stdoutRecorder.err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return result, ctxErr
	}
	if err != nil && exitErr == nil {
		return result, err
	}
	return result, nil
}

// RunEnvStream records the env-injected invocation and writes the
// registered stdout to the caller's writer so tests can assert on the
// bytes a streaming consumer would receive.
func (m *MockExecutor) RunEnvStream(ctx context.Context, env []string, stdout io.Writer, command string, args ...string) (StreamResult, error) {
	if stdout == nil {
		return StreamResult{}, errors.New("stream stdout writer required")
	}
	m.mu.Lock()
	m.history = append(m.history, CmdRecord{Command: command, Args: args, Env: env})
	fn, hasFn := m.funcs[command]
	result, ok := m.results[command]
	err := m.errors[command]
	m.mu.Unlock()

	if hasFn {
		res, ferr := fn(args)
		if ferr != nil {
			return StreamResult{Stderr: res.Stderr, ExitCode: res.ExitCode}, ferr
		}
		if _, werr := io.WriteString(stdout, res.Stdout); werr != nil {
			return StreamResult{}, werr
		}
		return StreamResult{Stderr: res.Stderr, ExitCode: res.ExitCode}, nil
	}
	if !ok {
		return StreamResult{}, errors.New("MockExecutor: unexpected command " + command)
	}
	if err == nil {
		if _, werr := io.WriteString(stdout, result.Stdout); werr != nil {
			return StreamResult{}, werr
		}
	}
	return StreamResult{Stderr: result.Stderr, ExitCode: result.ExitCode}, err
}

// writeErrorRecorder preserves a downstream writer failure even when the
// child also exits non-zero (for example, restic receiving a broken pipe after
// a gRPC send fails). os/exec otherwise gives the process exit error priority
// and hides the writer error that explains why the stream stopped.
type writeErrorRecorder struct {
	writer io.Writer
	err    error
	cancel context.CancelFunc
}

func (w *writeErrorRecorder) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil && w.err == nil {
		w.err = err
		w.cancel()
	}
	return n, err
}

// boundedBuffer is an io.Writer that keeps at most limit bytes. Once
// full it silently discards the rest so a runaway child cannot exhaust
// memory through stderr.
type boundedBuffer struct {
	buf   []byte
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if remaining := b.limit - len(b.buf); remaining > 0 {
		take := len(p)
		if take > remaining {
			take = remaining
		}
		b.buf = append(b.buf, p[:take]...)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string { return string(b.buf) }
