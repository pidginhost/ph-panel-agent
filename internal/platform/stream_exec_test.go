package platform_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// ---------------------------------------------------------------------------
// RealExecutor.RunEnvStream
// ---------------------------------------------------------------------------

func TestRealExecutor_RunEnvStream_StreamsStdout(t *testing.T) {
	exec := platform.NewRealExecutor()
	var out bytes.Buffer
	res, err := exec.RunEnvStream(context.Background(), nil, &out,
		"sh", "-c", "printf 'tar-bytes'")

	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, "tar-bytes", out.String())
}

func TestRealExecutor_RunEnvStream_ReplacesEnv(t *testing.T) {
	exec := platform.NewRealExecutor()
	var out bytes.Buffer
	res, err := exec.RunEnvStream(context.Background(), []string{"FOO=bar"}, &out,
		"sh", "-c", "printf '%s' \"$FOO\"")

	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, "bar", out.String())
}

func TestRealExecutor_RunEnvStream_NonZeroExitCapturesStderr(t *testing.T) {
	exec := platform.NewRealExecutor()
	var out bytes.Buffer
	res, err := exec.RunEnvStream(context.Background(), nil, &out,
		"sh", "-c", "printf 'boom' 1>&2; exit 3")

	require.NoError(t, err)
	assert.Equal(t, 3, res.ExitCode)
	assert.Contains(t, res.Stderr, "boom")
	assert.Empty(t, out.String())
}

func TestRealExecutor_RunEnvStream_BoundsStderrWithoutBlocking(t *testing.T) {
	exec := platform.NewRealExecutor()
	var out bytes.Buffer
	res, err := exec.RunEnvStream(context.Background(), nil, &out,
		"sh", "-c", "printf '%040000d' 0 1>&2; exit 7")

	require.NoError(t, err)
	assert.Equal(t, 7, res.ExitCode)
	assert.Len(t, res.Stderr, 32*1024)
}

func TestRealExecutor_RunEnvStream_MissingBinaryErrors(t *testing.T) {
	exec := platform.NewRealExecutor()
	var out bytes.Buffer
	_, err := exec.RunEnvStream(context.Background(), nil, &out,
		"definitely-not-a-real-binary-xyz")
	assert.Error(t, err)
}

func TestRealExecutor_RunEnvStream_PreservesWriterErrorOnChildFailure(t *testing.T) {
	exec := platform.NewRealExecutor()
	wantErr := errors.New("stream closed")
	res, err := exec.RunEnvStream(context.Background(), nil, errorWriter{err: wantErr},
		"sh", "-c", "printf 'tar-bytes'; exit 3")

	// The writer fails on the first write and the executor stops the child
	// for it (see StopsChildOnWriterFailure), so whether the shell reaches
	// its own `exit 3` or is signalled first is a race the caller does not
	// control: a loaded runner reports -1, "terminated by signal". The
	// guarantee this test exists for is that the writer's error survives a
	// child that also failed, so assert that and leave the child's exit
	// status to the sibling tests that can pin it deterministically.
	require.ErrorIs(t, err, wantErr)
	assert.NotNil(t, res)
}

func TestRealExecutor_RunEnvStream_StopsChildOnWriterFailure(t *testing.T) {
	exec := platform.NewRealExecutor()
	wantErr := errors.New("stream closed")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)

	go func() {
		_, err := exec.RunEnvStream(ctx, nil, errorWriter{err: wantErr},
			"sh", "-c", "printf ready; exec sleep 30")
		done <- err
	}()

	select {
	case err := <-done:
		require.ErrorIs(t, err, wantErr)
	case <-time.After(time.Second):
		cancel()
		err := <-done
		assert.ErrorIs(t, err, wantErr)
		t.Fatal("child process remained alive after its stdout writer failed")
	}
}

func TestRealExecutor_RunEnvStream_ReturnsContextCancellation(t *testing.T) {
	exec := platform.NewRealExecutor()
	ctx, cancel := context.WithCancel(context.Background())
	w := writerFunc(func(p []byte) (int, error) {
		cancel()
		return len(p), nil
	})

	_, err := exec.RunEnvStream(ctx, nil, w,
		"sh", "-c", "printf ready; sleep 30")

	require.ErrorIs(t, err, context.Canceled)
}

// ---------------------------------------------------------------------------
// MockExecutor.RunEnvStream
// ---------------------------------------------------------------------------

func TestMockExecutor_RunEnvStream_WritesRegisteredStdout(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("restic", platform.CmdResult{ExitCode: 0, Stdout: "fake-tar"}, nil)

	var out bytes.Buffer
	res, err := mock.RunEnvStream(context.Background(), []string{"RESTIC_PASSWORD=x"}, &out,
		"restic", "dump", "--archive", "tar", "snap-1", "/")

	require.NoError(t, err)
	assert.Equal(t, 0, res.ExitCode)
	assert.Equal(t, "fake-tar", out.String())

	history := mock.History()
	require.Len(t, history, 1)
	assert.Equal(t, "restic", history[0].Command)
	assert.Equal(t, []string{"dump", "--archive", "tar", "snap-1", "/"}, history[0].Args)
	assert.Equal(t, []string{"RESTIC_PASSWORD=x"}, history[0].Env)
}

type errorWriter struct {
	err error
}

func (w errorWriter) Write([]byte) (int, error) {
	return 0, w.err
}

type writerFunc func([]byte) (int, error)

func (fn writerFunc) Write(p []byte) (int, error) {
	return fn(p)
}
