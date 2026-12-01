package files

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

type workerCallResult struct {
	err        error
	panicValue any
}

func callWorker(call func() error) <-chan workerCallResult {
	done := make(chan workerCallResult, 1)
	go func() {
		var result workerCallResult
		defer func() {
			result.panicValue = recover()
			done <- result
		}()
		result.err = call()
	}()
	return done
}

// Cancel only as a test cleanup fallback. The operation must return without
// relying on gRPC cancelling the context after its handler has returned.
func requireWorkerReturn(t *testing.T, cancel context.CancelFunc, done <-chan workerCallResult) workerCallResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(5 * time.Second):
		cancel()
		t.Error("worker cleanup required external cancellation")
		select {
		case result := <-done:
			return result
		case <-time.After(workerHangBound):
			t.Fatal("worker did not return even after cancellation")
			return workerCallResult{}
		}
	}
}

func TestWorkerReadAbandonedBeforeOutput(t *testing.T) {
	env := newWorkerTestEnv(t)
	t.Setenv("PHPANEL_FILE_WORKER_STALL", "1")
	ready := env.readyFIFO(t)
	info, err := env.service.resolve(env.tenantID)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := callWorker(func() error {
		return env.worker.Read(ctx, info, "data", func(io.Reader) error {
			ready()
			return nil
		})
	})
	result := requireWorkerReturn(t, cancel, done)
	require.Nil(t, result.panicValue)
	require.ErrorContains(t, result.err, "not read to the end")
	requireReaped(t, env.lastWorkerPID(t))
}

type callbackWriteStream struct {
	grpc.ServerStream
	ctx   context.Context
	first *agentv1.FileChunk
	recv  func() (*agentv1.FileChunk, error)
}

func (s *callbackWriteStream) Context() context.Context { return s.ctx }

func (s *callbackWriteStream) Recv() (*agentv1.FileChunk, error) {
	if s.first != nil {
		first := s.first
		s.first = nil
		return first, nil
	}
	return s.recv()
}

func (*callbackWriteStream) SendAndClose(*agentv1.FileWriteResponse) error {
	return errors.New("unexpected successful upload")
}

func TestServiceWriteAbortsStalledWorker(t *testing.T) {
	for _, tc := range []struct {
		name   string
		panics bool
	}{
		{"receive error", false},
		{"receive panic", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newWorkerTestEnv(t)
			env.worker.cancelGrace = 100 * time.Millisecond
			t.Setenv("PHPANEL_FILE_WORKER_STALL", "1")
			ready := env.readyFIFO(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			receiveErr := errors.New("receive failed")
			stream := &callbackWriteStream{
				ctx: ctx, first: env.chunk("data", "", false),
				recv: func() (*agentv1.FileChunk, error) {
					ready()
					if tc.panics {
						panic("receive panic")
					}
					return nil, receiveErr
				},
			}
			result := requireWorkerReturn(t, cancel, callWorker(func() error { return env.service.Write(stream) }))
			if tc.panics {
				assert.Equal(t, "receive panic", result.panicValue, "panic must reach the stream recovery interceptor")
			} else {
				assert.Nil(t, result.panicValue)
				assert.ErrorIs(t, result.err, receiveErr)
			}
			requireReaped(t, env.lastWorkerPID(t))
		})
	}
}

func TestServiceWriteReapsFailedWorkerWhileClientIdle(t *testing.T) {
	env := newWorkerTestEnv(t)
	require.NoError(t, os.Mkdir(filepath.Join(env.home, "dir"), 0o755))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	receiveDone := make(chan struct{})
	stream := &callbackWriteStream{
		ctx: ctx, first: env.chunk("dir", "", false),
		recv: func() (*agentv1.FileChunk, error) {
			defer close(receiveDone)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	result := requireWorkerReturn(t, cancel, callWorker(func() error { return env.service.Write(stream) }))
	// A real gRPC server cancels Recv when the handler returns.
	cancel()
	select {
	case <-receiveDone:
	case <-time.After(workerHangBound):
		t.Fatal("receive goroutine did not exit")
	}
	require.Nil(t, result.panicValue)
	require.ErrorContains(t, result.err, "is a directory")
	requireReaped(t, env.lastWorkerPID(t))
}

// Exercise the actual transport: Recv must unblock when the handler returns
// its worker error even though the client never closes its sending side.
func TestServiceWriteIdleClientOverGRPC(t *testing.T) {
	env := newWorkerTestEnv(t)
	require.NoError(t, os.Mkdir(filepath.Join(env.home, "dir"), 0o755))
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	agentv1.RegisterFileServiceServer(server, env.service)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		server.Stop()
		require.NoError(t, listener.Close())
		<-served
	})
	conn, err := grpc.NewClient("passthrough:///file-worker-test",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	client := agentv1.NewFileServiceClient(conn)
	for _, data := range []string{"", "small first chunk"} {
		t.Run(data, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), workerHangBound)
			defer cancel()
			stream, err := client.Write(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(env.chunk("dir", data, false)))
			// CloseAndRecv would close the upload and hide the idle case.
			err = stream.RecvMsg(&agentv1.FileWriteResponse{})
			require.ErrorContains(t, err, "is a directory")
			requireReaped(t, env.lastWorkerPID(t))
		})
	}
}
