package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	legolog "github.com/go-acme/lego/v5/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthv1 "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/test/bufconn"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestAgentWorkersDrainBeforeFinalSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name     string
		signal   bool
		interval time.Duration
	}{
		{name: "startup error", interval: time.Hour},
		{name: "signal", signal: true, interval: time.Hour},
		{name: "snapshots disabled", signal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			st, err := state.Open(filepath.Join(dir, "agent.state"))
			require.NoError(t, err)
			defer st.Close()
			snapshotPath := filepath.Join(dir, "agent.snapshot")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			workers := startAgentWorkers(ctx, st, snapshotPath, tc.interval)
			defer workers.Stop()

			// Hold a real write transaction through cancellation. Shutdown
			// must cancel before joining it, and snapshot after it commits.
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			writeErr := make(chan error, 1)
			workers.Go(func(ctx context.Context) {
				writeErr <- st.Transact(func(tx *state.Tx) error {
					close(entered)
					<-ctx.Done()
					<-release
					return tx.Put("agent", "shutdown", []byte("committed"))
				})
			})
			<-entered
			if tc.signal {
				cancel()
			}

			// All concurrent Stop callers must wait for the same drain.
			stopped := make(chan struct{}, 4)
			for range cap(stopped) {
				go func() {
					workers.Stop()
					stopped <- struct{}{}
				}()
			}
			select {
			case <-workers.ctx.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("shutdown must cancel workers before waiting")
			}
			select {
			case <-stopped:
				t.Fatal("shutdown returned while a store writer was still running")
			case <-time.After(50 * time.Millisecond):
			}
			assert.NoFileExists(t, snapshotPath, "signal cancellation must not start the final snapshot before workers finish")
			unblock()
			for range cap(stopped) {
				select {
				case <-stopped:
				case <-time.After(2 * time.Second):
					t.Fatal("shutdown did not join the worker and snapshotter")
				}
			}
			require.NoError(t, <-writeErr)
			require.NoError(t, st.Close())
			workers.Stop()

			if tc.interval == 0 {
				assert.NoFileExists(t, snapshotPath)
				return
			}
			require.NoError(t, state.ValidateSnapshot(snapshotPath))
			copyStore, err := state.Open(snapshotPath)
			require.NoError(t, err)
			defer copyStore.Close()
			got, err := copyStore.Get("agent", "shutdown")
			require.NoError(t, err)
			assert.Equal(t, []byte("committed"), got)
		})
	}
}

type shutdownHealthServer struct {
	healthv1.UnimplementedHealthServer
	entered chan struct{}
	write   func() error
	done    chan error
}

func (s *shutdownHealthServer) Check(ctx context.Context, _ *healthv1.HealthCheckRequest) (*healthv1.HealthCheckResponse, error) {
	close(s.entered)
	<-ctx.Done()
	s.done <- s.write()
	return nil, ctx.Err()
}

func TestServeGRPCJoinsCanceledHandlers(t *testing.T) {
	st, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer st.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := grpc.NewServer()
	defer srv.Stop()
	handler := &shutdownHealthServer{
		entered: make(chan struct{}),
		done:    make(chan error, 1),
		write:   func() error { return st.Set("agent", "last_rpc", []byte("finished")) },
	}
	healthv1.RegisterHealthServer(srv, handler)
	lis := bufconn.Listen(1024 * 1024)
	defer func() { assert.NoError(t, lis.Close()) }()
	served := make(chan error, 1)
	go func() { served <- serveGRPC(ctx, srv, lis, 20*time.Millisecond) }()
	conn, err := grpc.NewClient("passthrough:///test", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }))
	require.NoError(t, err)
	defer conn.Close()
	requestCtx, requestCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer requestCancel()
	requestDone := make(chan error, 1)
	go func() {
		_, err := healthv1.NewHealthClient(conn).Check(requestCtx, &healthv1.HealthCheckRequest{})
		requestDone <- err
	}()
	select {
	case <-handler.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("request did not enter the handler")
	}
	cancel()
	select {
	case err := <-served:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown must cancel long-lived RPCs and join their handlers")
	}
	require.NoError(t, <-handler.done)
	got, err := st.Get("agent", "last_rpc")
	require.NoError(t, err)
	assert.Equal(t, []byte("finished"), got)
	require.Error(t, <-requestDone)
}

// A stop request that lands while startup is still running cancels whatever
// step was in flight. Exiting non-zero for it would make systemd start the
// rollback unit, which restores the previous binary over a fresh package.
func TestShutdownResultTreatsRequestedStopAsClean(t *testing.T) {
	stepErr := errors.New("build draft IMAP manager: context canceled")
	live := context.Background()
	stopped, stop := context.WithCancel(context.Background())
	stop()

	assert.NoError(t, shutdownResult(stopped, stepErr), "a startup step cancelled by a stop request is a clean exit")
	assert.NoError(t, shutdownResult(stopped, nil))
	assert.ErrorIs(t, shutdownResult(live, stepErr), stepErr, "a startup failure without a stop request stays fatal")
	assert.NoError(t, shutdownResult(live, nil))
}

func TestRunPreservesStartupFailureWithoutSignal(t *testing.T) {
	logger := slog.Default()
	t.Cleanup(func() {
		slog.SetDefault(logger)
		legolog.SetDefault(logger)
	})
	for _, tc := range []struct {
		name      string
		blockPath string
		wantError string
	}{
		{name: "before workers", blockPath: "agent.state", wantError: "open state store"},
		{name: "after workers", blockPath: "certs/agent-key.pem", wantError: "generate agent key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, tc.blockPath), 0o700))
			cfgPath := filepath.Join(dir, "agent.yaml")
			cfg := fmt.Sprintf(`bootstrap:
  token: %q
  core_ca_fingerprint: "test-fingerprint"
certs_dir: %q
state:
  path: %q
  key_path: %q
`, t.Name(), filepath.Join(dir, "certs"), filepath.Join(dir, "agent.state"), filepath.Join(dir, "state.key"))
			require.NoError(t, os.WriteFile(cfgPath, []byte(cfg), 0o600))

			// Exercise run's real deferred cleanup: stopping workers must
			// not turn an unrelated startup failure into a requested stop.
			err := run(cfgPath)
			assert.ErrorContains(t, err, tc.wantError)
			if tc.name == "after workers" {
				require.NoError(t, state.ValidateSnapshot(filepath.Join(dir, "agent.state.snapshot")))
			}
		})
	}
}
