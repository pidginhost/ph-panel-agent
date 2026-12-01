package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"google.golang.org/grpc"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// agentWorkers owns the background loops that use the state store. Register
// work during startup, before Stop; each function must join its own children.
// Stop cancels and drains them even on startup errors, then takes the final
// snapshot. The caller must stop workers before closing the store.
type agentWorkers struct {
	ctx             context.Context
	cancel          context.CancelFunc
	wg              sync.WaitGroup
	once            sync.Once
	stopSnapshotter func()
}

func startAgentWorkers(ctx context.Context, st *state.Store, path string, interval time.Duration) *agentWorkers {
	ctx, cancel := context.WithCancel(ctx)
	return &agentWorkers{
		ctx:    ctx,
		cancel: cancel,
		// Signal cancellation starts worker shutdown, not the final snapshot:
		// their last state writes must finish before we stop the snapshotter.
		stopSnapshotter: state.StartSnapshotter(context.WithoutCancel(ctx), st, path, interval),
	}
}

func (w *agentWorkers) Go(fn func(context.Context)) {
	w.wg.Go(func() { fn(w.ctx) })
}

func (w *agentWorkers) Stop() {
	w.once.Do(func() {
		w.cancel()
		w.wg.Wait()
		w.stopSnapshotter()
	})
}

// serveGRPC owns both serving and draining. Serve alone returns as soon as
// the listener closes, before RPC handlers have finished using the store.
func serveGRPC(ctx context.Context, srv *grpc.Server, lis net.Listener, grace time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- srv.Serve(lis) }()
	var err error
	var returned bool
	select {
	case err = <-done:
		returned = true
	case <-ctx.Done():
	}
	// Idle streaming clients cannot hold shutdown forever. GracefulStop
	// still joins the handlers after Stop cancels their RPC contexts.
	timer := time.AfterFunc(grace, srv.Stop)
	srv.GracefulStop()
	timer.Stop()
	if !returned {
		err = <-done
	}
	if errors.Is(err, grpc.ErrServerStopped) {
		return nil
	}
	return err
}
