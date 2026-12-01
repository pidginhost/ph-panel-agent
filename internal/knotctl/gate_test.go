package knotctl

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func acquired(t *testing.T, acquire func(context.Context) (func(), error)) (func(), bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	release, err := acquire(ctx)
	if err != nil {
		require.ErrorIs(t, err, context.DeadlineExceeded)
		return nil, false
	}
	return release, true
}

func zone(g *Gate, name string) func(context.Context) (func(), error) {
	return func(ctx context.Context) (func(), error) { return g.Zone(ctx, name) }
}

// Knot refuses a configuration transaction beside any zone transaction and
// a second transaction on the same zone; zone transactions on different
// zones coexist.
func TestGateMatchesKnotTransactionRules(t *testing.T) {
	g := &Gate{}
	releaseA, ok := acquired(t, zone(g, "a.example."))
	require.True(t, ok)
	releaseB, ok := acquired(t, zone(g, "b.example."))
	require.True(t, ok, "different zones coexist")
	_, ok = acquired(t, zone(g, "a.example."))
	assert.False(t, ok, "one transaction per zone")
	_, ok = acquired(t, g.Conf)
	assert.False(t, ok, "configuration waits for open zone transactions")

	releaseA()
	releaseB()
	releaseConf, ok := acquired(t, g.Conf)
	require.True(t, ok)
	_, ok = acquired(t, zone(g, "a.example."))
	assert.False(t, ok, "zones wait for the configuration transaction")
	_, ok = acquired(t, g.Conf)
	assert.False(t, ok, "one configuration transaction")
	releaseConf()
	releaseA, ok = acquired(t, zone(g, "a.example."))
	require.True(t, ok)
	releaseA()
}

// A waiting configuration change is not starved by a stream of zone
// transactions.
func TestGateConfigurationIsNotStarved(t *testing.T) {
	g := &Gate{}
	releaseA, err := g.Zone(context.Background(), "a.example.")
	require.NoError(t, err)
	confDone := make(chan func())
	go func() {
		release, err := g.Conf(context.Background())
		if err == nil {
			confDone <- release
		}
	}()
	require.Eventually(t, func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.confWaiting > 0
	}, time.Second, time.Millisecond)
	_, ok := acquired(t, zone(g, "b.example."))
	assert.False(t, ok, "a new zone transaction waits behind the configuration change")
	releaseA()
	select {
	case release := <-confDone:
		release()
	case <-time.After(time.Second):
		t.Fatal("configuration change never ran")
	}
}

func TestGateReleaseIsIdempotent(t *testing.T) {
	g := &Gate{}
	release, err := g.Conf(context.Background())
	require.NoError(t, err)
	release()
	release()
	again, err := g.Conf(context.Background())
	require.NoError(t, err)
	again()
}

func TestGateRejectsCanceledContext(t *testing.T) {
	for _, kind := range []string{"configuration", "zone"} {
		t.Run(kind, func(t *testing.T) {
			g := &Gate{}
			acquire := g.Conf
			if kind == "zone" {
				acquire = zone(g, "EXAMPLE.com")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			release, err := acquire(ctx)
			if release != nil {
				release()
			}
			require.ErrorIs(t, err, context.Canceled)
			require.Nil(t, release)
			assert.Zero(t, g.confWaiting)
			assert.False(t, g.conf)
			assert.Empty(t, g.zones)
		})
	}
}

func TestGateCanceledConfigurationUnblocksZones(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &Gate{}
		releaseA, err := g.Zone(t.Context(), "a.example.")
		require.NoError(t, err)
		defer releaseA()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		confDone := make(chan error, 1)
		go func() {
			release, err := g.Conf(ctx)
			if release != nil {
				release()
			}
			confDone <- err
		}()
		synctest.Wait()
		zoneDone := make(chan error, 1)
		go func() {
			release, err := g.Zone(t.Context(), "b.example.")
			if release != nil {
				release()
			}
			zoneDone <- err
		}()
		synctest.Wait()
		select {
		case err := <-zoneDone:
			t.Fatalf("zone bypassed waiting configuration: %v", err)
		default:
		}
		cancel()
		require.ErrorIs(t, <-confDone, context.Canceled)
		require.NoError(t, <-zoneDone)
	})
}

// knotc reports its errors on stdout.
func TestOutputIncludesStdout(t *testing.T) {
	assert.Equal(t, "error: (too many transactions)", Output(platform.CmdResult{Stdout: "error: (too many transactions)\n"}))
	assert.Equal(t, "out err", Output(platform.CmdResult{Stdout: " out\n", Stderr: "err\n"}))
	assert.Equal(t, "err", Output(platform.CmdResult{Stderr: "err"}))
}
