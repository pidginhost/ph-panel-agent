package runtime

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

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// A sibling can restart while another pool is still starting. Do not clear
// the tenant's alert based on a reply from the process that exited.
func TestRecoveryRequiresCurrentChildReply(t *testing.T) {
	dir := shortSocketTestDir(t)
	store, err := state.Open(filepath.Join(dir, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	events := &healthCapture{}
	p := healthTestProvisioner(t, dir, store, events)
	tenant := healthTestTenant(t, dir)
	ctx := context.Background()
	t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err)
	entry := p.supervisors[tenant.ID][singlePoolKey]
	first, err := net.FileListener(entry.listener.file)
	require.NoError(t, err)
	t.Cleanup(func() { _ = first.Close() })
	serveReplies(t, first, httpBadRequest)
	p.defs["node"].Versions[0].HealthCheck = HealthCheckDef{Type: "socket_connect", Timeout: "1s"}
	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err)

	p.markDegraded(tenant.ID, tenant.Username, "node", "22")
	launcher := p.launcher.(*FakeLauncher)
	require.NoError(t, first.Close())
	launcher.LastProcess().SimulateExit(errors.New("crash"))
	require.Eventually(t, func() bool {
		return launcher.Launches() == 2 && entry.sv.IsRunning()
	}, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, p.clearDegraded(tenant, true, "recovered"))
	assert.Equal(t, []string{EventRuntimeDegraded}, events.types())
	_, err = p.Provision(ctx, tenant)
	require.ErrorIs(t, err, errPoolNoAnswer)
	assert.Equal(t, []string{EventRuntimeDegraded}, events.types())
	require.True(t, entry.sv.IsRunning())

	runtimeServing(t, entry.listener, httpBadRequest)
	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{EventRuntimeDegraded, EventRuntimeRecovered}, events.types())
	assert.Equal(t, 2, launcher.Launches())
}

func TestListenerDuringCrashRecovery(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		name := "reconcile during backoff"
		if terminal {
			name = "retry budget exhausted"
		}
		t.Run(name, func(t *testing.T) {
			dir := shortSocketTestDir(t)
			p := healthTestProvisioner(t, dir, nil, nil)
			tenant := healthTestTenant(t, dir)
			ctx := context.Background()
			t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
			_, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			launcher := p.launcher.(*FakeLauncher)
			fd := launcher.LastRequest().ExtraFiles[0]
			sv := p.supervisors[tenant.ID][singlePoolKey].sv
			if terminal {
				// Exhaust the budget on this exit without sleeping through the backoff.
				sv.mu.Lock()
				sv.failures = sv.maxFailures - 1
				sv.mu.Unlock()
			}
			launcher.LastProcess().SimulateExit(errors.New("crash"))
			if terminal {
				select {
				case <-sv.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("supervisor did not finish")
				}
				_, err = fd.Stat()
				assert.ErrorIs(t, err, os.ErrClosed)
				_, err = p.Provision(ctx, tenant)
				require.NoError(t, err)
				assert.NotSame(t, fd, launcher.LastRequest().ExtraFiles[0])
				return
			}

			require.Eventually(t, func() bool { return !sv.IsRunning() }, time.Second, time.Millisecond)
			_, err = p.Provision(ctx, tenant)
			require.ErrorContains(t, err, "restarting")
			require.Eventually(t, sv.IsRunning, 5*time.Second, 10*time.Millisecond)
			assert.Same(t, fd, launcher.LastRequest().ExtraFiles[0])
			assert.NoError(t, p.supervisors[tenant.ID][singlePoolKey].listener.verify(fd.Name()))
			_, err = fd.Stat()
			require.NoError(t, err)
		})
	}
}

func TestProbeRejectsIncompleteResponses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe readinessProbe
		reply []byte
	}{
		{"HTTP prefix", httpProbe, []byte("HTTP/")},
		{"oversized status line", httpProbe, make([]byte, 8192)},
		{"bad status", httpProbe, []byte("HTTP/1.1 xyz Bad Request\r\n")},
		{"missing line ending", httpProbe, []byte("HTTP/1.1 400 Bad Request")},
		{"wrong request id", fastCGIProbe, []byte{1, 10, 0, 1, 0, 0, 0, 0}},
		{"short header", fastCGIProbe, []byte{1, 10, 0}},
		{"missing values", fastCGIProbe, []byte{1, 10, 0, 0, 0, 18, 0, 0}},
		{"missing padding", fastCGIProbe, []byte{1, 10, 0, 0, 0, 0, 6, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(shortSocketTestDir(t), "probe.sock")
			serveReplies(t, listenUnix(t, path), tc.reply)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			require.ErrorIs(t, probeOnce(ctx, path, tc.probe), errUnexpectedReply)
		})
	}
}

func TestUnansweredProbeRequiresOriginalListener(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
	}{
		{"before retry", time.Second},
		{"at timeout", 100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, path := testPoolListener(t)
			attempts := 0
			probe := func(net.Conn) error {
				attempts++
				if attempts == 1 {
					require.NoError(t, os.Remove(path))
					listenUnix(t, path)
				}
				return io.EOF
			}
			err := waitForPool(t.Context(), path, tc.timeout, probe, l)
			require.ErrorContains(t, err, "not the pool's listener")
			assert.NotErrorIs(t, err, errPoolNoAnswer)
			assert.Equal(t, 1, attempts, "do not probe the replacement")
		})
	}
}

func TestCanceledProbeDoesNotBlameRuntime(t *testing.T) {
	l, path := testPoolListener(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	probe := func(net.Conn) error {
		cancel()
		return errUnexpectedReply
	}
	err := waitForPool(ctx, path, time.Second, probe, l)
	require.ErrorIs(t, err, context.Canceled)
	assert.NotErrorIs(t, err, errUnexpectedReply)
}

func TestListenerVerifiesSocketAccess(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Run("wrong group", func(t *testing.T) {
			l, path := testPoolListener(t)
			require.NoError(t, os.Lchown(path, -1, os.Getegid()+1))
			require.ErrorContains(t, l.verify(path), "group")
		})
	}
	for _, mode := range []os.FileMode{0o600, 0o666} {
		t.Run(mode.String(), func(t *testing.T) {
			l, path := testPoolListener(t)
			require.NoError(t, os.Chmod(path, mode))
			require.ErrorContains(t, l.verify(path), "mode")
		})
	}
}
