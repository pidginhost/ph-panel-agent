package runtime_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

func TestReconcileRequiresCurrentRuntimeToAnswer(t *testing.T) {
	check := runtime.HealthCheckDef{Type: "socket_connect", Timeout: "250ms"}
	for _, tc := range []struct {
		name    string
		restart bool
	}{
		{name: "enable checks on an existing process"},
		{name: "new process on the same socket", restart: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := shortTempDir(t)
			socketDir := sharedSocketDir(t, dir)
			path := filepath.Join(socketDir, "alice", "alice.sock")
			launcher := newServingLauncher(t, path, false)
			initial := check
			if !tc.restart {
				initial = runtime.HealthCheckDef{Type: "none"}
				launcher.reply = fcgiValuesResult // Node must answer HTTP.
			}
			p := runtime.NewProvisioner(nodeSocketDefs(initial), socketDir, filepath.Join(dir, "runtime"),
				filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			tenant := nodeTenant(t, dir, 5001, 5001)
			ctx := context.Background()
			t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
			_, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			fd := launcher.base.LastRequest().ExtraFiles[0]
			if tc.restart {
				launcher.reply = fcgiValuesResult
				launcher.base.LastProcess().SimulateExit(errors.New("crash"))
				require.Eventually(t, func() bool { return launcher.base.Launches() == 2 }, 5*time.Second, 10*time.Millisecond)
				require.Same(t, fd, launcher.base.LastRequest().ExtraFiles[0])
			} else {
				p.SetDefinitions(nodeSocketDefs(check))
			}

			// Start records the request just before the supervisor publishes the process.
			require.Eventually(t, func() bool {
				_, err = p.Provision(ctx, tenant)
				return err == nil || !strings.Contains(err.Error(), "is restarting")
			}, 3*time.Second, 10*time.Millisecond)
			require.ErrorContains(t, err, "health check failed")
			assert.True(t, launcher.base.LastProcess().Killed())
			_, err = fd.Stat()
			assert.ErrorIs(t, err, os.ErrClosed)
			assert.NoFileExists(t, path)
		})
	}
}

// A process restarted after a crash inherits the backlog queued while it was
// down, so it can be too busy to answer the first probe. Reconciliation then
// reports the pool as not ready, but keeps it serving: killing it would drop
// every queued request and start the same cycle again.
func TestRestartedBusyPoolKeepsRunning(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	path := filepath.Join(socketDir, "alice", "alice.sock")
	launcher := newServingLauncher(t, path, false)
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "250ms"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := nodeTenant(t, dir, 5001, 5001)
	ctx := context.Background()
	t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
	_, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	fd := launcher.base.LastRequest().ExtraFiles[0]

	launcher.silent = true
	launcher.base.LastProcess().SimulateExit(errors.New("crash"))
	require.Eventually(t, func() bool { return launcher.base.Launches() == 2 }, 5*time.Second, 10*time.Millisecond)
	require.Eventually(t, func() bool {
		_, err = p.Provision(ctx, tenant)
		return err == nil || !strings.Contains(err.Error(), "is restarting")
	}, 3*time.Second, 10*time.Millisecond)
	require.ErrorContains(t, err, "not ready", "the pool is reported until it answers")
	assert.False(t, launcher.base.LastProcess().Killed(), "a busy restarted pool keeps serving its queue")
	_, err = fd.Stat()
	assert.NoError(t, err)
	assert.FileExists(t, path)
}

func TestCanceledReconcileKeepsVerifiedPool(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	path := filepath.Join(socketDir, "alice", "alice.sock")
	launcher := newServingLauncher(t, path, false)
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "1s"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := nodeTenant(t, dir, 5001, 5001)
	ctx := context.Background()
	t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
	_, err := p.Provision(ctx, tenant)
	require.NoError(t, err)

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = p.Provision(canceled, tenant)
	require.ErrorIs(t, err, context.Canceled)
	assert.False(t, launcher.base.LastProcess().Killed())
	assert.Equal(t, 1, launcher.base.Launches())
	assert.FileExists(t, path)
}

func TestCrashBeforeFirstReplyClosesFailedListener(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	launcher := runtime.NewFakeLauncher()
	emitter := &healthStartedEmitter{started: make(chan struct{}, 1)}
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "500ms"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil).WithEventEmitter(emitter)
	tenant := nodeTenant(t, dir, 5001, 5001)
	ctx := context.Background()
	t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
	done := make(chan error, 1)
	go func() {
		_, err := p.Provision(ctx, tenant)
		done <- err
	}()
	select {
	case <-emitter.started:
		launcher.LastProcess().SimulateExit(errors.New("crash"))
	case <-time.After(5 * time.Second):
		t.Fatal("health check did not start")
	}
	require.ErrorContains(t, <-done, "health check failed")
	assertListenersClosed(t, launcher.Requests())
	assert.NoFileExists(t, filepath.Join(socketDir, "alice", "alice.sock"))
}

// A pool whose workers are all busy leaves new connections in the backlog,
// so it cannot answer a probe either. Reconciliation must not take that for
// a dead pool and kill the requests it is serving: an unchanged pool is only
// checked for its socket identity.
func TestUnchangedBusyPoolKeepsRunning(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	path := filepath.Join(socketDir, "alice", "alice.sock")
	launcher := newServingLauncher(t, path, false)
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "250ms"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := nodeTenant(t, dir, 5001, 5001)
	ctx := context.Background()
	t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
	_, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	fd := launcher.base.LastRequest().ExtraFiles[0]
	launcher.close() // every worker busy: nothing accepts

	_, err = p.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.False(t, launcher.base.LastProcess().Killed(), "a busy pool keeps serving its requests")
	assert.Equal(t, 1, launcher.base.Launches())
	_, err = fd.Stat()
	assert.NoError(t, err, "the listener and its queued connections stay")
	assert.FileExists(t, path)
}

// An unchanged pool whose socket name no longer holds its listener is
// replaced, whatever its health check type.
func TestUnchangedPoolStillNeedsAListener(t *testing.T) {
	for _, check := range []string{"socket_connect", "none"} {
		t.Run(check, func(t *testing.T) {
			dir := shortTempDir(t)
			socketDir := sharedSocketDir(t, dir)
			path := filepath.Join(socketDir, "alice", "alice.sock")
			launcher := newServingLauncher(t, path, false)
			p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: check, Timeout: "250ms"}),
				socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			tenant := nodeTenant(t, dir, 5001, 5001)
			ctx := context.Background()
			t.Cleanup(func() { _, err := p.Deprovision(ctx, tenant); assert.NoError(t, err) })
			_, err := p.Provision(ctx, tenant)
			require.NoError(t, err)
			fd := launcher.base.LastRequest().ExtraFiles[0]
			launcher.close()
			require.NoError(t, os.Remove(path))
			_, err = p.Provision(ctx, tenant)
			require.Error(t, err)
			assert.True(t, launcher.base.LastProcess().Killed())
			_, err = fd.Stat()
			assert.ErrorIs(t, err, os.ErrClosed)
			assert.NoFileExists(t, path)
		})
	}
}
