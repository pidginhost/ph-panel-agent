package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type healthCapture struct {
	mu     sync.Mutex
	events []HealthEvent
}

func (c *healthCapture) EmitRuntimeProgress(ProgressEvent) {}

func (c *healthCapture) EmitRuntimeHealth(e HealthEvent) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return true
}

func (c *healthCapture) snapshot() []HealthEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]HealthEvent(nil), c.events...)
}

func (c *healthCapture) types() []string {
	var out []string
	for _, e := range c.snapshot() {
		out = append(out, e.Type)
	}
	return out
}

func healthTestProvisioner(t *testing.T, dir string, store *state.Store, emitter EventEmitter) *Provisioner {
	t.Helper()
	socketDir := filepath.Join(dir, "sockets")
	require.NoError(t, os.MkdirAll(socketDir, 0o755))
	require.NoError(t, os.Chmod(socketDir, 0o755))
	defs := map[string]*Definition{
		"node": {
			Name: "node",
			Versions: []VersionDef{{
				ID:          "22",
				Binary:      "/usr/bin/node",
				Args:        []string{"{{.Entrypoint}}"},
				SocketType:  "unix",
				SocketPath:  "{{.SocketDir}}/{{.Username}}.sock",
				HealthCheck: HealthCheckDef{Type: "none"},
			}},
		},
	}
	return NewProvisioner(defs, socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"),
		"", nil, NewFakeLauncher(), store).WithEventEmitter(emitter)
}

func healthTestTenant(t *testing.T, dir string) *provisioner.TenantInfo {
	t.Helper()
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		UID:      5001,
		GID:      5001,
		Runtime:  provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0o755))
	return tenant
}

// The degraded record lives in the state store, so the agent process that
// replaces a crashed or restarted one still reports the recovery. Without
// it the panel would keep the tenant's runtime down forever.
func TestRuntimeRecoveryIsReportedAcrossAgentRestart(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "state.db"))
	require.NoError(t, err)
	defer store.Close()
	tenant := healthTestTenant(t, dir)

	before := &healthCapture{}
	healthTestProvisioner(t, dir, store, before).markDegraded(tenant.ID, tenant.Username, "node", "22")
	degraded := before.snapshot()
	require.Len(t, degraded, 1)
	assert.Equal(t, EventRuntimeDegraded, degraded[0].Type)
	assert.Equal(t, tenant.ID, degraded[0].TenantID)
	assert.Equal(t, "22", degraded[0].Version)

	after := &healthCapture{}
	restarted := healthTestProvisioner(t, dir, store, after)
	ctx := context.Background()
	_, err = restarted.Provision(ctx, tenant)
	require.NoError(t, err)
	_, err = restarted.Provision(ctx, tenant)
	require.NoError(t, err)

	recovered := after.snapshot()
	require.Len(t, recovered, 1, "a recovery is reported once")
	assert.Equal(t, EventRuntimeRecovered, recovered[0].Type)
	assert.Equal(t, tenant.ID, recovered[0].TenantID)
	assert.Equal(t, tenant.Username, recovered[0].Username)

	_, err = restarted.Deprovision(ctx, tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{EventRuntimeRecovered}, after.types())
}

// A suspended, removed or static tenant has no runtime to restart, so a
// degraded record must not outlive the change.
func TestSuspendAndDeprovisionResolveDegradedRuntime(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(p *Provisioner, tenant *provisioner.TenantInfo) error
	}{
		{name: "suspend", stop: func(p *Provisioner, tenant *provisioner.TenantInfo) error {
			_, err := p.Suspend(context.Background(), tenant)
			return err
		}},
		{name: "deprovision", stop: func(p *Provisioner, tenant *provisioner.TenantInfo) error {
			_, err := p.Deprovision(context.Background(), tenant)
			return err
		}},
		{name: "static runtime", stop: func(p *Provisioner, tenant *provisioner.TenantInfo) error {
			static := *tenant
			static.Runtime.Runtime = "static"
			_, err := p.Provision(context.Background(), &static)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := state.Open(filepath.Join(dir, "state.db"))
			require.NoError(t, err)
			defer store.Close()
			tenant := healthTestTenant(t, dir)
			capture := &healthCapture{}
			p := healthTestProvisioner(t, dir, store, capture)

			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			p.markDegraded(tenant.ID, tenant.Username, "node", "22")
			require.NoError(t, tc.stop(p, tenant))

			assert.Equal(t, []string{EventRuntimeDegraded, EventRuntimeRecovered}, capture.types())
		})
	}
}

func TestStaticRuntimeStopsPoolsBeforeRecovery(t *testing.T) {
	for _, runtimeName := range []string{"", "static", "no-process"} {
		t.Run(runtimeName, func(t *testing.T) {
			dir := t.TempDir()
			store, err := state.Open(filepath.Join(dir, "state.db"))
			require.NoError(t, err)
			defer store.Close()
			tenant := healthTestTenant(t, dir)
			capture := &healthCapture{}
			p := healthTestProvisioner(t, dir, store, capture)
			p.defs["no-process"] = &Definition{Name: "no-process", Versions: []VersionDef{{ID: "22", SocketType: "none"}}}
			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			defer func() {
				_, err := p.Deprovision(context.Background(), tenant)
				assert.NoError(t, err)
			}()
			proc := p.launcher.(*FakeLauncher).LastProcess()
			p.markDegraded(tenant.ID, tenant.Username, "node", "22")
			tenant.Runtime.Runtime = runtimeName
			result, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, 1, result.Changed)
			assert.True(t, proc.Killed(), "static recovery requires stopping the previous runtime")
			assert.False(t, p.poolsRunning(tenant.ID))
			assert.Equal(t, []string{EventRuntimeDegraded, EventRuntimeRecovered}, capture.types())
		})
	}
}

type rejectingHealthEmitter struct {
	healthCapture
	reject bool
}

func (e *rejectingHealthEmitter) EmitRuntimeHealth(event HealthEvent) bool {
	if e.reject {
		return false
	}
	return e.healthCapture.EmitRuntimeHealth(event)
}

func TestRuntimeRecoveryRetainsRecordUntilEnqueued(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("disabled=%t", disabled), func(t *testing.T) {
			dir := t.TempDir()
			store, err := state.Open(filepath.Join(dir, "state.db"))
			require.NoError(t, err)
			defer store.Close()
			tenant := healthTestTenant(t, dir)
			emitter := &rejectingHealthEmitter{}
			p := healthTestProvisioner(t, dir, store, emitter)
			p.markDegraded(tenant.ID, tenant.Username, "node", "22")
			emitter.reject = true
			if disabled {
				p.WithEventEmitter(nil)
			}
			tenant.Runtime.Runtime = "static"
			_, err = p.Provision(context.Background(), tenant)
			if disabled {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			marked, err := store.Get(degradedBucket, tenant.ID)
			require.NoError(t, err)
			require.NotNil(t, marked)
			assert.Equal(t, []string{EventRuntimeDegraded}, emitter.types())

			emitter.reject = false
			p.WithEventEmitter(emitter)
			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			marked, err = store.Get(degradedBucket, tenant.ID)
			require.NoError(t, err)
			assert.Nil(t, marked)
			assert.Equal(t, []string{EventRuntimeDegraded, EventRuntimeRecovered}, emitter.types())
		})
	}
}

func TestRuntimeHealthFailsClosedOnStateFailure(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "state.db"))
	require.NoError(t, err)
	tenant := healthTestTenant(t, dir)
	capture := &healthCapture{}
	p := healthTestProvisioner(t, dir, store, capture)
	require.NoError(t, store.Close())
	p.markDegraded(tenant.ID, tenant.Username, "node", "22")
	assert.Empty(t, capture.snapshot(), "a degraded event needs a durable recovery record")
	tenant.Runtime.Runtime = "static"
	_, err = p.Provision(context.Background(), tenant)
	require.Error(t, err, "failed recovery persistence must remain retryable")
}

func TestStaticRuntimeCleanupFailurePreservesAlert(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "state.db"))
	require.NoError(t, err)
	defer store.Close()
	tenant := healthTestTenant(t, dir)
	capture := &healthCapture{}
	p := healthTestProvisioner(t, dir, store, capture)
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	defer func() {
		_, err := p.Deprovision(context.Background(), tenant)
		assert.NoError(t, err)
	}()
	p.markDegraded(tenant.ID, tenant.Username, "node", "22")
	// A non-empty directory cannot be removed as a pool config file.
	blocked := filepath.Join(dir, "blocked")
	require.NoError(t, os.Mkdir(blocked, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(blocked, "child"), nil, 0o600))
	p.supervisors[tenant.ID][singlePoolKey].confPath = blocked
	tenant.Runtime.Runtime = "static"
	_, err = p.Provision(context.Background(), tenant)
	require.Error(t, err)
	marked, err := store.Get(degradedBucket, tenant.ID)
	require.NoError(t, err)
	require.NotNil(t, marked)
	assert.Equal(t, []string{EventRuntimeDegraded}, capture.types())

	require.NoError(t, os.Remove(filepath.Join(blocked, "child")))
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{EventRuntimeDegraded, EventRuntimeRecovered}, capture.types())
}
