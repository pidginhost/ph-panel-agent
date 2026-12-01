package server

import (
	"context"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/backup"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// gatedProvisioner records every call as "<action>:<username>" in call
// order. hold makes the first call for one key block until the test
// releases it, which is how these tests pin a slow provisioning step
// (a cold ACME issuance, say) at an exact point.
type gatedProvisioner struct {
	name  string
	mu    sync.Mutex
	calls []string
	gates map[string]*provisionGate
}

type provisionGate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	used    bool
}

// open lets the held call continue. Safe to call more than once, so a
// failing test's cleanup can release every gate without tracking state.
func (g *provisionGate) open() { g.once.Do(func() { close(g.release) }) }

func (p *gatedProvisioner) openAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, g := range p.gates {
		g.open()
	}
}

func newGatedProvisioner(name string) *gatedProvisioner {
	return &gatedProvisioner{name: name, gates: make(map[string]*provisionGate)}
}

func (p *gatedProvisioner) hold(key string) *provisionGate {
	p.mu.Lock()
	defer p.mu.Unlock()
	g := &provisionGate{entered: make(chan struct{}), release: make(chan struct{})}
	p.gates[key] = g
	return g
}

func (p *gatedProvisioner) record(action string, t *provisioner.TenantInfo) {
	key := action + ":" + t.Username
	p.mu.Lock()
	p.calls = append(p.calls, key)
	g := p.gates[key]
	if g != nil && g.used {
		g = nil
	} else if g != nil {
		g.used = true
	}
	p.mu.Unlock()
	if g != nil {
		close(g.entered)
		<-g.release
	}
}

func (p *gatedProvisioner) snapshot() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

func (p *gatedProvisioner) Name() string { return p.name }
func (p *gatedProvisioner) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.record("provision", t)
	return &provisioner.Result{Changed: 1}, nil
}
func (p *gatedProvisioner) Deprovision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.record("deprovision", t)
	return &provisioner.Result{Changed: 1}, nil
}
func (p *gatedProvisioner) Suspend(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.record("suspend", t)
	return &provisioner.Result{Changed: 1}, nil
}
func (p *gatedProvisioner) Resume(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.record("resume", t)
	return &provisioner.Result{Changed: 1}, nil
}
func (p *gatedProvisioner) Validate(context.Context) error { return nil }

// newSerializationService wires a provisioning service over a fresh store
// seeded with tenants. Only the system provisioner is required for
// tenants without domains, runtimes or mail, so the gated system
// provisioner sees every lifecycle call.
func newSerializationService(t *testing.T, baseCtx context.Context, tenants ...*agentv1.Tenant) (*provisioningService, *state.Store, *gatedProvisioner) {
	t.Helper()
	sys := newGatedProvisioner("system")
	t.Cleanup(sys.openAll) // never leave a goroutine parked on a gate
	reg := provisioner.NewRegistry()
	reg.Register(sys)
	orch := orchestrator.New(reg, "/home", true, true, false)

	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	if len(tenants) > 0 {
		require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tenants}))
	}

	svc := newProvisioningService(orch, store, nil).withBaseContext(baseCtx)
	return svc, store, sys
}

func storedTenant(t *testing.T, store *state.Store, id string) *agentv1.Tenant {
	t.Helper()
	ds, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.NotNil(t, ds)
	for _, tn := range ds.Tenants {
		if tn.Id == id {
			return tn
		}
	}
	return nil
}

func tenantUpdate(id string, update *agentv1.Tenant) *agentv1.ChangeRequest {
	update.Id = id
	return &agentv1.ChangeRequest{
		TenantId: id,
		Type:     agentv1.ChangeType_UPDATE,
		Change:   &agentv1.ChangeRequest_Tenant{Tenant: update},
	}
}

func applyAsync(svc *provisioningService, req *agentv1.ChangeRequest) <-chan *agentv1.ChangeResult {
	out := make(chan *agentv1.ChangeResult, 1)
	go func() {
		res, err := svc.ApplyChange(context.Background(), req)
		if err != nil {
			res = &agentv1.ChangeResult{Success: false, Message: err.Error()}
		}
		out <- res
	}()
	return out
}

// TestApplyChange_SlowTenantKeepsConcurrentSuspend is the lost-update
// regression: tenant B's change is slow (a cold ACME issuance) and tenant A
// is suspended while it is in flight. B's save must not write back its stale
// snapshot of A, or A's suspension disappears and the reconciler would
// provision A as active again.
func TestApplyChange_SlowTenantKeepsConcurrentSuspend(t *testing.T) {
	svc, store, sys := newSerializationService(t, context.Background(),
		&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
		&agentv1.Tenant{Id: "tb", Username: "bob", Status: "active"},
	)
	slow := sys.hold("provision:bob")

	bDone := applyAsync(svc, tenantUpdate("tb", &agentv1.Tenant{
		Limits: &agentv1.ResourceLimits{PidsMax: 150},
	}))
	<-slow.entered // B has read the desired state and is provisioning

	aRes, err := svc.ApplyChange(context.Background(), tenantUpdate("ta", &agentv1.Tenant{Status: "suspended"}))
	require.NoError(t, err)
	require.True(t, aRes.Success, aRes.Message)

	slow.open()
	bRes := <-bDone
	require.True(t, bRes.Success, bRes.Message)

	alice := storedTenant(t, store, "ta")
	require.NotNil(t, alice)
	assert.Equal(t, "suspended", alice.Status,
		"tenant B's save dropped tenant A's concurrent suspension")
	bob := storedTenant(t, store, "tb")
	require.NotNil(t, bob)
	require.NotNil(t, bob.Limits)
	assert.Equal(t, uint32(150), bob.Limits.PidsMax, "tenant B's own change must persist")
}

// TestApplyChange_SlowTenantKeepsConcurrentDelete covers the other half of
// the lost update: a tenant deleted while another tenant's slow change is in
// flight must stay deleted, or the next reconcile re-provisions it.
func TestApplyChange_SlowTenantKeepsConcurrentDelete(t *testing.T) {
	svc, store, sys := newSerializationService(t, context.Background(),
		&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
		&agentv1.Tenant{Id: "tb", Username: "bob", Status: "active"},
	)
	slow := sys.hold("provision:bob")

	bDone := applyAsync(svc, tenantUpdate("tb", &agentv1.Tenant{
		Limits: &agentv1.ResourceLimits{PidsMax: 150},
	}))
	<-slow.entered

	aRes, err := svc.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "ta",
		Type:     agentv1.ChangeType_DELETE,
		Change:   &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "ta"}},
	})
	require.NoError(t, err)
	require.True(t, aRes.Success, aRes.Message)

	slow.open()
	require.True(t, (<-bDone).Success)

	assert.Nil(t, storedTenant(t, store, "ta"), "tenant B's save resurrected deleted tenant A")
	assert.NotNil(t, storedTenant(t, store, "tb"))
}

// TestApplyChange_TenantCreateWithoutRequestIDPersistsPayloadTenant pins
// that a tenant CREATE addressed only by its payload id is locked and saved
// under that id.
func TestApplyChange_TenantCreateWithoutRequestIDPersistsPayloadTenant(t *testing.T) {
	svc, store, _ := newSerializationService(t, context.Background(),
		&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
	)

	res, err := svc.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		Type:   agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "tc", Username: "carol", Status: "active"}},
	})
	require.NoError(t, err)
	require.True(t, res.Success, res.Message)

	assert.NotNil(t, storedTenant(t, store, "tc"))
	assert.NotNil(t, storedTenant(t, store, "ta"))
}

// TestApplyChange_TenantCreateWithoutRequestIDWaitsForTenantLock pins that
// the payload id, not the empty request id, selects the tenant lock: a CREATE
// for a tenant whose UPDATE is in flight must queue behind it.
func TestApplyChange_TenantCreateWithoutRequestIDWaitsForTenantLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, store, sys := newSerializationService(t, context.Background(),
			&agentv1.Tenant{Id: "tc", Username: "carol", Status: "active"},
		)
		slow := sys.hold("provision:carol")

		updateDone := applyAsync(svc, tenantUpdate("tc", &agentv1.Tenant{
			Limits: &agentv1.ResourceLimits{PidsMax: 150},
		}))
		<-slow.entered

		createDone := applyAsync(svc, &agentv1.ChangeRequest{
			Type: agentv1.ChangeType_CREATE,
			Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
				Id: "tc", Username: "carol", Status: "active",
				Limits: &agentv1.ResourceLimits{PidsMax: 300},
			}},
		})
		synctest.Wait()
		select {
		case res := <-createDone:
			t.Fatalf("CREATE finished while the tenant's UPDATE was in flight: %v", res)
		default:
		}

		slow.open()
		synctest.Wait()
		require.True(t, received(t, updateDone, "UPDATE").Success)
		require.True(t, received(t, createDone, "CREATE").Success)

		carol := storedTenant(t, store, "tc")
		require.NotNil(t, carol)
		require.NotNil(t, carol.Limits)
		assert.Equal(t, uint32(300), carol.Limits.PidsMax, "the CREATE ran after the UPDATE, so its limits win")
	})
}

// TestApplyChange_LockWaitEndsOnShutdown pins that a change queued behind a
// busy tenant stops waiting when the agent shuts down, instead of acquiring
// the lock afterwards and provisioning on a canceled lifetime. A panel-side
// cancel does not end the wait (see executeApplyChange).
func TestApplyChange_LockWaitEndsOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		baseCtx, shutdown := context.WithCancel(context.Background())
		svc, store, sys := newSerializationService(t, baseCtx,
			&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
		)

		unlock, err := svc.store.TenantLocks().Lock(context.Background(), "ta")
		require.NoError(t, err)
		defer unlock()

		rpcCtx, cancelRPC := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := svc.ApplyChange(rpcCtx, tenantUpdate("ta", &agentv1.Tenant{Status: "suspended"}))
			errCh <- err
		}()
		synctest.Wait()

		cancelRPC() // the panel gave up; the queued change must still wait
		synctest.Wait()
		select {
		case err := <-errCh:
			t.Fatalf("a panel cancel ended the lock wait: %v", err)
		default:
		}

		shutdown()
		synctest.Wait()
		err = received(t, errCh, "ApplyChange after shutdown")
		require.Error(t, err)
		assert.Equal(t, codes.Unavailable, status.Code(err))
		assert.Empty(t, sys.snapshot(), "no provisioning may run after shutdown ended the wait")
		assert.Equal(t, "active", storedTenant(t, store, "ta").Status)
	})
}

// TestTenantRPCsStopWaitingWhenCallerCancels pins that BackupTenant and
// RestoreTenant, which run on the caller's context, give up their place in
// the tenant queue when that context ends.
func TestTenantRPCsStopWaitingWhenCallerCancels(t *testing.T) {
	for _, tc := range []struct {
		name string
		call func(context.Context, *provisioningService) error
	}{
		{"BackupTenant", func(ctx context.Context, svc *provisioningService) error {
			_, err := svc.BackupTenant(ctx, &agentv1.BackupTenantRequest{TenantId: "ta", Username: "alice"})
			return err
		}},
		{"RestoreTenant", func(ctx context.Context, svc *provisioningService) error {
			_, err := svc.RestoreTenant(ctx, &agentv1.RestoreTenantRequest{TenantId: "ta", SnapshotId: testSnapshotID})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, _, _ := newSerializationService(t, context.Background(),
					&agentv1.Tenant{Id: "ta", Username: "alice", Status: "suspended"},
				)
				runner := &countingBackupRunner{}
				svc = svc.withBackupRunner(runner)

				unlock, err := svc.store.TenantLocks().Lock(context.Background(), "ta")
				require.NoError(t, err)
				defer unlock()

				ctx, cancel := context.WithCancel(context.Background())
				errCh := make(chan error, 1)
				go func() { errCh <- tc.call(ctx, svc) }()
				synctest.Wait()

				cancel()
				synctest.Wait()
				err = received(t, errCh, tc.name+" after cancel")
				require.Error(t, err)
				assert.Equal(t, codes.Canceled, status.Code(err))
				assert.Zero(t, runner.calls(), "the backup runner must not run for a caller that gave up")
			})
		})
	}
}

// TestSyncState_KeepsTenantCreatedDuringSync pins that a full SyncState
// only persists the tenants it holds. A tenant created by ApplyChange while
// the sync was provisioning is not part of the sync's snapshot and must
// survive the sync's save.
func TestSyncState_KeepsTenantCreatedDuringSync(t *testing.T) {
	svc, store, sys := newSerializationService(t, context.Background(),
		&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
	)
	slow := sys.hold("provision:bob")

	syncDone := make(chan *agentv1.SyncResult, 1)
	go func() {
		res, err := svc.SyncState(context.Background(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
			{Id: "ta", Username: "alice", Status: "active"},
			{Id: "tb", Username: "bob", Status: "active"},
		}})
		if err != nil {
			res = &agentv1.SyncResult{Success: false}
		}
		syncDone <- res
	}()
	<-slow.entered

	cRes, err := svc.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "tc",
		Type:     agentv1.ChangeType_CREATE,
		Change:   &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "tc", Username: "carol", Status: "active"}},
	})
	require.NoError(t, err)
	require.True(t, cRes.Success, cRes.Message)

	slow.open()
	require.True(t, (<-syncDone).Success)

	assert.NotNil(t, storedTenant(t, store, "ta"))
	assert.NotNil(t, storedTenant(t, store, "tb"), "the sync's own tenant must persist")
	assert.NotNil(t, storedTenant(t, store, "tc"), "SyncState's save dropped a tenant created during the sync")
}

// TestSyncState_WaitsForInFlightTenantChange pins that SyncState takes the
// tenant locks before it reads current state. With tenant B's change in
// flight the sync must not start provisioning; once B's change lands the
// sync diffs against it, so what it persists matches what it applied.
func TestSyncState_WaitsForInFlightTenantChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, store, sys := newSerializationService(t, context.Background(),
			&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
			&agentv1.Tenant{Id: "tb", Username: "bob", Status: "active"},
		)
		slow := sys.hold("provision:bob")

		bDone := applyAsync(svc, tenantUpdate("tb", &agentv1.Tenant{
			Limits: &agentv1.ResourceLimits{PidsMax: 150},
		}))
		<-slow.entered

		desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
			{Id: "ta", Username: "alice", Status: "suspended"},
			{Id: "tb", Username: "bob", Status: "active"},
		}}
		syncDone := make(chan *agentv1.SyncResult, 1)
		go func() {
			res, err := svc.SyncState(context.Background(), desired)
			if err != nil {
				res = &agentv1.SyncResult{Success: false}
			}
			syncDone <- res
		}()
		synctest.Wait()
		assert.NotContains(t, sys.snapshot(), "suspend:alice",
			"SyncState provisioned while tenant B's change was still in flight")

		slow.open()
		synctest.Wait()
		require.True(t, received(t, bDone, "tenant B change").Success)
		require.True(t, received(t, syncDone, "SyncState").Success)

		assert.Equal(t, "suspended", storedTenant(t, store, "ta").Status)
		// The sync ran after B's change, saw its limits and put tenant B
		// back to the synced definition, both on the host and in store.
		bob := storedTenant(t, store, "tb")
		assert.Nil(t, bob.Limits)
		calls := sys.snapshot()
		assert.Equal(t, 2, countOf(calls, "provision:bob"),
			"the sync must re-provision tenant B from the state B's change left behind")
	})
}

// TestSyncState_LockWaitHonoursCallerContext pins that SyncState, which is
// not detached from its RPC, stops waiting for busy tenants when the caller
// gives up.
func TestSyncState_LockWaitHonoursCallerContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, store, sys := newSerializationService(t, context.Background(),
			&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
		)
		unlock, err := svc.store.TenantLocks().Lock(context.Background(), "ta")
		require.NoError(t, err)
		defer unlock()

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := svc.SyncState(ctx, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				{Id: "ta", Username: "alice", Status: "suspended"},
			}})
			errCh <- err
		}()
		synctest.Wait()

		cancel()
		synctest.Wait()
		err = received(t, errCh, "SyncState after cancel")
		require.Error(t, err)
		assert.Equal(t, codes.Canceled, status.Code(err))
		assert.Empty(t, sys.snapshot())
		assert.Equal(t, "active", storedTenant(t, store, "ta").Status)
	})
}

// countingBackupRunner counts every runner call so a test can prove none
// happened.
type countingBackupRunner struct{ n atomic.Int32 }

func (r *countingBackupRunner) calls() int32 { return r.n.Load() }
func (r *countingBackupRunner) InitRepo(context.Context) (bool, error) {
	r.n.Add(1)
	return false, nil
}
func (r *countingBackupRunner) Backup(context.Context, backup.TenantSpec) (*backup.Result, string, error) {
	r.n.Add(1)
	return &backup.Result{SnapshotID: "snap-1"}, "", nil
}
func (r *countingBackupRunner) Restore(context.Context, backup.TenantSpec, string) (string, error) {
	r.n.Add(1)
	return "", nil
}
func (r *countingBackupRunner) Forget(context.Context, string) (bool, error) {
	r.n.Add(1)
	return false, nil
}

// received returns the value already sent on ch and fails the test when
// nothing is there. Call it after synctest.Wait, so a goroutine that is still
// blocked fails the test instead of deadlocking the bubble.
func received[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	default:
		t.Fatalf("%s: still blocked", what)
		var zero T
		return zero
	}
}

func countOf(items []string, want string) int {
	n := 0
	for _, it := range items {
		if it == want {
			n++
		}
	}
	return n
}

// TestSyncState_RefusesUnreadableState pins that SyncState does not treat an
// unreadable stored state as a first sync: database admission needs every
// tenant's recorded names, so nothing is provisioned or overwritten.
func TestSyncState_RefusesUnreadableState(t *testing.T) {
	svc, store, sys := newSerializationService(t, context.Background())
	garbage := []byte{0xff, 0xff, 0xff}
	require.NoError(t, store.Set("desired_state", "current", garbage))

	_, err := svc.SyncState(context.Background(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "ta", Username: "alice", Status: "active"},
	}})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Empty(t, sys.snapshot())
	raw, err := store.Get("desired_state", "current")
	require.NoError(t, err)
	assert.Equal(t, garbage, raw)
}
