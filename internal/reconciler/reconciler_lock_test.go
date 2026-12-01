package reconciler_test

import (
	"context"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/reconciler"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// gatedProvisioner records every call as "<action>:<username>" in call
// order. hold makes the first call for one key block until the test opens
// the gate, pinning a reconcile pass at an exact point.
type gatedProvisioner struct {
	name  string
	mu    sync.Mutex
	calls []string
	gates map[string]*gate
}

type gate struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	used    bool
}

func (g *gate) open() { g.once.Do(func() { close(g.release) }) }

func newGatedProvisioner(t *testing.T, name string) *gatedProvisioner {
	p := &gatedProvisioner{name: name, gates: make(map[string]*gate)}
	t.Cleanup(p.openAll) // never leave a goroutine parked on a gate
	return p
}

func (p *gatedProvisioner) hold(key string) *gate {
	p.mu.Lock()
	defer p.mu.Unlock()
	g := &gate{entered: make(chan struct{}), release: make(chan struct{})}
	p.gates[key] = g
	return g
}

func (p *gatedProvisioner) openAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, g := range p.gates {
		g.open()
	}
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

// passEmitter hands every event to the test, which uses the drift_fixed
// event a pass emits at its end to know the pass is over.
type passEmitter struct{ ch chan control.Event }

func (e *passEmitter) Emit(ev control.Event) { e.ch <- ev }

func newLockFixture(t *testing.T, sys *gatedProvisioner, tenants ...*agentv1.Tenant) (*orchestrator.Orchestrator, *state.Store) {
	t.Helper()
	reg := provisioner.NewRegistry()
	reg.Register(sys)
	orch := orchestrator.New(reg, "/home", true, true, false)

	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tenants}))
	return orch, store
}

// changeTenant persists one tenant's new entry the way ApplyChange does:
// under the tenant's lock, writing back only that tenant. A nil tenant
// deletes it.
func changeTenant(t *testing.T, store *state.Store, id string, tenant *agentv1.Tenant) {
	t.Helper()
	unlock, err := store.TenantLocks().Lock(context.Background(), id)
	require.NoError(t, err)
	defer unlock()
	next := &agentv1.DesiredState{}
	if tenant != nil {
		next.Tenants = []*agentv1.Tenant{tenant}
	}
	require.NoError(t, orchestrator.SaveTenantDesiredState(store, next, id))
}

func waitForPassEnd(t *testing.T, events *passEmitter) {
	t.Helper()
	select {
	case ev := <-events.ch:
		require.Equal(t, "drift_fixed", ev.Type, "pass ended with %+v", ev)
	case <-time.After(10 * time.Second):
		t.Fatal("reconcile pass did not finish")
	}
}

// TestReconcilerSkipsTenantDeletedDuringPass is the resurrection regression:
// a tenant deleted while the pass is busy with an earlier tenant must not be
// provisioned from the pass's stale snapshot, or its user, home, vhost, pool
// and databases come back with nothing left to remove them.
func TestReconcilerSkipsTenantDeletedDuringPass(t *testing.T) {
	sys := newGatedProvisioner(t, "system")
	orch, store := newLockFixture(t, sys,
		&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
		&agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"},
	)
	slow := sys.hold("provision:alice")
	events := &passEmitter{ch: make(chan control.Event, 4)}

	r, err := reconciler.New(orch, store, time.Hour, events)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	defer func() { sys.openAll(); cancel(); <-done }()

	<-slow.entered // the pass has its snapshot and is busy with alice
	changeTenant(t, store, "tt", nil)
	slow.open()
	waitForPassEnd(t, events)

	assert.NotContains(t, sys.snapshot(), "provision:tom",
		"the pass re-provisioned a tenant deleted after its snapshot")
}

// TestReconcilerUsesFreshTenantEntry pins that the pass applies the entry
// stored when it reaches a tenant, not the one in its snapshot: a tenant
// suspended mid-pass is re-suspended, never re-provisioned as active.
func TestReconcilerUsesFreshTenantEntry(t *testing.T) {
	sys := newGatedProvisioner(t, "system")
	orch, store := newLockFixture(t, sys,
		&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
		&agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"},
	)
	slow := sys.hold("provision:alice")
	events := &passEmitter{ch: make(chan control.Event, 4)}

	r, err := reconciler.New(orch, store, time.Hour, events)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	defer func() { sys.openAll(); cancel(); <-done }()

	<-slow.entered
	changeTenant(t, store, "tt", &agentv1.Tenant{Id: "tt", Username: "tom", Status: "suspended"})
	slow.open()
	waitForPassEnd(t, events)

	calls := sys.snapshot()
	assert.NotContains(t, calls, "provision:tom", "the pass un-suspended a tenant from its stale snapshot")
	assert.Contains(t, calls, "suspend:tom")
}

// TestReconcilerWaitsForTenantLock pins that the pass takes each tenant's
// lock before it reads and provisions the tenant, so it never runs next to an
// in-flight change for that tenant.
func TestReconcilerWaitsForTenantLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sys := newGatedProvisioner(t, "system")
		orch, store := newLockFixture(t, sys,
			&agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"},
		)

		// An in-flight change holds tom.
		unlock, err := store.TenantLocks().Lock(context.Background(), "tt")
		require.NoError(t, err)
		defer unlock()

		r, err := reconciler.New(orch, store, time.Hour, nil)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		defer func() { sys.openAll(); cancel(); synctest.Wait(); <-done }()

		synctest.Wait()
		assert.Empty(t, sys.snapshot(), "the pass provisioned a tenant whose change is in flight")

		// The change lands and releases the tenant.
		require.NoError(t, orchestrator.SaveTenantDesiredState(store, &agentv1.DesiredState{
			Tenants: []*agentv1.Tenant{{Id: "tt", Username: "tom", Status: "suspended"}},
		}, "tt"))
		unlock()
		synctest.Wait()

		assert.Equal(t, []string{"suspend:tom"}, sys.snapshot())
	})
}

// TestReconcilerDoesNotHoldOtherTenantsDuringProvisioning pins that the pass
// holds only the tenant it is working on: a slow provisioning step for one
// tenant must not block a change to another.
func TestReconcilerDoesNotHoldOtherTenantsDuringProvisioning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sys := newGatedProvisioner(t, "system")
		orch, store := newLockFixture(t, sys,
			&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
			&agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"},
		)
		slow := sys.hold("provision:alice")

		r, err := reconciler.New(orch, store, time.Hour, nil)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		defer func() { sys.openAll(); cancel(); synctest.Wait(); <-done }()
		<-slow.entered

		// While alice is being provisioned, tom is free and alice is held.
		var gotTom, gotAlice atomic.Bool
		aliceCtx, stopAlice := context.WithCancel(context.Background())
		defer stopAlice()
		lockDone := make(chan struct{})
		go func() {
			defer close(lockDone)
			if u, err := store.TenantLocks().Lock(context.Background(), "tt"); err == nil {
				gotTom.Store(true)
				u()
			}
			if u, err := store.TenantLocks().Lock(aliceCtx, "ta"); err == nil {
				gotAlice.Store(true)
				u()
			}
		}()
		synctest.Wait()
		assert.True(t, gotTom.Load(), "the pass held another tenant's lock while provisioning alice")
		assert.False(t, gotAlice.Load(), "the pass must hold alice while it provisions alice")

		stopAlice()
		synctest.Wait()
		<-lockDone
		slow.open()
	})
}

// TestReconcilerStopsWaitingOnShutdown pins that a pass queued behind a busy
// tenant ends on shutdown without provisioning or reporting a failure.
func TestReconcilerStopsWaitingOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sys := newGatedProvisioner(t, "system")
		orch, store := newLockFixture(t, sys,
			&agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"},
		)
		unlock, err := store.TenantLocks().Lock(context.Background(), "tt")
		require.NoError(t, err)
		defer unlock()

		emitter := &captureEmitter{}
		r, err := reconciler.New(orch, store, time.Hour, emitter)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		synctest.Wait()

		cancel()
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("Run kept waiting for a tenant lock after shutdown")
		}
		assert.Empty(t, sys.snapshot())
		assert.Empty(t, emitter.snapshot(), "shutdown is not a reconcile failure")
	})
}

// TestReconcilerReportsTenantLoadFailure pins that a pass whose per-tenant
// re-read fails reports reconcile_failed for that tenant, still reports the
// drift it already corrected, and provisions nothing from its stale list.
func TestReconcilerReportsTenantLoadFailure(t *testing.T) {
	sys := newGatedProvisioner(t, "system")
	orch, store := newLockFixture(t, sys,
		&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
		&agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"},
	)
	slow := sys.hold("provision:alice")
	events := &passEmitter{ch: make(chan control.Event, 4)}

	r, err := reconciler.New(orch, store, time.Hour, events)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	defer func() { sys.openAll(); cancel(); <-done }()

	<-slow.entered
	require.NoError(t, store.Set("desired_state", "current", []byte{0xff, 0xff, 0xff}))
	slow.open()

	var got []control.Event
	for len(got) < 2 {
		select {
		case ev := <-events.ch:
			got = append(got, ev)
		case <-time.After(10 * time.Second):
			t.Fatalf("pass did not report both outcomes, got %+v", got)
		}
	}
	require.Equal(t, "reconcile_failed", got[0].Type)
	assert.Equal(t, "load", got[0].Metadata["phase"])
	assert.Equal(t, "tt", got[0].Metadata["tenant"])
	assert.Equal(t, "drift_fixed", got[1].Type, "drift corrected before the failure must still be reported")
	assert.Equal(t, []string{"provision:alice"}, sys.snapshot())
}

// TestReconcilerChecksOwnershipAgainstEveryTenant: the pass re-applies one
// tenant at a time, but a database two tenants record must still be refused
// for both, as it was when the pass reconciled the whole state at once.
func TestReconcilerChecksOwnershipAgainstEveryTenant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sys := newGatedProvisioner(t, "system")
		dbProv := newGatedProvisioner(t, "db")
		reg := provisioner.NewRegistry()
		reg.Register(sys)
		reg.Register(dbProv)
		orch := orchestrator.New(reg, "/home", true, true, false)
		store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
			{Id: "ta", Username: "alice", Status: "active", Databases: []*agentv1.Database{{Name: "shop", Engine: "mariadb", Username: "alice_u"}}},
			{Id: "tt", Username: "tom", Status: "active", Databases: []*agentv1.Database{{Name: "shop", Engine: "mariadb", Username: "tom_u"}}},
		}}))

		r, err := reconciler.New(orch, store, time.Hour, nil)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); r.Run(ctx) }()
		synctest.Wait()
		cancel()
		<-done

		assert.Empty(t, dbProv.snapshot(), "a database two tenants record was re-provisioned")
	})
}
