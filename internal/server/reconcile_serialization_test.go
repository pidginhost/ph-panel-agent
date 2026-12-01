package server_test

import (
	"context"
	"path/filepath"
	"slices"
	"sync"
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

// These tests run the real drift reconciler next to real ApplyChange RPCs
// on one orchestrator and store, the wiring cmd/agent uses.

// gatedProvisioner records every call as "<action>:<username>" in call
// order. hold makes the first call for one key block until the gate opens.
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

func (g *provisionGate) open() { g.once.Do(func() { close(g.release) }) }

func (p *gatedProvisioner) hold(key string) *provisionGate {
	p.mu.Lock()
	defer p.mu.Unlock()
	g := &provisionGate{entered: make(chan struct{}), release: make(chan struct{})}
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

type passEvents struct{ ch chan control.Event }

func (e *passEvents) Emit(ev control.Event) { e.ch <- ev }

type reconcileFixture struct {
	orch   *orchestrator.Orchestrator
	store  *state.Store
	sys    *gatedProvisioner
	client agentv1.ProvisioningServiceClient
}

func newReconcileFixture(t *testing.T, tenants ...*agentv1.Tenant) *reconcileFixture {
	t.Helper()
	sys := &gatedProvisioner{name: "system", gates: make(map[string]*provisionGate)}
	t.Cleanup(sys.openAll) // never leave a goroutine parked on a gate
	reg := provisioner.NewRegistry()
	reg.Register(sys)
	orch := orchestrator.New(reg, "/home", true, true, false)

	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tenants}))

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	t.Cleanup(cleanup)
	return &reconcileFixture{orch: orch, store: store, sys: sys, client: client}
}

// startReconciler runs the reconciler loop. The returned stop opens every
// gate, cancels the loop and waits for it to return.
func (f *reconcileFixture) startReconciler(t *testing.T, emitter reconciler.EventEmitter) (stop func()) {
	t.Helper()
	r, err := reconciler.New(f.orch, f.store, time.Hour, emitter)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	return func() {
		f.sys.openAll()
		cancel()
		<-done
	}
}

func (f *reconcileFixture) suspendAsync(id string) <-chan *agentv1.ChangeResult {
	out := make(chan *agentv1.ChangeResult, 1)
	go func() {
		res, err := f.client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
			TenantId: id,
			Type:     agentv1.ChangeType_UPDATE,
			Change:   &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: id, Status: "suspended"}},
		})
		if err != nil {
			res = &agentv1.ChangeResult{Success: false, Message: err.Error()}
		}
		out <- res
	}()
	return out
}

func (f *reconcileFixture) tenant(t *testing.T, id string) *agentv1.Tenant {
	t.Helper()
	ds, err := orchestrator.LoadDesiredState(f.store)
	require.NoError(t, err)
	for _, tn := range ds.GetTenants() {
		if tn.Id == id {
			return tn
		}
	}
	return nil
}

func receivedNow[T any](t *testing.T, ch <-chan T, what string) T {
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

// TestReconcile_TenantDeletedDuringPassIsNotReprovisioned: a tenant DELETE
// that lands while the pass is busy with an earlier tenant must not be
// followed by a Provision of the deleted tenant, which would recreate its
// user, home, vhost, pool and databases with nothing left to remove them.
func TestReconcile_TenantDeletedDuringPassIsNotReprovisioned(t *testing.T) {
	f := newReconcileFixture(t,
		&agentv1.Tenant{Id: "ta", Username: "alice", Status: "active"},
		&agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"},
	)
	slow := f.sys.hold("provision:alice")
	events := &passEvents{ch: make(chan control.Event, 4)}
	stop := f.startReconciler(t, events)
	defer stop()

	<-slow.entered // the pass has its snapshot and is busy with alice
	res, err := f.client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "tt",
		Type:     agentv1.ChangeType_DELETE,
		Change:   &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "tt"}},
	})
	require.NoError(t, err)
	require.True(t, res.Success, res.Message)

	slow.open()
	select {
	case ev := <-events.ch:
		require.Equal(t, "drift_fixed", ev.Type)
	case <-time.After(10 * time.Second):
		t.Fatal("reconcile pass did not finish")
	}

	calls := f.sys.snapshot()
	deleted := slices.Index(calls, "deprovision:tom")
	require.GreaterOrEqual(t, deleted, 0, "the DELETE must deprovision tom: %v", calls)
	assert.NotContains(t, calls[deleted:], "provision:tom",
		"the reconciler re-provisioned tom after the DELETE: %v", calls)
	assert.Nil(t, f.tenant(t, "tt"))
}

// TestReconcile_SuspendWaitsForInFlightReprovision: while the pass is
// re-provisioning a tenant as active, a suspend of that tenant must queue
// behind it, so the tenant ends suspended rather than whichever write lands
// last.
func TestReconcile_SuspendWaitsForInFlightReprovision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newReconcileFixture(t, &agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"})
		slow := f.sys.hold("provision:tom")
		stop := f.startReconciler(t, nil)
		defer stop()
		<-slow.entered

		suspended := f.suspendAsync("tt")
		synctest.Wait()
		assert.NotContains(t, f.sys.snapshot(), "suspend:tom",
			"the suspend ran while the reconciler was still provisioning tom")

		slow.open()
		synctest.Wait()
		require.True(t, receivedNow(t, suspended, "suspend").Success)

		assert.Equal(t, []string{"provision:tom", "suspend:tom"}, f.sys.snapshot())
		assert.Equal(t, "suspended", f.tenant(t, "tt").Status)
	})
}

// TestReconcile_WaitsForInFlightSuspend is the mirror case: a pass that
// reaches a tenant whose suspend is still in flight waits for it and then
// re-applies the suspended entry, never the stale active one.
func TestReconcile_WaitsForInFlightSuspend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newReconcileFixture(t, &agentv1.Tenant{Id: "tt", Username: "tom", Status: "active"})
		slow := f.sys.hold("suspend:tom")
		suspended := f.suspendAsync("tt")
		<-slow.entered

		stop := f.startReconciler(t, nil)
		defer stop()
		synctest.Wait()
		assert.NotContains(t, f.sys.snapshot(), "provision:tom",
			"the reconciler provisioned tom while its suspend was in flight")

		slow.open()
		synctest.Wait()
		require.True(t, receivedNow(t, suspended, "suspend").Success)

		assert.Equal(t, []string{"suspend:tom", "suspend:tom"}, f.sys.snapshot())
		assert.Equal(t, "suspended", f.tenant(t, "tt").Status)
	})
}
