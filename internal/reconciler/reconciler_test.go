package reconciler_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/reconciler"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type recordingProvisioner struct {
	name    string
	mu      sync.Mutex
	actions []string
}

func (r *recordingProvisioner) Name() string { return r.name }
func (r *recordingProvisioner) Provision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.actions = append(r.actions, "provision:"+tenant.Username)
	return &provisioner.Result{Changed: 1}, nil
}
func (r *recordingProvisioner) Deprovision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.actions = append(r.actions, "deprovision:"+tenant.Username)
	return &provisioner.Result{Changed: 1}, nil
}
func (r *recordingProvisioner) Suspend(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.actions = append(r.actions, "suspend:"+tenant.Username)
	return &provisioner.Result{Changed: 1}, nil
}
func (r *recordingProvisioner) Resume(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.actions = append(r.actions, "resume:"+tenant.Username)
	return &provisioner.Result{Changed: 1}, nil
}
func (r *recordingProvisioner) Validate(_ context.Context) error { return nil }

func (r *recordingProvisioner) getActions() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := make([]string, len(r.actions))
	copy(cp, r.actions)
	return cp
}

func TestReconcilerRunsOnTick(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	// Save desired state with one tenant
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}
	require.NoError(t, orchestrator.SaveDesiredState(store, desired))

	r, err := reconciler.New(orch, store, 50*time.Millisecond, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	// Wait for at least one reconciliation tick
	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done // Wait for Run to return before reading actions

	assert.Contains(t, systemProv.getActions(), "provision:alice")
}

// TestReconcilerRunsOnEntry pins the contract that a reconcile pass
// fires the moment Run is invoked, not just on the first ticker tick.
// A 30-min default interval used to leave fresh agents stuck for
// half an hour whenever an ApplyChange landed before its required
// provisioner was registered (e.g. runtime registry not yet loaded);
// the immediate-on-entry pass makes a service restart the canonical
// recovery action.
func TestReconcilerRunsOnEntry(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}
	require.NoError(t, orchestrator.SaveDesiredState(store, desired))

	// Interval set far longer than the test runs — if the on-entry
	// pass is missing the test will see an empty action list because
	// the ticker never fires.
	r, err := reconciler.New(orch, store, 1*time.Hour, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	// Generous slack for the synchronous reconcile to land.
	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done

	assert.Contains(t, systemProv.getActions(), "provision:alice",
		"reconciler did not run an immediate pass on entry")
}

func TestFullPassTiming(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}}}))
	reg := provisioner.NewRegistry()
	reg.Register(&recordingProvisioner{name: "system"})
	orch := orchestrator.New(reg, "/home", true, false, false)
	r, err := reconciler.New(orch, store, time.Hour, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	called := false
	r.ObserveFullPass(func(accounts, failed int, d time.Duration) {
		called = true
		assert.Equal(t, 1, accounts)
		assert.Zero(t, failed)
		assert.Positive(t, d)
		cancel()
	})
	r.Run(ctx)
	require.True(t, called)
}

func TestReconcilerSkipsWhenNoState(t *testing.T) {
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	// No saved state -- reconciler should be a no-op
	r, err := reconciler.New(orch, store, 50*time.Millisecond, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		r.Run(ctx)
		close(done)
	}()

	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done // Wait for Run to return before reading actions

	assert.Empty(t, systemProv.getActions())
}

// captureEmitter collects events for assertion in tests.
type captureEmitter struct {
	mu     sync.Mutex
	events []control.Event
}

func (c *captureEmitter) Emit(e control.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func (c *captureEmitter) snapshot() []control.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]control.Event, len(c.events))
	copy(out, c.events)
	return out
}

func TestReconcilerEmitsDriftFixedEvent(t *testing.T) {
	// Every reconcile tick: the recording provisioner reports Changed:1
	// per tenant, so the reconciler treats that as drift and emits a
	// drift_fixed event. This mirrors real-world behaviour where a
	// provisioner is idempotent but reports what it touched.
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}
	require.NoError(t, orchestrator.SaveDesiredState(store, desired))

	emitter := &captureEmitter{}
	r, err := reconciler.New(orch, store, 30*time.Millisecond, emitter)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()

	require.Eventually(t, func() bool {
		return len(emitter.snapshot()) >= 1
	}, 1*time.Second, 5*time.Millisecond, "expected at least one drift_fixed event")

	cancel()
	<-done

	events := emitter.snapshot()
	require.NotEmpty(t, events)
	assert.Equal(t, "drift_fixed", events[0].Type)
	assert.Equal(t, "info", events[0].Severity)
	assert.NotEmpty(t, events[0].Message)
	assert.Contains(t, events[0].Metadata, "changes")
}

func TestReconcilerNilEmitterDoesNotPanic(t *testing.T) {
	// Belt-and-braces: a nil emitter is explicitly supported and must
	// never cause a panic even when drift-inducing conditions exist.
	systemProv := &recordingProvisioner{name: "system"}
	reg := provisioner.NewRegistry()
	reg.Register(systemProv)
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}))

	r, err := reconciler.New(orch, store, 30*time.Millisecond, nil)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()

	// Give the loop time to tick at least once.
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
}

func TestReconcilerNoEventOnEmptyState(t *testing.T) {
	// When there is no desired state the reconciler returns early
	// without calling the orchestrator. It MUST NOT emit a
	// drift_fixed event in that case — "nothing to do" is not drift.
	reg := provisioner.NewRegistry()
	reg.Register(&recordingProvisioner{name: "system"})
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	emitter := &captureEmitter{}
	r, err := reconciler.New(orch, store, 30*time.Millisecond, emitter)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()

	time.Sleep(150 * time.Millisecond)
	cancel()
	<-done

	assert.Empty(t, emitter.snapshot(),
		"no desired state means no drift events")
}

func TestNewReconciler_RejectsInvalidArgs(t *testing.T) {
	orch := orchestrator.New(provisioner.NewRegistry(), "/home", false, false, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	cases := []struct {
		name     string
		orch     *orchestrator.Orchestrator
		store    *state.Store
		interval time.Duration
	}{
		{"nil orch", nil, store, time.Second},
		{"nil store", orch, nil, time.Second},
		{"zero interval", orch, store, 0},
		{"negative interval", orch, store, -time.Second},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			_, err := reconciler.New(tc.orch, tc.store, tc.interval, nil)
			require.Error(t, err)
		})
	}
}
