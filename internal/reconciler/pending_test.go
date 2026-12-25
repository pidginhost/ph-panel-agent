package reconciler_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/reconciler"
)

// The live tenant converges on every pass. The unfinished removal is a pass
// of its own: it is reported while it fails and forgotten once it works.
func TestReconcileCompletesUnfinishedRemoval(t *testing.T) {
	failing, live, removals := true, 0, 0
	p := &outcomeProvisioner{recordingProvisioner: recordingProvisioner{name: "system"}, apply: func(_ context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
		if len(ti.RemovedDomains) == 0 {
			live++
			return &provisioner.Result{}, nil
		}
		removals++
		if failing {
			return nil, errors.New("site is stuck")
		}
		return &provisioner.Result{}, nil
	}}
	orch, store := outcomeFixture(t, p, &agentv1.Tenant{Id: "t1", Username: "alice", Status: "active", Domains: []*agentv1.Domain{{Name: "old.example.com"}}})
	before, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	after := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}}}
	require.NoError(t, orchestrator.FinishChange(store, before, after, "t1", false))

	for pass, want := range []struct{ failed, removals int }{{1, 1}, {0, 2}, {0, 2}} {
		r, err := reconciler.New(orch, store, time.Hour, nil)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		failed := -1
		r.ObserveFullPass(func(_, n int, _ time.Duration) { failed = n; cancel() })
		r.Run(ctx)
		cancel()
		require.Equal(t, pass+1, live)
		require.Equal(t, want.failed, failed)
		require.Equal(t, want.removals, removals)
		failing = false
	}
}

func TestPendingSiteKeepsAddressUntilRemoved(t *testing.T) {
	const ip = "192.0.2.1"
	p := &outcomeProvisioner{recordingProvisioner: recordingProvisioner{name: "system"}, apply: func(_ context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
		if len(ti.RemovedDomains) > 0 {
			return nil, errors.New("old listener still serving")
		}
		return &provisioner.Result{}, nil
	}}
	orch, store := outcomeFixture(t, p, &agentv1.Tenant{Id: "t1", Username: "alice", Addresses: &agentv1.TenantAddresses{Ips: []string{ip}}, Domains: []*agentv1.Domain{{Name: "old.example.com"}}})
	before, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	after := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice"}}}
	_, err = orchestrator.AdmitAddresses(store, before, after, "t1")
	require.NoError(t, err)
	require.NoError(t, orchestrator.FinishChange(store, before, after, "t1", false))
	r, err := reconciler.New(orch, store, time.Hour, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r.ObserveFullPass(func(int, int, time.Duration) { cancel() })
	r.Run(ctx)
	next := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t2", Username: "bob", Addresses: &agentv1.TenantAddresses{Ips: []string{ip}}}}}
	_, err = orchestrator.AdmitAddresses(store, after, next, "t2")
	require.ErrorIs(t, err, orchestrator.ErrAddressConflict)
}
