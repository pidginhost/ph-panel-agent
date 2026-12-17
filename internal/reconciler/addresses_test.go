package reconciler_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/reconciler"
)

func TestReconcileWaitsForPendingAddressRecipient(t *testing.T) {
	var applied []string
	p := &outcomeProvisioner{recordingProvisioner: recordingProvisioner{name: "system"}, apply: func(_ context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
		applied = append(applied, ti.ID)
		return &provisioner.Result{}, nil
	}}
	alice := &agentv1.Tenant{Id: "alice", Username: "alice", Addresses: &agentv1.TenantAddresses{Ips: []string{"198.51.100.10"}}}
	bob := &agentv1.Tenant{Id: "bob", Username: "bob"}
	orch, store := outcomeFixture(t, p, alice, bob)
	current, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	bob.Addresses, alice.Addresses = alice.Addresses, nil
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{alice, bob}}
	_, err = orchestrator.AdmitAddresses(store, current, desired, alice.Id, bob.Id)
	require.NoError(t, err)
	// A crash after Bob's reload but before the save leaves Alice in
	// stored state. Reapply Bob without the IP before restoring Alice.
	for _, want := range [][]string{{"bob"}, {"alice", "bob"}} {
		applied = nil
		r, err := reconciler.New(orch, store, time.Hour, nil)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		r.ObserveFullPass(func(int, int, time.Duration) { cancel() })
		r.Run(ctx)
		cancel()
		require.Equal(t, want, applied)
	}
}

func TestReconcileCompletesPendingAddressRelease(t *testing.T) {
	const ip = "198.51.100.10"
	failure := errors.New("reload failed")
	p := &outcomeProvisioner{recordingProvisioner: recordingProvisioner{name: "system"}, apply: func(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
		return nil, failure
	}}
	alice := &agentv1.Tenant{Id: "alice", Username: "alice", Addresses: &agentv1.TenantAddresses{Ips: []string{ip}}}
	orch, store := outcomeFixture(t, p, alice)
	current, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	alice.Addresses = nil
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{alice}}
	_, err = orchestrator.AdmitAddresses(store, current, desired, alice.Id)
	require.NoError(t, err)
	require.NoError(t, orchestrator.SaveTenantDesiredState(store, desired, alice.Id))
	for _, pending := range []bool{true, false} {
		r, err := reconciler.New(orch, store, time.Hour, nil)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		r.ObserveFullPass(func(int, int, time.Duration) { cancel() })
		r.Run(ctx)
		cancel()
		held, err := orchestrator.DedicatedAddresses(store)
		require.NoError(t, err)
		_, reserved := held[netip.MustParseAddr(ip)]
		require.Equal(t, pending, reserved)
		failure = nil
	}
}
