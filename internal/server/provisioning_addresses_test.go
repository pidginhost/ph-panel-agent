package server_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type addressProbe struct {
	noopProvisioner
	mu   sync.Mutex
	last *provisioner.TenantAddresses
	runs int
}

func (p *addressProbe) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last, p.runs = t.Addresses, p.runs+1
	return &provisioner.Result{Changed: 1}, nil
}

func newAddressHarness(t *testing.T, initial *agentv1.DesiredState) (agentv1.ProvisioningServiceClient, *state.Store, *addressProbe) {
	t.Helper()
	probe := &addressProbe{noopProvisioner: noopProvisioner{name: "system"}}
	reg := provisioner.NewRegistry()
	reg.Register(probe)
	orch := orchestrator.New(reg, "/home", true, false, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })
	if initial != nil {
		require.NoError(t, orchestrator.SaveDesiredState(store, initial))
	}
	client, cleanup := startProvisioningClient(t, orch, store, nil)
	t.Cleanup(cleanup)
	return client, store, probe
}

func TestTenantUpdateMergesDedicatedAddresses(t *testing.T) {
	dedicated := &agentv1.TenantAddresses{Ips: []string{"198.51.100.10", "2001:db8::10"}, HeloName: "mx1.example.com", DefaultDomain: "example.com"}
	client, store, probe := newAddressHarness(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	})
	update := func(a *agentv1.TenantAddresses) {
		t.Helper()
		res, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
			TenantId: "t1", Type: agentv1.ChangeType_UPDATE,
			Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "t1", Addresses: a, Limits: &agentv1.ResourceLimits{PidsMax: uint32(probe.runs + 10)}}},
		})
		require.NoError(t, err)
		require.True(t, res.Success, res.Message)
	}
	stored := func() *agentv1.TenantAddresses {
		ds, err := orchestrator.LoadDesiredState(store)
		require.NoError(t, err)
		return ds.Tenants[0].GetAddresses()
	}

	update(dedicated)
	assert.True(t, proto.Equal(dedicated, stored()))
	require.NotNil(t, probe.last)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8::10")}, probe.last.IPs)
	assert.Equal(t, "mx1.example.com", probe.last.HELOName)
	assert.Equal(t, "example.com", probe.last.DefaultDomain)

	update(nil)
	assert.True(t, proto.Equal(dedicated, stored()), "an update without addresses keeps them")

	update(&agentv1.TenantAddresses{})
	assert.Empty(t, stored().GetIps(), "an empty message releases the addresses")
	assert.Nil(t, probe.last)
}

func TestDedicatedAddressRejectionPreservesState(t *testing.T) {
	initial := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "kept", Username: "bob", Status: "active", Addresses: &agentv1.TenantAddresses{Ips: []string{"198.51.100.10"}}},
		{Id: "t1", Username: "alice", Status: "active"},
	}}
	for _, tc := range []struct {
		name string
		a    *agentv1.TenantAddresses
		want string
	}{
		{"held by another account", &agentv1.TenantAddresses{Ips: []string{"198.51.100.10"}}, "held by tenants"},
		{"not an address", &agentv1.TenantAddresses{Ips: []string{"198.51.100.300"}}, "not a global unicast IP"},
		{"loopback", &agentv1.TenantAddresses{Ips: []string{"127.0.0.2"}}, "not a global unicast IP"},
		{"link local", &agentv1.TenantAddresses{Ips: []string{"fe80::1"}}, "not a global unicast IP"},
		{"not canonical", &agentv1.TenantAddresses{Ips: []string{"2001:DB8::10"}}, "not a global unicast IP"},
		{"two of a family", &agentv1.TenantAddresses{Ips: []string{"198.51.100.11", "198.51.100.12"}}, "more than one"},
		{"bad helo", &agentv1.TenantAddresses{Ips: []string{"198.51.100.11"}, HeloName: "mx1 smtp_bind_address=1"}, "not a DNS name"},
		{"bad default domain", &agentv1.TenantAddresses{Ips: []string{"198.51.100.11"}, DefaultDomain: "a;b"}, "not a DNS name"},
	} {
		t.Run(tc.name+"/apply", func(t *testing.T) {
			client, store, probe := newAddressHarness(t, initial)
			res, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
				TenantId: "t1", Type: agentv1.ChangeType_UPDATE,
				Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "t1", Addresses: tc.a}},
			})
			require.NoError(t, err)
			assert.False(t, res.Success)
			assert.Contains(t, res.Message, tc.want)
			assert.Zero(t, probe.runs)
			stored, err := orchestrator.LoadDesiredState(store)
			require.NoError(t, err)
			assert.True(t, proto.Equal(initial, stored))
		})
		t.Run(tc.name+"/sync", func(t *testing.T) {
			client, store, probe := newAddressHarness(t, initial)
			desired := proto.Clone(initial).(*agentv1.DesiredState)
			desired.Tenants[1].Addresses = tc.a
			_, err := client.SyncState(context.Background(), desired)
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Contains(t, err.Error(), tc.want)
			assert.Zero(t, probe.runs)
			stored, err := orchestrator.LoadDesiredState(store)
			require.NoError(t, err)
			assert.True(t, proto.Equal(initial, stored))
		})
	}
}

func TestDedicatedAddressMovesBetweenAccountsInOneSync(t *testing.T) {
	client, store, _ := newAddressHarness(t, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "a", Username: "alice", Status: "active", Addresses: &agentv1.TenantAddresses{Ips: []string{"198.51.100.10"}}},
		{Id: "b", Username: "bob", Status: "active"},
	}})
	res, err := client.SyncState(context.Background(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "a", Username: "alice", Status: "active"},
		{Id: "b", Username: "bob", Status: "active", Addresses: &agentv1.TenantAddresses{Ips: []string{"198.51.100.10"}}},
	}})
	require.NoError(t, err)
	assert.True(t, res.Success)
	ds, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	for _, tn := range ds.Tenants {
		if tn.Id == "b" {
			assert.Equal(t, []string{"198.51.100.10"}, tn.GetAddresses().GetIps())
		} else {
			assert.Empty(t, tn.GetAddresses().GetIps())
		}
	}
}
