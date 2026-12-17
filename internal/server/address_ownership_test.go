package server_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const dedicatedIP = "198.51.100.10"

func ipAccount(id string, ips ...string) *agentv1.Tenant {
	return &agentv1.Tenant{Id: id, Username: id, Status: "active", Addresses: &agentv1.TenantAddresses{Ips: ips}}
}

func assignIP(id string, ips ...string) *agentv1.ChangeRequest {
	return &agentv1.ChangeRequest{TenantId: id, Type: agentv1.ChangeType_UPDATE, Change: &agentv1.ChangeRequest_Tenant{Tenant: ipAccount(id, ips...)}}
}

type ipStage struct {
	noopProvisioner
	apply func(*provisioner.TenantInfo) error
}

func (p *ipStage) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, p.apply(t)
}

func addressClient(t *testing.T, apply func(*provisioner.TenantInfo) error, initial ...*agentv1.Tenant) (agentv1.ProvisioningServiceClient, *state.Store) {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: initial}))
	reg := provisioner.NewRegistry()
	reg.Register(&ipStage{noopProvisioner: noopProvisioner{name: "system"}, apply: apply})
	client, stop := startProvisioningClient(t, orchestrator.New(reg, "/home", true, false, false), store, nil)
	t.Cleanup(stop)
	return client, store
}

func TestDedicatedAddressConcurrentAdmission(t *testing.T) {
	for _, full := range []bool{false, true} {
		name := "apply"
		if full {
			name = "sync"
		}
		t.Run(name, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			client, store := addressClient(t, func(ti *provisioner.TenantInfo) error {
				if ti.ID == "alice" {
					close(entered)
					<-release
				}
				return nil
			})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			first := make(chan error, 1)
			go func() {
				r, err := client.ApplyChange(ctx, assignIP("alice", dedicatedIP))
				if err == nil && !r.Success {
					err = errors.New(r.Message)
				}
				first <- err
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if full {
				_, err := client.SyncState(ctx, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{ipAccount("bob", dedicatedIP)}})
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
			} else {
				r, err := client.ApplyChange(ctx, assignIP("bob", dedicatedIP))
				require.NoError(t, err)
				assert.False(t, r.Success)
			}
			unblock()
			require.NoError(t, <-first)
			ds, err := orchestrator.LoadDesiredState(store)
			require.NoError(t, err)
			require.Len(t, ds.Tenants, 1)
			assert.Equal(t, "alice", ds.Tenants[0].Id)
		})
	}
}

func TestDedicatedAddressSwapWithdrawsFirst(t *testing.T) {
	const second = "198.51.100.11"
	owners := map[string]string{dedicatedIP: "alice", second: "bob"}
	client, _ := addressClient(t, func(ti *provisioner.TenantInfo) error {
		ip, ok := ti.Addresses.IPv4()
		if other := owners[ip.String()]; ok && other != "" && other != ti.ID {
			return errors.New("duplicate listener")
		}
		for addr, id := range owners {
			if id == ti.ID {
				delete(owners, addr)
			}
		}
		if ok {
			owners[ip.String()] = ti.ID
		}
		return nil
	}, ipAccount("alice", dedicatedIP), ipAccount("bob", second))
	res, err := client.SyncState(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{ipAccount("bob", dedicatedIP), ipAccount("alice", second)}})
	require.NoError(t, err)
	require.True(t, res.Success, res.Results)
	assert.Equal(t, map[string]string{dedicatedIP: "bob", second: "alice"}, owners)
}

func TestDedicatedAddressFailedRelease(t *testing.T) {
	var attempts int
	client, _ := addressClient(t, func(ti *provisioner.TenantInfo) error {
		if ti.ID == "alice" {
			attempts++
			if attempts == 1 {
				return errors.New("reload failed")
			}
		}
		return nil
	}, ipAccount("alice", dedicatedIP), ipAccount("bob"))
	change := func(want bool, id string, ips ...string) {
		t.Helper()
		res, err := client.ApplyChange(t.Context(), assignIP(id, ips...))
		require.NoError(t, err)
		require.Equal(t, want, res.Success, res.Message)
	}
	change(false, "alice")
	change(false, "bob", dedicatedIP)
	change(true, "alice")
	require.Equal(t, 2, attempts)
	change(true, "bob", dedicatedIP)
}

func TestDedicatedAddressRefusedOwner(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	alice, bob := ipAccount("alice", dedicatedIP), ipAccount("bob")
	alice.Runtime = &agentv1.RuntimeConfig{Runtime: "static"}
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{alice, bob}}))
	bob.Runtime = alice.Runtime
	bob.Addresses.Ips = []string{dedicatedIP}
	client, stop := startProvisioningClient(t, orchestrator.New(provisioner.NewRegistry(), "/home", false, false, false).WithStaticProfile(), store, nil)
	defer stop()
	_, err = client.SyncState(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{ipAccount("alice"), bob}})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}
