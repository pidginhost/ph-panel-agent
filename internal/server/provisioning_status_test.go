package server_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type statusProbeProvisioner struct {
	noopProvisioner
	provisions atomic.Int32
	resumes    atomic.Int32
	resumeErr  error
}

func (p *statusProbeProvisioner) Provision(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.provisions.Add(1)
	return &provisioner.Result{}, nil
}

func (p *statusProbeProvisioner) Resume(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.resumes.Add(1)
	if p.resumeErr != nil {
		return nil, p.resumeErr
	}
	return &provisioner.Result{}, nil
}

func TestSyncStateResumesWithDefaultStatus(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    string
		resumeErr error
	}{
		{name: "explicit active", status: "active"},
		{name: "default active"},
		{name: "explicit active failure", status: "active", resumeErr: errors.New("resume failed")},
		{name: "default active failure", resumeErr: errors.New("resume failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := &statusProbeProvisioner{noopProvisioner: noopProvisioner{name: "system"}, resumeErr: tc.resumeErr}
			reg := provisioner.NewRegistry()
			reg.Register(probe)
			orch := orchestrator.New(reg, "/home", true, false, false)
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer store.Close()
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
				Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "suspended"}},
			}))
			client, cleanup := startProvisioningClient(t, orch, store, nil)
			defer cleanup()

			result, err := client.SyncState(context.Background(), &agentv1.DesiredState{
				Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: tc.status}},
			})
			require.NoError(t, err)
			assert.Equal(t, tc.resumeErr == nil, result.Success)
			assert.EqualValues(t, 1, probe.resumes.Load(), "resuming must unlock the account")
			assert.Zero(t, probe.provisions.Load(), "provisioning does not unlock an existing account")
			stored, err := orchestrator.LoadDesiredState(store)
			require.NoError(t, err)
			require.Len(t, stored.Tenants, 1)
			wantStatus := tc.status
			if tc.resumeErr != nil {
				wantStatus = "suspended"
			}
			assert.Equal(t, wantStatus, stored.Tenants[0].Status)
		})
	}
}

func TestTenantStatusRejectionPreservesState(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   agentv1.ChangeType
		existing bool
		sync     bool
	}{
		{name: "create", change: agentv1.ChangeType_CREATE},
		{name: "create merge", change: agentv1.ChangeType_CREATE, existing: true},
		{name: "update upsert", change: agentv1.ChangeType_UPDATE},
		{name: "update", change: agentv1.ChangeType_UPDATE, existing: true},
		{name: "sync", sync: true},
	} {
		for _, invalid := range []string{"deprovisioned", "unknown", "ACTIVE", " suspended ", "active\x00"} {
			t.Run(tc.name+"/"+invalid, func(t *testing.T) {
				probe := &statusProbeProvisioner{noopProvisioner: noopProvisioner{name: "system"}}
				reg := provisioner.NewRegistry()
				reg.Register(probe)
				orch := orchestrator.New(reg, "/home", true, false, false)
				store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
				require.NoError(t, err)
				defer store.Close()
				initial := &agentv1.DesiredState{
					Tenants: []*agentv1.Tenant{{Id: "kept", Username: "bob", Status: "active"}},
				}
				if tc.existing {
					initial.Tenants = append(initial.Tenants, &agentv1.Tenant{Id: "t1", Username: "alice", Status: "active"})
				}
				require.NoError(t, orchestrator.SaveDesiredState(store, initial))
				client, cleanup := startProvisioningClient(t, orch, store, nil)
				defer cleanup()
				tenant := &agentv1.Tenant{
					Id: "t1", Username: "alice", Status: invalid,
					Limits: &agentv1.ResourceLimits{MemoryMaxBytes: 1024},
				}

				if tc.sync {
					_, err = client.SyncState(context.Background(), &agentv1.DesiredState{
						Tenants: []*agentv1.Tenant{
							{Id: "new", Username: "carol", Status: "active"},
							tenant,
						},
					})
					require.Error(t, err)
					assert.Equal(t, codes.InvalidArgument, status.Code(err))
				} else {
					result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
						TenantId: "t1", Type: tc.change,
						Change: &agentv1.ChangeRequest_Tenant{Tenant: tenant},
					})
					require.NoError(t, err)
					assert.False(t, result.Success)
					assert.Contains(t, result.Message, "invalid tenant status")
				}
				assert.Zero(t, probe.provisions.Load())
				assert.Zero(t, probe.resumes.Load())
				stored, err := orchestrator.LoadDesiredState(store)
				require.NoError(t, err)
				assert.True(t, proto.Equal(initial, stored), "a rejected status must not change any tenant")
			})
		}
	}
}
