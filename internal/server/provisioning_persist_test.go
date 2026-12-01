package server_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// failingSuspendProvisioner succeeds at everything except Suspend, so a
// suspend converge reports partial failure (Success=false) — modeling a node
// where a sibling provisioner (ssl/dns/mail) errors during a status change.
type failingSuspendProvisioner struct{ name string }

func (f *failingSuspendProvisioner) Name() string { return f.name }
func (f *failingSuspendProvisioner) Provision(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (f *failingSuspendProvisioner) Deprovision(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (f *failingSuspendProvisioner) Suspend(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return nil, errors.New("suspend failed")
}
func (f *failingSuspendProvisioner) Resume(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (f *failingSuspendProvisioner) Validate(context.Context) error { return nil }

// TestApplyChange_PersistsStatusOnPartialFailure guards the fix for drift
// generator #1: even when a provisioner fails during a status-change
// ApplyChange (result.Success=false), the applied desired status MUST still be
// persisted. Otherwise the stored status strands out of lockstep with the
// (partly-applied) physical state, and a later same-status push becomes a
// no-op transition so Suspend()/Resume() never re-fires.
func TestApplyChange_PersistsStatusOnPartialFailure(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	reg.Register(&failingSuspendProvisioner{name: "web"}) // fails on Suspend
	reg.Register(&noopProvisioner{name: "ssl"})
	orch := orchestrator.New(reg, "/home", true, true, false)

	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck
	idempo, err := state.NewIdempotency(store, time.Hour)
	require.NoError(t, err)

	// Active tenant WITH a domain so the "web" provisioner is required and runs.
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Domains: []*agentv1.Domain{{Name: "alice.test"}},
		}},
	}))

	srv := server.NewInsecureWithProvisioning(
		server.Info{AgentID: "t", Hostname: "t", OS: "t", Version: "dev"}, orch, store, idempo)
	conn, stop := startBufconnServer(t, srv)
	defer stop()
	defer conn.Close() //nolint:errcheck
	client := agentv1.NewProvisioningServiceClient(conn)

	resp, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId:    "t1",
		Type:        agentv1.ChangeType_UPDATE,
		OperationId: "op-suspend-1",
		Change:      &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "t1", Status: "suspended"}},
	})
	require.NoError(t, err) // RPC itself succeeds; the change reports failure
	require.False(t, resp.Success, "web Suspend fails, so ChangeResult.Success must be false")

	// The applied status must be persisted despite the partial failure.
	ds, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, ds.Tenants, 1)
	assert.Equal(t, "suspended", ds.Tenants[0].Status,
		"applied status must be persisted even on partial provisioner failure (no stranded state)")
}
