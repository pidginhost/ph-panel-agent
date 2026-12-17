package server_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func TestApplyChangeDomainDeleteRemovesForwarders(t *testing.T) {
	for _, tc := range []struct {
		name             string
		keepOtherDomains bool
		rejected         *agentv1.EmailForwarder
	}{
		{name: "last domain"},
		{name: "other domains remain", keepOtherDomains: true},
		{name: "rejected legacy source", rejected: &agentv1.EmailForwarder{Source: "o'brien@own.example", Destination: "ops@elsewhere.example"}},
		{name: "rejected destination injection", rejected: &agentv1.EmailForwarder{Source: "other@own.example", Destination: "ops@elsewhere.example\n@victim.example ops@elsewhere.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			dataDir := t.TempDir()
			exec := platform.NewMockExecutor()
			exec.Register("postmap", platform.CmdResult{}, nil)
			exec.Register("systemctl", platform.CmdResult{}, nil)
			reg := provisioner.NewRegistry()
			reg.Register(mail.NewProvisioner(exec, dataDir))
			orch := orchestrator.New(reg, t.TempDir(), false, false, false)
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer store.Close()
			client, cleanup := startProvisioningClient(t, orch, store, nil)
			defer cleanup()

			tenant := &agentv1.Tenant{
				Id: "t1", Username: "alice", Status: "active",
				Domains: []*agentv1.Domain{{Name: "own.example"}},
				Forwarders: []*agentv1.EmailForwarder{
					{Source: "Sales@Own.Example", Destination: "ops@elsewhere.example"},
					{Source: "@own.example", Destination: "ops@elsewhere.example"},
				},
			}
			var remaining []*agentv1.EmailForwarder
			if tc.keepOtherDomains {
				for _, domain := range []string{"other.example", "sub.own.example", "notown.example"} {
					tenant.Domains = append(tenant.Domains, &agentv1.Domain{Name: domain})
					remaining = append(remaining, &agentv1.EmailForwarder{Source: "sales@" + domain, Destination: "sales@own.example"})
				}
				tenant.Forwarders = append(tenant.Forwarders, remaining...)
			}
			result, err := client.SyncState(ctx, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{tenant}})
			require.NoError(t, err)
			require.True(t, result.Success, "%v", result.Results)

			if tc.rejected != nil {
				before, err := os.ReadFile(filepath.Join(dataDir, "aliases"))
				require.NoError(t, err)
				rejected, err := client.ApplyChange(ctx, &agentv1.ChangeRequest{
					TenantId: "t1", Type: agentv1.ChangeType_CREATE,
					Change: &agentv1.ChangeRequest_Forwarder{Forwarder: tc.rejected},
				})
				require.NoError(t, err)
				require.False(t, rejected.Success)
				assert.Contains(t, rejected.Message, "virtual_alias_maps")
				after, err := os.ReadFile(filepath.Join(dataDir, "aliases"))
				require.NoError(t, err)
				assert.Equal(t, string(before), string(after))
			}

			deleted, err := client.ApplyChange(ctx, &agentv1.ChangeRequest{
				TenantId: "t1", Type: agentv1.ChangeType_DELETE,
				Change: &agentv1.ChangeRequest_Domain{Domain: &agentv1.Domain{Name: "own.example"}},
			})
			require.NoError(t, err)
			assert.True(t, deleted.Success, deleted.Message)
			loaded, err := orchestrator.LoadDesiredState(store)
			require.NoError(t, err)
			require.Len(t, loaded.Tenants, 1)
			assert.Len(t, loaded.Tenants[0].Forwarders, len(remaining))
			want := ""
			for _, fwd := range remaining {
				want += fwd.Source + "\t" + fwd.Destination + "\n"
			}
			for _, path := range []string{"aliases", "tenants/alice/virtual_alias_maps"} {
				body, err := os.ReadFile(filepath.Join(dataDir, path))
				require.NoError(t, err)
				assert.Equal(t, want, string(body), path)
			}
		})
	}
}

func TestForwarderDestinationsReachMailMaps(t *testing.T) {
	dataDir := t.TempDir()
	exec := platform.NewMockExecutor()
	exec.Register("postmap", platform.CmdResult{}, nil)
	exec.Register("systemctl", platform.CmdResult{}, nil)
	reg := provisioner.NewRegistry()
	reg.Register(mail.NewProvisioner(exec, dataDir))
	orch := orchestrator.New(reg, t.TempDir(), false, false, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	client, cleanup := startProvisioningClient(t, orch, store, nil)
	t.Cleanup(cleanup)

	result, err := client.SyncState(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t1", Username: "alice", Status: "active",
		Domains:    []*agentv1.Domain{{Name: "example.com"}},
		Forwarders: []*agentv1.EmailForwarder{{Source: "sales@example.com", Destination: "first@example.com"}},
	}}})
	require.NoError(t, err)
	require.True(t, result.Success, "%v", result.Results)

	for _, step := range []struct {
		kind        agentv1.ChangeType
		destination string
		want        string
		count       int
		success     bool
	}{
		{agentv1.ChangeType_CREATE, "second@example.com", "sales@example.com\tfirst@example.com,second@example.com\n", 2, true},
		{agentv1.ChangeType_DELETE, "unknown@example.com", "sales@example.com\tfirst@example.com,second@example.com\n", 2, false},
		{agentv1.ChangeType_DELETE, "second@example.com", "sales@example.com\tfirst@example.com\n", 1, true},
		{agentv1.ChangeType_DELETE, "first@example.com", "", 0, true},
	} {
		changed, err := client.ApplyChange(t.Context(), &agentv1.ChangeRequest{
			TenantId: "t1", Type: step.kind,
			Change: &agentv1.ChangeRequest_Forwarder{Forwarder: &agentv1.EmailForwarder{
				Source: "sales@example.com", Destination: step.destination,
			}},
		})
		require.NoError(t, err)
		require.Equal(t, step.success, changed.Success, changed.Message)
		loaded, err := orchestrator.LoadDesiredState(store)
		require.NoError(t, err)
		require.Len(t, loaded.Tenants, 1)
		require.Len(t, loaded.Tenants[0].Forwarders, step.count)
		for _, path := range []string{"aliases", "tenants/alice/virtual_alias_maps"} {
			body, err := os.ReadFile(filepath.Join(dataDir, path))
			require.NoError(t, err)
			assert.Equal(t, step.want, string(body), path)
		}
	}
}

func TestTenantResyncUpdatesMailVerification(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	exec := platform.NewMockExecutor()
	exec.Register("postmap", platform.CmdResult{}, nil)
	exec.Register("systemctl", platform.CmdResult{}, nil)
	reg := provisioner.NewRegistry()
	reg.Register(mail.NewProvisioner(exec, dataDir))
	orch := orchestrator.New(reg, t.TempDir(), false, false, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	tenant := &agentv1.Tenant{
		Id: "t1", Username: "alice", Status: "active",
		Domains:    []*agentv1.Domain{{Name: "own.example", DocumentRoot: "public_html"}},
		Forwarders: []*agentv1.EmailForwarder{{Source: "@own.example", Destination: "ops@example.net"}},
	}
	result, err := client.SyncState(ctx, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{tenant}})
	require.NoError(t, err)
	require.True(t, result.Success)
	for _, unverified := range []bool{true, false} {
		change, err := client.ApplyChange(ctx, &agentv1.ChangeRequest{
			TenantId: tenant.Id, Type: agentv1.ChangeType_CREATE,
			Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
				Id: tenant.Id, Username: tenant.Username,
				Domains: []*agentv1.Domain{{Name: "own.example", MailUnverified: unverified}},
			}},
		})
		require.NoError(t, err)
		require.True(t, change.Success, change.Message)
		state, err := orchestrator.LoadDesiredState(store)
		require.NoError(t, err)
		domain := state.Tenants[0].Domains[0]
		assert.Equal(t, unverified, domain.MailUnverified)
		assert.Equal(t, "public_html", domain.DocumentRoot)
		aliases, err := os.ReadFile(filepath.Join(dataDir, "aliases"))
		require.NoError(t, err)
		assert.Equal(t, unverified, len(aliases) == 0)
	}
}
