package server_test

import (
	"context"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// newListResourcesClient boots a minimal provisioning server against
// an in-memory tenant state and returns a wired gRPC client plus
// cleanup. Isolates the boilerplate from the per-test assertions.
func newListResourcesClient(t *testing.T, desired *agentv1.DesiredState) (agentv1.ProvisioningServiceClient, func()) {
	t.Helper()

	reg := provisioner.NewRegistry()
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)

	if desired != nil {
		require.NoError(t, orchestrator.SaveDesiredState(store, desired))
	}

	srv := server.NewInsecureWithProvisioning(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, orch, store, nil)
	conn, stopServer := startBufconnServer(t, srv)

	client := agentv1.NewProvisioningServiceClient(conn)
	cleanup := func() {
		_ = conn.Close()
		stopServer()
		_ = store.Close()
	}
	return client, cleanup
}

func TestListResources_EmptyState(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, nil)
	defer cleanup()

	resp, err := client.ListResources(context.Background(), &agentv1.ListResourcesRequest{})
	require.NoError(t, err)
	assert.Empty(t, resp.Resources, "empty state yields an empty list, not a tenant placeholder")
}

func TestListResources_SingleTenantNoResources(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	})
	defer cleanup()

	resp, err := client.ListResources(context.Background(), &agentv1.ListResourcesRequest{})
	require.NoError(t, err)
	require.Len(t, resp.Resources, 1)
	assert.Equal(t, "tenant", resp.Resources[0].ResourceType)
	assert.Equal(t, "t1", resp.Resources[0].ResourceId)
	assert.Equal(t, "t1", resp.Resources[0].TenantId,
		"tenant-type refs carry their own id in tenant_id for symmetric sort grouping")
}

func TestListResources_AllResourceTypes(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Domains: []*agentv1.Domain{
				{Name: "example.com", DocumentRoot: "/home/alice/public_html"},
				{Name: "alt.example.com", DocumentRoot: "/home/alice/alt"},
			},
			Databases: []*agentv1.Database{
				{Name: "alice_wp", Engine: "mariadb"},
			},
			Emails: []*agentv1.EmailAccount{
				{Address: "alice@example.com"},
				{Address: "info@example.com"},
			},
			Subdomains: []*agentv1.Subdomain{
				{Name: "blog.example.com", DocumentRoot: "/home/alice/blog"},
			},
			Forwarders: []*agentv1.EmailForwarder{
				{Source: "sales@example.com", Destination: "alice@elsewhere.com"},
			},
			CronJobs: []*agentv1.CronJob{
				{Id: "cron-1", Schedule: "@hourly", Command: "/usr/bin/php /home/alice/cron.php", Enabled: true},
			},
		}},
	})
	defer cleanup()

	resp, err := client.ListResources(context.Background(), &agentv1.ListResourcesRequest{})
	require.NoError(t, err)

	// 1 tenant + 2 domains + 1 db + 2 emails + 1 subdomain + 1 forwarder + 1 cron job = 9 refs
	assert.Len(t, resp.Resources, 9)

	// Assert every type is represented.
	byType := make(map[string][]string)
	for _, r := range resp.Resources {
		byType[r.ResourceType] = append(byType[r.ResourceType], r.ResourceId)
	}
	assert.Equal(t, []string{"t1"}, byType["tenant"])
	assert.ElementsMatch(t, []string{"example.com", "alt.example.com"}, byType["domain"])
	assert.Equal(t, []string{"alice_wp"}, byType["database"])
	assert.ElementsMatch(t, []string{"alice@example.com", "info@example.com"}, byType["email"])
	assert.Equal(t, []string{"blog.example.com"}, byType["subdomain"])
	assert.Equal(t, []string{"sales@example.com:alice@elsewhere.com"}, byType["email_forwarder"])
	assert.Equal(t, []string{"cron-1"}, byType["cron_job"])
}

// One source can forward to several destinations, so a forwarder is named
// by both. A source-only name could not tell an orphaned destination from a
// live one of the same source.
func TestListResourcesNamesForwardersBySourceAndDestination(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Forwarders: []*agentv1.EmailForwarder{
				{Source: "sales@example.com", Destination: "b@elsewhere.com"},
				{Source: "sales@example.com", Destination: "a@elsewhere.com"},
			},
		}},
	})
	defer cleanup()

	resp, err := client.ListResources(context.Background(), &agentv1.ListResourcesRequest{})
	require.NoError(t, err)
	var ids []string
	for _, r := range resp.Resources {
		if r.ResourceType == "email_forwarder" {
			ids = append(ids, r.ResourceId)
		}
	}
	assert.Equal(t, []string{"sales@example.com:a@elsewhere.com", "sales@example.com:b@elsewhere.com"}, ids)

	for _, destination := range []string{"a@elsewhere.com", "b@elsewhere.com"} {
		got, err := client.GetResource(context.Background(), &agentv1.GetResourceRequest{
			TenantId: "t1", ResourceType: "email_forwarder", ResourceId: "sales@example.com:" + destination,
		})
		require.NoError(t, err)
		assert.Equal(t, destination, got.GetForwarder().GetDestination())
	}
	_, err = client.GetResource(context.Background(), &agentv1.GetResourceRequest{
		TenantId: "t1", ResourceType: "email_forwarder", ResourceId: "sales@example.com",
	})
	assert.Equal(t, codes.NotFound, status.Code(err), "a source alone does not name one forwarder")
}

func TestListResources_CarriesTenantIDOnSubResources(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Domains: []*agentv1.Domain{{Name: "example.com"}},
		}},
	})
	defer cleanup()

	resp, err := client.ListResources(context.Background(), &agentv1.ListResourcesRequest{})
	require.NoError(t, err)

	for _, r := range resp.Resources {
		if r.ResourceType == "domain" {
			assert.Equal(t, "t1", r.TenantId,
				"domain ref must carry its owning tenant_id so orphan diffing is straightforward")
		}
	}
}

func TestListResources_MultipleTenantsStableOrder(t *testing.T) {
	t.Parallel()
	// Declare tenants in non-sorted order; response must still come
	// out deterministically sorted so the panel can diff against its
	// own pre-sorted list without a secondary sort step.
	client, cleanup := newListResourcesClient(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t-zeta", Username: "z", Status: "active",
				Domains: []*agentv1.Domain{{Name: "z.example.com"}}},
			{Id: "t-alpha", Username: "a", Status: "active",
				Domains: []*agentv1.Domain{{Name: "a.example.com"}}},
			{Id: "t-mu", Username: "m", Status: "active",
				Domains: []*agentv1.Domain{{Name: "m.example.com"}}},
		},
	})
	defer cleanup()

	resp, err := client.ListResources(context.Background(), &agentv1.ListResourcesRequest{})
	require.NoError(t, err)

	// Extract the order in which entries appeared.
	keys := make([]string, len(resp.Resources))
	for i, r := range resp.Resources {
		keys[i] = r.TenantId + "/" + r.ResourceType + "/" + r.ResourceId
	}
	sorted := make([]string, len(keys))
	copy(sorted, keys)
	sort.Strings(sorted)
	assert.Equal(t, sorted, keys,
		"ListResources output must be in (tenant_id, resource_type, resource_id) sorted order")
}

func TestListResources_SurvivesMultipleCalls(t *testing.T) {
	t.Parallel()
	// Regression guard: the handler must not mutate the stored state.
	// Two back-to-back calls must return identical output.
	client, cleanup := newListResourcesClient(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Domains: []*agentv1.Domain{{Name: "example.com"}},
		}},
	})
	defer cleanup()

	first, err := client.ListResources(context.Background(), &agentv1.ListResourcesRequest{})
	require.NoError(t, err)
	second, err := client.ListResources(context.Background(), &agentv1.ListResourcesRequest{})
	require.NoError(t, err)

	require.Len(t, first.Resources, len(second.Resources))
	for i := range first.Resources {
		assert.Equal(t, first.Resources[i].String(), second.Resources[i].String(),
			"entry %d differed between calls", i)
	}
}
