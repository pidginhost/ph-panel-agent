package server_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// getResourceFixtureState mirrors a typical agent state with one
// tenant carrying every resource type. Re-used across the
// GetResource tests so each test only spells out what's distinct.
func getResourceFixtureState() *agentv1.DesiredState {
	return &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "tenant-1",
			Username: "alice",
			Domains: []*agentv1.Domain{
				{Name: "example.com", DocumentRoot: "/home/alice/example.com", SslEnabled: true},
				{Name: "alt.com", DocumentRoot: "/home/alice/alt.com"},
			},
			Databases: []*agentv1.Database{
				{Name: "app_db", Engine: "postgres", Username: "app_user", Password: "secret"},
			},
			Emails: []*agentv1.EmailAccount{
				{Address: "alice@example.com", PasswordHash: "$2y$10$hash", QuotaBytes: 1024},
			},
			Subdomains: []*agentv1.Subdomain{
				{Name: "blog.example.com", DocumentRoot: "/home/alice/blog"},
			},
			Forwarders: []*agentv1.EmailForwarder{
				{Source: "info@example.com", Destination: "alice@elsewhere.com"},
			},
			CronJobs: []*agentv1.CronJob{
				{Id: "cron-1", Schedule: "@daily", Command: "/usr/bin/php /home/alice/cron.php", Comment: "nightly", Enabled: true},
			},
		}},
	}
}

func TestGetResource_DomainReturnsAgentTruth(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, getResourceFixtureState())
	defer cleanup()

	resp, err := client.GetResource(context.Background(), &agentv1.GetResourceRequest{
		TenantId:     "tenant-1",
		ResourceType: "domain",
		ResourceId:   "example.com",
	})
	require.NoError(t, err)
	dom := resp.GetDomain()
	require.NotNil(t, dom, "domain branch must be set")
	assert.Equal(t, "example.com", dom.Name)
	assert.Equal(t, "/home/alice/example.com", dom.DocumentRoot)
	assert.True(t, dom.SslEnabled)
}

func TestGetResource_AllResourceTypes(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, getResourceFixtureState())
	defer cleanup()

	cases := []struct {
		resourceType string
		resourceID   string
		check        func(t *testing.T, resp *agentv1.GetResourceResponse)
	}{
		{"tenant", "tenant-1", func(t *testing.T, resp *agentv1.GetResourceResponse) {
			require.NotNil(t, resp.GetTenant())
			assert.Equal(t, "alice", resp.GetTenant().Username)
		}},
		{"database", "app_db", func(t *testing.T, resp *agentv1.GetResourceResponse) {
			db := resp.GetDatabase()
			require.NotNil(t, db)
			assert.Equal(t, "postgres", db.Engine)
			assert.Equal(t, "app_user", db.Username)
		}},
		{"email", "alice@example.com", func(t *testing.T, resp *agentv1.GetResourceResponse) {
			e := resp.GetEmail()
			require.NotNil(t, e)
			assert.Equal(t, "$2y$10$hash", e.PasswordHash)
			assert.Equal(t, uint64(1024), e.QuotaBytes)
		}},
		{"subdomain", "blog.example.com", func(t *testing.T, resp *agentv1.GetResourceResponse) {
			s := resp.GetSubdomain()
			require.NotNil(t, s)
			assert.Equal(t, "/home/alice/blog", s.DocumentRoot)
		}},
		{"email_forwarder", "info@example.com:alice@elsewhere.com", func(t *testing.T, resp *agentv1.GetResourceResponse) {
			f := resp.GetForwarder()
			require.NotNil(t, f)
			assert.Equal(t, "alice@elsewhere.com", f.Destination)
		}},
		{"cron_job", "cron-1", func(t *testing.T, resp *agentv1.GetResourceResponse) {
			j := resp.GetCronJob()
			require.NotNil(t, j)
			assert.Equal(t, "@daily", j.Schedule)
			assert.Equal(t, "/usr/bin/php /home/alice/cron.php", j.Command)
			assert.True(t, j.Enabled)
		}},
	}
	for _, c := range cases {
		t.Run(c.resourceType, func(t *testing.T) {
			resp, err := client.GetResource(context.Background(), &agentv1.GetResourceRequest{
				TenantId: "tenant-1", ResourceType: c.resourceType, ResourceId: c.resourceID,
			})
			require.NoError(t, err)
			c.check(t, resp)
		})
	}
}

func TestGetResource_TenantNotFound(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, getResourceFixtureState())
	defer cleanup()

	_, err := client.GetResource(context.Background(), &agentv1.GetResourceRequest{
		TenantId: "ghost", ResourceType: "domain", ResourceId: "example.com",
	})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestGetResource_ResourceNotFound(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, getResourceFixtureState())
	defer cleanup()

	_, err := client.GetResource(context.Background(), &agentv1.GetResourceRequest{
		TenantId: "tenant-1", ResourceType: "domain", ResourceId: "ghost.com",
	})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestGetResource_UnknownTypeIsInvalidArgument(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, getResourceFixtureState())
	defer cleanup()

	_, err := client.GetResource(context.Background(), &agentv1.GetResourceRequest{
		TenantId: "tenant-1", ResourceType: "banana", ResourceId: "split",
	})
	require.Error(t, err)
	// Unknown resource_type is a contract violation by the caller, not
	// agent state — surface as INVALID_ARGUMENT rather than NOT_FOUND
	// so a panel mistyping a column doesn't masquerade as drift.
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestGetResource_MissingFieldsAreInvalidArgument(t *testing.T) {
	t.Parallel()
	client, cleanup := newListResourcesClient(t, getResourceFixtureState())
	defer cleanup()

	cases := []*agentv1.GetResourceRequest{
		{ResourceType: "domain", ResourceId: "example.com"},
		{TenantId: "tenant-1", ResourceId: "example.com"},
		{TenantId: "tenant-1", ResourceType: "domain"},
	}
	for _, req := range cases {
		_, err := client.GetResource(context.Background(), req)
		require.Error(t, err)
		assert.Equal(t, codes.InvalidArgument, status.Code(err))
	}
}
