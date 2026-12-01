package server_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// noopProvisioner is a provisioner that always succeeds and does nothing.
type noopProvisioner struct {
	name string
}

func (n *noopProvisioner) Name() string { return n.name }

func (n *noopProvisioner) Provision(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (n *noopProvisioner) Deprovision(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (n *noopProvisioner) Suspend(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (n *noopProvisioner) Resume(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (n *noopProvisioner) Validate(_ context.Context) error { return nil }

// recordingProvisioner captures every TenantInfo passed to its
// methods so tests can assert nested resources (domains, emails, etc)
// reach the provisioner layer rather than only the persisted state.
type recordingProvisioner struct {
	name       string
	provisions []*provisioner.TenantInfo
	deprovs    []*provisioner.TenantInfo
}

func (r *recordingProvisioner) Name() string { return r.name }

func (r *recordingProvisioner) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.provisions = append(r.provisions, cloneTenantInfo(t))
	return &provisioner.Result{Changed: 1}, nil
}

func (r *recordingProvisioner) Deprovision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	r.deprovs = append(r.deprovs, cloneTenantInfo(t))
	return &provisioner.Result{Changed: 1}, nil
}

func (r *recordingProvisioner) Suspend(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (r *recordingProvisioner) Resume(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (r *recordingProvisioner) Validate(_ context.Context) error { return nil }

// cloneTenantInfo deep-copies the slices that the orchestrator may
// reuse between passes; without this, the recorded snapshot would
// drift if the caller mutated the original.
func cloneTenantInfo(t *provisioner.TenantInfo) *provisioner.TenantInfo {
	if t == nil {
		return nil
	}
	c := *t
	if t.Domains != nil {
		c.Domains = append([]provisioner.DomainInfo(nil), t.Domains...)
	}
	if t.Emails != nil {
		c.Emails = append([]provisioner.EmailInfo(nil), t.Emails...)
	}
	if t.CronJobs != nil {
		c.CronJobs = append([]provisioner.CronJobInfo(nil), t.CronJobs...)
	}
	if t.RemovedCronJobs != nil {
		c.RemovedCronJobs = append([]provisioner.CronJobInfo(nil), t.RemovedCronJobs...)
	}
	return &c
}

func TestProvisioningSyncState(t *testing.T) {
	// Create provisioner registry with a noop system provisioner
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})

	// Create orchestrator
	orch := orchestrator.New(reg, "/home", true, true, false)

	// Open bbolt store in a temp directory
	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	// Call SyncState with one tenant
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}

	result, err := client.SyncState(context.Background(), desired)
	require.NoError(t, err)
	assert.True(t, result.Success)
	assert.Len(t, result.Results, 1)
}

func TestProvisioningSyncState_DoesNotPersistFailedSync(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})

	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	result, err := client.SyncState(context.Background(), &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       "t1",
				Username: "alice",
				Status:   "active",
				Runtime: &agentv1.RuntimeConfig{
					Runtime: "python",
					Version: "3.12",
				},
			},
		},
	})
	require.NoError(t, err)
	assert.False(t, result.Success)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	assert.Nil(t, loaded)
}

func TestProvisioningSyncWithWebAndSSL(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})

	certDir := t.TempDir()
	nginxDir := t.TempDir()
	webProv := nginx.NewProvisioner(nginxDir, "/run/phpanel", certDir, nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	reg.Register(webProv)

	sslProv := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)
	reg.Register(sslProv)

	// Web provisioning is fail-closed on the tenant log dir, so the
	// home base must be writable in the test environment.
	homeBase := t.TempDir()
	orch := orchestrator.New(reg, homeBase, true, true, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	result, err := client.SyncState(context.Background(), &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id: "t1", Username: "alice", Status: "active",
				Domains: []*agentv1.Domain{
					{Name: "example.com", DocumentRoot: "public_html"},
				},
			},
		},
	})
	require.NoError(t, err)
	assert.True(t, result.Success)

	// Verify nginx config was written
	assert.FileExists(t, filepath.Join(nginxDir, "example.com.conf"))
}

func TestApplyChangeCreateDomain(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	reg.Register(&noopProvisioner{name: "web"})

	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	// Pre-populate desired state with one tenant (no domains)
	initial := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t1", Username: "alice", Status: "active"},
		},
	}
	require.NoError(t, orchestrator.SaveDesiredState(store, initial))

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_CREATE,
		Change:   &agentv1.ChangeRequest_Domain{Domain: &agentv1.Domain{Name: "example.com", DocumentRoot: "/home/alice/public_html"}},
	})
	require.NoError(t, err)
	assert.True(t, result.Success)

	// Verify the domain was persisted in state
	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants, 1)
	assert.Len(t, loaded.Tenants[0].Domains, 1)
	assert.Equal(t, "example.com", loaded.Tenants[0].Domains[0].Name)
}

func TestApplyChangeDeleteDatabase(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	reg.Register(&noopProvisioner{name: "db"})

	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	initial := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id: "t1", Username: "alice", Status: "active",
				Databases: []*agentv1.Database{
					{Name: "app_db", Engine: "mariadb", Username: "app_user"},
				},
			},
		},
	}
	require.NoError(t, orchestrator.SaveDesiredState(store, initial))

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_DELETE,
		Change:   &agentv1.ChangeRequest_Database{Database: &agentv1.Database{Name: "app_db", Engine: "mariadb", Username: "app_user"}},
	})
	require.NoError(t, err)
	assert.True(t, result.Success)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants, 1)
	assert.Empty(t, loaded.Tenants[0].Databases)
}

func TestApplyChangeUpdateDatabasePassword(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Databases: []*agentv1.Database{
				{Name: "app_db", Engine: "mariadb", Username: "app_user", Password: "old-password"},
			},
		}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_Database{Database: &agentv1.Database{
			Name:     "app_db",
			Engine:   "mariadb",
			Username: "app_user",
			Password: "rotated-password",
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].Databases, 1)
	assert.Equal(t, "rotated-password", loaded.Tenants[0].Databases[0].Password)
}

func TestApplyChangeUpdateDatabaseUserGrantsPreservesPassword(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			// A user may only be granted the tenant's own databases.
			Databases: []*agentv1.Database{{Name: "app_db", Engine: "mariadb", Username: "app_user"}},
			DatabaseUsers: []*agentv1.DatabaseUser{{
				Username: "app_reader",
				Engine:   "mariadb",
				Password: "existing-password",
				Grants: []*agentv1.DatabaseGrant{{
					DatabaseName: "app_db",
					Privileges:   []string{"SELECT"},
				}},
			}},
		}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUser{
			Username: "app_reader",
			Engine:   "mariadb",
			Grants: []*agentv1.DatabaseGrant{{
				DatabaseName: "app_db",
				Privileges:   []string{"SELECT", "UPDATE"},
			}},
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].DatabaseUsers, 1)
	got := loaded.Tenants[0].DatabaseUsers[0]
	assert.Equal(t, "existing-password", got.Password)
	require.Len(t, got.Grants, 1)
	assert.Equal(t, []string{"SELECT", "UPDATE"}, got.Grants[0].Privileges)
}

// newApplyChangeFixture boots a provisioning server wrapping the
// supplied initial desired state and returns a client + cleanup. Used
// by the subdomain and forwarder cases below to cut the fixture
// boilerplate that the earlier tests duplicate inline — the earlier
// tests predate this helper, changing them is out of scope here.
func newApplyChangeFixture(t *testing.T, initial *agentv1.DesiredState, overrides ...provisioner.Provisioner) (agentv1.ProvisioningServiceClient, *state.Store) {
	t.Helper()
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	reg.Register(&noopProvisioner{name: "web"})
	reg.Register(&noopProvisioner{name: "mail"})
	reg.Register(&noopProvisioner{name: "ssl"})
	reg.Register(&noopProvisioner{name: "db"})
	reg.Register(&noopProvisioner{name: "cron"})
	for _, p := range overrides {
		reg.Register(p)
	}
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, initial))

	client, _ := startProvisioningClient(t, orch, store, nil)
	return client, store
}

func TestApplyChangeCreateSubdomain(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_Subdomain{Subdomain: &agentv1.Subdomain{
			Name:         "blog.example.com",
			DocumentRoot: "/home/alice/blog",
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants, 1)
	require.Len(t, loaded.Tenants[0].Subdomains, 1)
	assert.Equal(t, "blog.example.com", loaded.Tenants[0].Subdomains[0].Name)
	assert.Equal(t, "/home/alice/blog", loaded.Tenants[0].Subdomains[0].DocumentRoot)
}

func TestApplyChangeDeleteSubdomain(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Subdomains: []*agentv1.Subdomain{
				{Name: "blog.example.com", DocumentRoot: "/home/alice/blog"},
				{Name: "shop.example.com", DocumentRoot: "/home/alice/shop"},
			},
		}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_DELETE,
		Change: &agentv1.ChangeRequest_Subdomain{Subdomain: &agentv1.Subdomain{
			Name: "blog.example.com",
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].Subdomains, 1)
	assert.Equal(t, "shop.example.com", loaded.Tenants[0].Subdomains[0].Name)
}

func TestApplyChangeUpdateSubdomain(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Subdomains: []*agentv1.Subdomain{
				{Name: "blog.example.com", DocumentRoot: "/home/alice/blog"},
			},
		}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_Subdomain{Subdomain: &agentv1.Subdomain{
			Name:         "blog.example.com",
			DocumentRoot: "/home/alice/newblog",
			SslEnabled:   true,
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].Subdomains, 1)
	assert.Equal(t, "/home/alice/newblog", loaded.Tenants[0].Subdomains[0].DocumentRoot)
	assert.True(t, loaded.Tenants[0].Subdomains[0].SslEnabled)
}

func TestApplyChangeSubdomainDeleteMissing(t *testing.T) {
	client, _ := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_DELETE,
		Change: &agentv1.ChangeRequest_Subdomain{Subdomain: &agentv1.Subdomain{
			Name: "ghost.example.com",
		}},
	})
	require.NoError(t, err)
	require.False(t, result.Success)
	assert.Contains(t, result.Message, "subdomain not found for delete")
}

func TestApplyChangeCreateForwarder(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_Forwarder{Forwarder: &agentv1.EmailForwarder{
			Source:      "alice@example.com",
			Destination: "alice@elsewhere.com",
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].Forwarders, 1)
	assert.Equal(t, "alice@example.com", loaded.Tenants[0].Forwarders[0].Source)
	assert.Equal(t, "alice@elsewhere.com", loaded.Tenants[0].Forwarders[0].Destination)
}

func TestApplyChangeDeleteForwarder(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Forwarders: []*agentv1.EmailForwarder{
				{Source: "alice@example.com", Destination: "alice@elsewhere.com"},
				{Source: "hi@example.com", Destination: "inbox@elsewhere.com"},
			},
		}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_DELETE,
		Change: &agentv1.ChangeRequest_Forwarder{Forwarder: &agentv1.EmailForwarder{
			Source: "alice@example.com",
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].Forwarders, 1)
	assert.Equal(t, "hi@example.com", loaded.Tenants[0].Forwarders[0].Source)
}

// The panel stores one forwarder per source and destination pair. A second
// destination for the same source used to replace the first one.
func TestApplyChangeForwarderKeepsEveryDestination(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Forwarders: []*agentv1.EmailForwarder{
				{Source: "sales@example.com", Destination: "a@elsewhere.com"},
				{Source: "hi@example.com", Destination: "inbox@elsewhere.com"},
			},
		}},
	})
	apply := func(ct agentv1.ChangeType, fwd *agentv1.EmailForwarder) {
		t.Helper()
		result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
			TenantId: "t1", Type: ct,
			Change: &agentv1.ChangeRequest_Forwarder{Forwarder: fwd},
		})
		require.NoError(t, err)
		require.True(t, result.Success, result.Message)
	}
	stored := func() []string {
		t.Helper()
		loaded, err := orchestrator.LoadDesiredState(store)
		require.NoError(t, err)
		var rows []string
		for _, f := range loaded.Tenants[0].Forwarders {
			rows = append(rows, f.Source+" "+f.Destination)
		}
		return rows
	}

	apply(agentv1.ChangeType_CREATE, &agentv1.EmailForwarder{Source: "sales@example.com", Destination: "b@elsewhere.com"})
	apply(agentv1.ChangeType_CREATE, &agentv1.EmailForwarder{Source: "sales@example.com", Destination: "b@elsewhere.com"})
	assert.Equal(t, []string{
		"sales@example.com a@elsewhere.com",
		"hi@example.com inbox@elsewhere.com",
		"sales@example.com b@elsewhere.com",
	}, stored(), "a new destination is added once; a re-emitted pair folds")

	apply(agentv1.ChangeType_DELETE, &agentv1.EmailForwarder{Source: "sales@example.com", Destination: "a@elsewhere.com"})
	assert.Equal(t, []string{
		"hi@example.com inbox@elsewhere.com",
		"sales@example.com b@elsewhere.com",
	}, stored(), "a delete naming a destination removes only that pair")

	apply(agentv1.ChangeType_CREATE, &agentv1.EmailForwarder{Source: "sales@example.com", Destination: "c@elsewhere.com"})
	apply(agentv1.ChangeType_DELETE, &agentv1.EmailForwarder{Source: "sales@example.com"})
	assert.Equal(t, []string{"hi@example.com inbox@elsewhere.com"}, stored(),
		"a delete naming only the source removes every destination of it")
}

// The panel changes a mailbox's quota with an UPDATE that carries the whole
// mailbox; the stored mailbox must take the new quota and keep the rest.
func TestApplyChangeUpdateEmailReplacesQuota(t *testing.T) {
	mail := &recordingProvisioner{name: "mail"}
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Emails: []*agentv1.EmailAccount{
				{Address: "other@example.com", PasswordHash: "{SHA512-CRYPT}other", QuotaBytes: 1 << 30},
				{Address: "info@example.com", PasswordHash: "{SHA512-CRYPT}hash", QuotaBytes: 1 << 30},
			},
		}},
	}, mail)

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_Email{Email: &agentv1.EmailAccount{
			Address: "info@example.com", PasswordHash: "{SHA512-CRYPT}hash", QuotaBytes: 2 << 30,
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.GetTenants(), 1)
	require.Len(t, mail.provisions, 1)
	type mailbox struct {
		address, hash string
		quota         uint64
	}
	want := []mailbox{
		{"other@example.com", "{SHA512-CRYPT}other", 1 << 30},
		{"info@example.com", "{SHA512-CRYPT}hash", 2 << 30},
	}
	var applied, stored []mailbox
	for _, e := range mail.provisions[0].Emails {
		applied = append(applied, mailbox{e.Address, e.PasswordHash, e.QuotaBytes})
	}
	for _, e := range loaded.Tenants[0].Emails {
		stored = append(stored, mailbox{e.GetAddress(), e.GetPasswordHash(), e.GetQuotaBytes()})
	}
	assert.ElementsMatch(t, want, applied)
	assert.ElementsMatch(t, want, stored)
}

func TestApplyChangeUpdateForwarder(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Forwarders: []*agentv1.EmailForwarder{
				{Source: "alice@example.com", Destination: "old@elsewhere.com"},
			},
		}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_Forwarder{Forwarder: &agentv1.EmailForwarder{
			Source:      "alice@example.com",
			Destination: "new@elsewhere.com",
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].Forwarders, 1)
	assert.Equal(t, "new@elsewhere.com", loaded.Tenants[0].Forwarders[0].Destination)
}

func TestApplyChangeUpdateForwarderWithSeveralDestinations(t *testing.T) {
	for _, tc := range []struct {
		name        string
		destination string
		success     bool
	}{
		{"existing pair is idempotent", "b@example.com", true},
		{"ambiguous replacement is refused", "c@example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, store := newApplyChangeFixture(t, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
				Id: "t1", Username: "alice", Status: "active",
				Forwarders: []*agentv1.EmailForwarder{
					{Source: "sales@example.com", Destination: "a@example.com"},
					{Source: "sales@example.com", Destination: "b@example.com"},
				},
			}}})
			result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
				TenantId: "t1", Type: agentv1.ChangeType_UPDATE,
				Change: &agentv1.ChangeRequest_Forwarder{Forwarder: &agentv1.EmailForwarder{
					Source: "sales@example.com", Destination: tc.destination,
				}},
			})
			require.NoError(t, err)
			assert.Equal(t, tc.success, result.Success, result.Message)
			loaded, err := orchestrator.LoadDesiredState(store)
			require.NoError(t, err)
			require.Len(t, loaded.Tenants[0].Forwarders, 2)
			assert.Equal(t, "a@example.com", loaded.Tenants[0].Forwarders[0].Destination)
			assert.Equal(t, "b@example.com", loaded.Tenants[0].Forwarders[1].Destination)
		})
	}
}

// The panel sends a mailbox's suspension flags in an EmailAccount UPDATE.
// They replace the stored ones, and clearing a flag is stored as cleared.
func TestApplyChangeUpdateEmailStoresSuspension(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Emails: []*agentv1.EmailAccount{
				{Address: "info@example.com", PasswordHash: "{SHA512-CRYPT}hash", IncomingSuspended: true},
			},
		}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_Email{Email: &agentv1.EmailAccount{
			Address: "info@example.com", PasswordHash: "{SHA512-CRYPT}hash",
			LoginSuspended: true, OutgoingSuspended: true,
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].Emails, 1)
	email := loaded.Tenants[0].Emails[0]
	assert.True(t, email.LoginSuspended)
	assert.False(t, email.IncomingSuspended)
	assert.True(t, email.OutgoingSuspended)
}

func TestApplyChangeCreateUpdateDeleteCronJob(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	})

	create, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_CronJob{CronJob: &agentv1.CronJob{
			Id:       "job-1",
			Schedule: "@hourly",
			Command:  "/usr/bin/php /home/alice/public_html/cron.php",
			Comment:  "poller",
			Enabled:  true,
		}},
	})
	require.NoError(t, err)
	require.True(t, create.Success, create.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].CronJobs, 1)
	assert.Equal(t, "@hourly", loaded.Tenants[0].CronJobs[0].Schedule)

	update, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_CronJob{CronJob: &agentv1.CronJob{
			Id:       "job-1",
			Schedule: "*/15 * * * *",
			Command:  "/usr/bin/php /home/alice/public_html/cron.php",
			Comment:  "every fifteen",
			Enabled:  true,
		}},
	})
	require.NoError(t, err)
	require.True(t, update.Success, update.Message)

	loaded, err = orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants[0].CronJobs, 1)
	assert.Equal(t, "*/15 * * * *", loaded.Tenants[0].CronJobs[0].Schedule)
	assert.Equal(t, "every fifteen", loaded.Tenants[0].CronJobs[0].Comment)

	del, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_DELETE,
		Change: &agentv1.ChangeRequest_CronJob{CronJob: &agentv1.CronJob{
			Id: "job-1",
		}},
	})
	require.NoError(t, err)
	require.True(t, del.Success, del.Message)

	loaded, err = orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	assert.Empty(t, loaded.Tenants[0].CronJobs)
}

func TestApplyChangeCreateTenant(t *testing.T) {
	// Empty state — no tenants. CREATE Tenant must not fall through
	// the "tenant not found" branch; it adds a new tenant to the
	// desired state and provisions it.
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t-new",
		Type:     agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id:       "t-new",
			Username: "alice",
			Status:   "active",
			Limits: &agentv1.ResourceLimits{
				MemoryMaxBytes: 512 * 1024 * 1024,
			},
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants, 1)
	assert.Equal(t, "t-new", loaded.Tenants[0].Id)
	assert.Equal(t, "alice", loaded.Tenants[0].Username)
	assert.Equal(t, "active", loaded.Tenants[0].Status)
	require.NotNil(t, loaded.Tenants[0].Limits)
	assert.Equal(t, uint64(512*1024*1024), loaded.Tenants[0].Limits.MemoryMaxBytes)
}

func TestApplyChangeCreateTenantWithDomain(t *testing.T) {
	// CREATE Tenant carrying an initial domain — both must land in
	// desired state so the web provisioner (a noop in the fixture)
	// sees the domain on the initial provisioner pass rather than
	// waiting for a follow-up Domain CREATE.
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t-new",
		Type:     agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id:       "t-new",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{
				{Name: "example.com", DocumentRoot: "/home/alice/public_html"},
			},
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, loaded.Tenants, 1)
	require.Len(t, loaded.Tenants[0].Domains, 1)
	assert.Equal(t, "example.com", loaded.Tenants[0].Domains[0].Name)
}

// TestApplyChangeCreateTenantWithDomain_ReachesProvisioner is the H9
// regression: a CREATE Tenant whose payload carries an initial domain
// must invoke the web provisioner with that domain attached, not just
// persist it to bbolt and rely on a later Domain CREATE.
func TestApplyChangeCreateTenantWithDomain_ReachesProvisioner(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	web := &recordingProvisioner{name: "web"}
	reg.Register(web)
	reg.Register(&noopProvisioner{name: "mail"})
	reg.Register(&noopProvisioner{name: "ssl"})
	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	client, _ := startProvisioningClient(t, orch, store, nil)

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t-new",
		Type:     agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id:       "t-new",
			Username: "alice",
			Status:   "active",
			Domains: []*agentv1.Domain{
				{Name: "example.com", DocumentRoot: "/home/alice/public_html"},
			},
		}},
	})
	require.NoError(t, err)
	require.True(t, result.Success, result.Message)

	require.Len(t, web.provisions, 1, "web provisioner must be invoked once for the new tenant")
	got := web.provisions[0]
	assert.Equal(t, "alice", got.Username)
	require.Len(t, got.Domains, 1, "domain attached to tenant CREATE must reach the provisioner, not just the store")
	assert.Equal(t, "example.com", got.Domains[0].Name)
	assert.Equal(t, "/home/alice/public_html", got.Domains[0].DocumentRoot)
}

// TestApplyChangeCreateTenantDuplicate_FoldsResync covers the
// resync path: when the panel re-emits onAccountCreated (operator
// "Push Config" admin action), the agent already has the tenant in
// DesiredState and would historically reject the CREATE with
// "tenant already exists". That left orphaned sub-resources (emails
// / domains / dbs whose original CREATE had failed because the
// tenant wasn't placed yet) unrecoverable.
//
// The handler now folds the re-emitted payload into the existing
// tenant: top-level fields overwrite, nested-resource slices union
// by primary key. Existing nested rows the panel didn't include in
// the re-emit are preserved.
func TestApplyChangeCreateTenantDuplicate_FoldsResync(t *testing.T) {
	client, store := newApplyChangeFixture(t, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Emails: []*agentv1.EmailAccount{{Address: "preexisting@example.com"}},
		}},
	})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id: "t1", Username: "alice", Status: "suspended",
			Domains: []*agentv1.Domain{{Name: "example.com"}},
		}},
	})
	require.NoError(t, err)
	assert.True(t, result.Success, "re-emit must succeed: %s", result.Message)

	got, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, got.Tenants, 1)
	tenant := got.Tenants[0]
	assert.Equal(t, "suspended", tenant.Status, "top-level fields overwrite")
	require.Len(t, tenant.Domains, 1)
	assert.Equal(t, "example.com", tenant.Domains[0].Name, "new domain merged in")
	require.Len(t, tenant.Emails, 1)
	assert.Equal(t, "preexisting@example.com", tenant.Emails[0].Address,
		"pre-existing nested rows preserved when re-emit doesn't carry them")
}

// TestApplyChangeCreateNestedResourceDuplicate_IsIdempotent covers
// the resync path on every nested-resource apply: when the panel
// re-emits a CREATE for a row that already exists, the handler
// upserts (overwrites) the existing entry instead of erroring out.
// This is what makes the admin "Push Config" path safe — operator
// triggers re-emit of every sub-resource for a node, agent folds in
// the panel's authoritative state, and subsequent reconcile passes
// re-run provisioners against the updated rows.
func TestApplyChangeCreateNestedResourceDuplicate_IsIdempotent(t *testing.T) {
	cases := []struct {
		name   string
		change *agentv1.ChangeRequest
	}{
		{
			name: "domain",
			change: &agentv1.ChangeRequest{
				TenantId: "t1",
				Type:     agentv1.ChangeType_CREATE,
				Change: &agentv1.ChangeRequest_Domain{Domain: &agentv1.Domain{
					Name: "example.com", DocumentRoot: "/home/alice/public_html",
				}},
			},
		},
		{
			name: "database",
			change: &agentv1.ChangeRequest{
				TenantId: "t1",
				Type:     agentv1.ChangeType_CREATE,
				Change: &agentv1.ChangeRequest_Database{Database: &agentv1.Database{
					Name: "alice_blog", Engine: "mysql",
				}},
			},
		},
		{
			name: "email",
			change: &agentv1.ChangeRequest{
				TenantId: "t1",
				Type:     agentv1.ChangeType_CREATE,
				Change: &agentv1.ChangeRequest_Email{Email: &agentv1.EmailAccount{
					Address: "alice@example.com",
				}},
			},
		},
		{
			name: "subdomain",
			change: &agentv1.ChangeRequest{
				TenantId: "t1",
				Type:     agentv1.ChangeType_CREATE,
				Change: &agentv1.ChangeRequest_Subdomain{Subdomain: &agentv1.Subdomain{
					Name: "blog.example.com", DocumentRoot: "/home/alice/blog",
				}},
			},
		},
		{
			name: "forwarder",
			change: &agentv1.ChangeRequest{
				TenantId: "t1",
				Type:     agentv1.ChangeType_CREATE,
				Change: &agentv1.ChangeRequest_Forwarder{Forwarder: &agentv1.EmailForwarder{
					Source: "info@example.com", Destination: "alice@example.com",
				}},
			},
		},
		{
			name: "cron_job",
			change: &agentv1.ChangeRequest{
				TenantId: "t1",
				Type:     agentv1.ChangeType_CREATE,
				Change: &agentv1.ChangeRequest_CronJob{CronJob: &agentv1.CronJob{
					Id:       "job-1",
					Schedule: "@daily",
					Command:  "/usr/bin/php /home/alice/old.php",
					Enabled:  true,
				}},
			},
		},
	}

	initial := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active",
			Domains:    []*agentv1.Domain{{Name: "example.com", DocumentRoot: "/home/alice/public_html"}},
			Databases:  []*agentv1.Database{{Name: "alice_blog", Engine: "mysql"}},
			Emails:     []*agentv1.EmailAccount{{Address: "alice@example.com"}},
			Subdomains: []*agentv1.Subdomain{{Name: "blog.example.com", DocumentRoot: "/home/alice/blog"}},
			Forwarders: []*agentv1.EmailForwarder{{Source: "info@example.com", Destination: "alice@example.com"}},
			CronJobs:   []*agentv1.CronJob{{Id: "job-1", Schedule: "@daily", Command: "/usr/bin/php /home/alice/old.php", Enabled: true}},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := newApplyChangeFixture(t, initial)
			result, err := client.ApplyChange(context.Background(), tc.change)
			require.NoError(t, err)
			assert.True(t, result.Success, "re-emit CREATE must succeed: %s", result.Message)
		})
	}
}

func TestApplyChangeCreateTenantIdMismatch(t *testing.T) {
	// Request-level tenant_id and payload tenant.id disagree — reject
	// rather than picking one arbitrarily and hiding the upstream bug.
	client, _ := newApplyChangeFixture(t, &agentv1.DesiredState{})

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t-request",
		Type:     agentv1.ChangeType_CREATE,
		Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id: "t-payload", Username: "alice", Status: "active",
		}},
	})
	require.NoError(t, err)
	require.False(t, result.Success)
	assert.Contains(t, result.Message, "tenant id mismatch")
}

func TestApplyChangeTenantUpdate_RejectsInvalidStatus(t *testing.T) {
	// applyTenantChange must reject unknown Status strings. An
	// arbitrary value would otherwise persist to bbolt and replay to
	// provisioners on every reconciler pass — invariants further down
	// the stack assume the closed set {active, suspended}.
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	orch := orchestrator.New(reg, "/home", true, true, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}))

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t1",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id:     "t1",
			Status: "totally-bogus-status",
		}},
	})
	require.NoError(t, err)
	assert.False(t, result.Success, "invalid status must be rejected at the gRPC layer")
	assert.Contains(t, result.Message, "invalid tenant status")
}

// TestTenantStatusRejectsDeprovisioned pins the status boundary. The
// orchestrator withdraws a suspended tenant and applies every other one, so
// "deprovisioned" was stored and then provisioned as active; deletion is a
// DELETE change. CREATE, UPDATE and SyncState must all refuse it.
func TestTenantStatusRejectsDeprovisioned(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	orch := orchestrator.New(reg, "/home", true, true, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}))
	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()
	ctx := context.Background()

	for _, change := range []agentv1.ChangeType{agentv1.ChangeType_UPDATE, agentv1.ChangeType_CREATE} {
		result, err := client.ApplyChange(ctx, &agentv1.ChangeRequest{
			TenantId: "t1",
			Type:     change,
			Change:   &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "t1", Username: "alice", Status: "deprovisioned"}},
		})
		require.NoError(t, err)
		assert.False(t, result.Success, "%s must refuse status deprovisioned", change)
		assert.Contains(t, result.Message, "invalid tenant status")
	}
	_, err = client.SyncState(ctx, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "deprovisioned"}},
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	stored, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.Len(t, stored.Tenants, 1)
	assert.Equal(t, "active", stored.Tenants[0].Status)
}

// TestApplyChangeTenantUpdate_UpsertsWhenMissing pins the recovery
// path that lets the agent self-heal after a failed initial CREATE.
// The panel keeps firing UPDATE Tenant on every status / limits
// change; if the original CREATE never persisted (e.g. runtime
// provisioner unregistered at first boot), every subsequent UPDATE
// used to bounce with "tenant not found" and the account stayed
// stranded forever. The agent now treats Tenant UPDATE as upsert,
// adopting the panel's payload as the new tenant entry.
func TestApplyChangeTenantUpdate_UpsertsWhenMissing(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})

	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{}))

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t-missing",
		Type:     agentv1.ChangeType_UPDATE,
		Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id:       "t-missing",
			Username: "alice",
			Status:   "active",
		}},
	})
	require.NoError(t, err)
	assert.True(t, result.Success, "tenant UPDATE should upsert when missing; got: %s", result.Message)

	// The tenant must end up in DesiredState so subsequent reconciles
	// can act on it.
	got, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Len(t, got.Tenants, 1)
	assert.Equal(t, "t-missing", got.Tenants[0].Id)
	assert.Equal(t, "alice", got.Tenants[0].Username)
}

func TestApplyChangeTenantNotFound(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})

	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)
	defer store.Close()

	// Empty state — no tenants
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{}))

	client, cleanup := startProvisioningClient(t, orch, store, nil)
	defer cleanup()

	result, err := client.ApplyChange(context.Background(), &agentv1.ChangeRequest{
		TenantId: "t-missing",
		Type:     agentv1.ChangeType_CREATE,
		Change:   &agentv1.ChangeRequest_Domain{Domain: &agentv1.Domain{Name: "example.com"}},
	})
	require.NoError(t, err)
	assert.False(t, result.Success)
	assert.Contains(t, result.Message, "tenant not found")
}
