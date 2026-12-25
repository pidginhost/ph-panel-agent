package server_test

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// siteHost is a web provisioner that keeps the set of served sites. It can
// refuse to remove one site, or refuse everything.
type siteHost struct {
	sites map[string]bool
	calls []string
	stuck string
	down  bool
}

func (h *siteHost) Name() string { return "web" }

func (h *siteHost) pass(op string, removed, live []provisioner.DomainInfo) (*provisioner.Result, error) {
	h.calls = append(h.calls, op)
	if h.down {
		return nil, errors.New("nginx is down")
	}
	for _, d := range removed {
		if d.Name == h.stuck {
			return nil, errors.New("site is stuck: " + d.Name)
		}
		delete(h.sites, d.Name)
	}
	for _, d := range live {
		h.sites[d.Name] = true
	}
	return &provisioner.Result{}, nil
}

func (h *siteHost) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return h.pass("provision", t.RemovedDomains, t.Domains)
}

func (h *siteHost) Suspend(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return h.pass("suspend", t.RemovedDomains, t.Domains)
}

func (h *siteHost) Resume(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return h.pass("resume", t.RemovedDomains, t.Domains)
}

func (h *siteHost) Deprovision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return h.pass("deprovision", t.Domains, nil)
}

func (h *siteHost) Validate(context.Context) error { return nil }

// pendingFixture is an agent whose MariaDB refuses statements that contain
// refuse, and whose store can be reopened like an agent restart.
type pendingFixture struct {
	*dbOwnershipFixture
	mariadb *fakeMariaDB
	web     *siteHost
	refuse  string
	orch    *orchestrator.Orchestrator
	path    string
}

func newPendingFixture(t *testing.T, initial *agentv1.DesiredState, objects ...string) *pendingFixture {
	t.Helper()
	server, exec := newFakeMariaDB(objects...)
	f := &pendingFixture{mariadb: server, web: &siteHost{sites: map[string]bool{}}, path: filepath.Join(t.TempDir(), "state.db")}
	exec.RegisterInputFunc("mariadb", func(stdin string, args []string) (platform.CmdResult, error) {
		if f.refuse != "" && strings.Contains(stdin, f.refuse) {
			return platform.CmdResult{ExitCode: 1, Stderr: "server has gone away"}, nil
		}
		return server.input(stdin, args)
	})
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	reg.Register(f.web)
	reg.Register(db.NewProvisioner(map[string]platform.Executor{"mariadb": exec}))
	f.orch = orchestrator.New(reg, "/home", true, true, false)
	f.dbOwnershipFixture = &dbOwnershipFixture{exec: exec}
	f.restart(t)
	require.NoError(t, orchestrator.SaveDesiredState(f.store, initial))
	for _, tenant := range initial.Tenants {
		for _, d := range tenant.Domains {
			f.web.sites[d.Name] = true
		}
	}
	return f
}

func (f *pendingFixture) restart(t *testing.T) {
	t.Helper()
	if f.store != nil {
		require.NoError(t, f.store.Close())
	}
	store, err := state.Open(f.path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	f.store = store
	f.client, _ = startProvisioningClient(t, f.orch, store, nil)
}

// reconcile is what the drift reconciler does for one tenant.
func (f *pendingFixture) reconcile(t *testing.T, id string) bool {
	t.Helper()
	main, err := f.orch.ReconcileTenant(t.Context(), f.state(t), id)
	require.NoError(t, err)
	pending, err := f.orch.ReconcilePending(t.Context(), f.store, f.state(t), id, main.Success)
	require.NoError(t, err)
	return main.Success && (pending == nil || pending.Success)
}

func change(tenantID string, ct agentv1.ChangeType, resource any) *agentv1.ChangeRequest {
	req := &agentv1.ChangeRequest{TenantId: tenantID, Type: ct}
	switch r := resource.(type) {
	case *agentv1.Tenant:
		req.Change = &agentv1.ChangeRequest_Tenant{Tenant: r}
	case *agentv1.Domain:
		req.Change = &agentv1.ChangeRequest_Domain{Domain: r}
	case *agentv1.Database:
		req.Change = &agentv1.ChangeRequest_Database{Database: r}
	case *agentv1.DatabaseUser:
		req.Change = &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: r}
	}
	return req
}

const (
	create = agentv1.ChangeType_CREATE
	update = agentv1.ChangeType_UPDATE
	remove = agentv1.ChangeType_DELETE
)

func TestFailedRemovalIsCompletedLater(t *testing.T) {
	for _, status := range []string{"active", "suspended"} {
		for name, finish := range map[string]func(t *testing.T, f *pendingFixture){
			"repeated delete": func(t *testing.T, f *pendingFixture) {
				res := f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"}))
				require.True(t, res.Success, res.Message)
				res = f.apply(t, change("t-alice", remove, &agentv1.DatabaseUser{Username: "alice_ro", Engine: "mariadb"}))
				require.True(t, res.Success, res.Message)
				res = f.apply(t, change("t-alice", remove, &agentv1.Domain{Name: "alice.example.com"}))
				require.True(t, res.Success, res.Message)
			},
			"reconcile": func(t *testing.T, f *pendingFixture) {
				require.True(t, f.reconcile(t, "t-alice"))
			},
			"account deletion": func(t *testing.T, f *pendingFixture) {
				res := f.apply(t, change("t-alice", remove, &agentv1.Tenant{Id: "t-alice"}))
				require.True(t, res.Success, res.Message)
			},
			"full sync without the account": func(t *testing.T, f *pendingFixture) {
				res, err := f.client.SyncState(t.Context(), &agentv1.DesiredState{})
				require.NoError(t, err)
				require.True(t, res.Success)
			},
		} {
			t.Run(status+"/"+name, func(t *testing.T) {
				initial := aliceWithDatabases(status)
				initial.Tenants[0].Domains = []*agentv1.Domain{{Name: "alice.example.com"}}
				f := newPendingFixture(t, initial, "database:alice_shop", "user:alice_shop_u", "user:alice_ro")

				f.refuse, f.web.stuck = "DROP ", "alice.example.com"
				for _, r := range []any{
					&agentv1.Database{Name: "alice_shop"},
					&agentv1.DatabaseUser{Username: "alice_ro", Engine: "mariadb"},
					&agentv1.Domain{Name: "alice.example.com"},
				} {
					require.False(t, f.apply(t, change("t-alice", remove, r)).Success)
				}
				assert.False(t, f.reconcile(t, "t-alice"), "an unfinished removal stays visible")
				require.Len(t, f.mariadb.snapshot(), 3)

				f.restart(t)
				f.refuse, f.web.stuck = "", ""
				finish(t, f)
				assert.Empty(t, f.mariadb.snapshot())
				assert.Empty(t, f.web.sites)

				// The names are free again, and nothing is left to redo.
				bob := change("t-bob", create, &agentv1.Tenant{Id: "t-bob", Username: "bob", Status: "active",
					Databases: []*agentv1.Database{{Name: "alice_shop", Engine: "mariadb", Username: "alice_ro", Password: "fake"}}})
				res := f.apply(t, bob)
				require.True(t, res.Success, res.Message)
				f.reconcile(t, "t-alice")
				assert.Len(t, f.mariadb.snapshot(), 2, "the new owner's database stays")
			})
		}
	}
}

func TestPendingRemovalDoesNotBlockTheTenant(t *testing.T) {
	f := newPendingFixture(t, aliceWithDatabases("active"), "database:alice_shop", "user:alice_shop_u", "user:alice_ro")
	f.refuse = "DROP DATABASE IF EXISTS `alice_shop`"
	require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})).Success)

	res := f.apply(t, change("t-alice", create, &agentv1.Domain{Name: "alice.example.com"}))
	require.True(t, res.Success, res.Message)
	res = f.apply(t, change("t-alice", create, &agentv1.Database{Name: "alice_new", Engine: "mariadb", Username: "alice_new_u", Password: "fake"}))
	require.True(t, res.Success, res.Message)
	res = f.apply(t, change("t-bob", create, &agentv1.Tenant{Id: "t-bob", Username: "bob", Status: "active",
		Databases: []*agentv1.Database{{Name: "alice_shop", Engine: "mariadb", Username: "bob_u", Password: "fake"}}}))
	require.False(t, res.Success, "the name is not free yet")
	assert.Contains(t, res.Message, "another tenant")

	f.refuse = ""
	require.True(t, f.reconcile(t, "t-alice"))
	assert.Equal(t, map[string]bool{"database:alice_new": true, "user:alice_new_u": true, "user:alice_ro": true}, f.mariadb.snapshot())
}

func TestPendingRemovalSparesWhatTheTenantUsesAgain(t *testing.T) {
	noProbe := func(context.Context, []db.Object) error { return nil }
	for name, readd := range map[string]func(t *testing.T, f *pendingFixture){
		"same owner": func(t *testing.T, f *pendingFixture) {
			res := f.apply(t, change("t-alice", create, &agentv1.Database{Name: "alice_shop", Engine: "mariadb", Username: "alice_shop_u", Password: "fake"}))
			require.True(t, res.Success, res.Message)
		},
		"new owner": func(t *testing.T, f *pendingFixture) {
			res := f.apply(t, change("t-alice", create, &agentv1.Database{Name: "alice_shop", Engine: "mariadb", Username: "alice_two", Password: "fake"}))
			require.True(t, res.Success, res.Message)
			assert.True(t, slices.ContainsFunc(f.exec.History(), func(rec platform.CmdRecord) bool {
				return strings.Contains(strings.Join(rec.Args, " "), "User = 'alice_shop_u'")
			}), "the former owner's grants are looked up")
		},
		"migration": func(t *testing.T, f *pendingFixture) {
			require.NoError(t, orchestrator.AdmitDatabaseObjects(t.Context(), f.store, "t-alice", []db.Object{
				{Engine: "mariadb", Kind: db.KindDatabase, Name: "alice_shop"},
				{Engine: "mariadb", Kind: db.KindUser, Name: "alice_shop_u"},
			}, noProbe))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPendingFixture(t, aliceWithDatabases("active"), "database:alice_shop", "user:alice_shop_u", "user:alice_ro")
			f.refuse = "DROP "
			require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})).Success)
			f.refuse = ""
			readd(t, f)
			require.True(t, f.reconcile(t, "t-alice"))
			require.True(t, f.reconcile(t, "t-alice"))
			assert.True(t, f.mariadb.snapshot()["database:alice_shop"])
			assert.True(t, f.mariadb.snapshot()["user:alice_shop_u"])
		})
	}
}

func TestPendingRemovalSparesASiteAnotherTenantHasNow(t *testing.T) {
	for _, finish := range []string{"reconcile", "account deletion"} {
		t.Run(finish, func(t *testing.T) {
			initial := twoTenants(nil, nil)
			initial.Tenants[0].Domains = []*agentv1.Domain{{Name: "moved.example.com"}, {Name: "old.example.com"}}
			f := newPendingFixture(t, initial)
			f.web.down = true
			for _, name := range []string{"moved.example.com", "old.example.com"} {
				require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Domain{Name: name})).Success)
			}
			f.web.down = false
			res := f.apply(t, change("t-bob", create, &agentv1.Domain{Name: "moved.example.com"}))
			require.True(t, res.Success, res.Message)

			if finish == "reconcile" {
				require.True(t, f.reconcile(t, "t-alice"))
			} else {
				require.True(t, f.apply(t, change("t-alice", remove, &agentv1.Tenant{Id: "t-alice"})).Success)
			}
			assert.Equal(t, map[string]bool{"moved.example.com": true}, f.web.sites)
		})
	}
}

// The state is saved after a failed change, so sending it again shows no
// difference. It must still be applied, not answered with success.
func TestRepeatedFailedChangeRunsAgain(t *testing.T) {
	f := newPendingFixture(t, twoTenants(nil, nil))
	domain := change("t-alice", create, &agentv1.Domain{Name: "alice.example.com"})
	f.web.down = true
	require.False(t, f.apply(t, domain).Success)
	require.False(t, f.apply(t, domain).Success, "still down")
	f.web.down = false
	require.True(t, f.apply(t, domain).Success)
	assert.True(t, f.web.sites["alice.example.com"])
	calls := len(f.web.calls)
	require.True(t, f.apply(t, domain).Success)
	assert.Len(t, f.web.calls, calls, "a converged change does no work")

	status := func(s string) *agentv1.ChangeRequest {
		return change("t-alice", update, &agentv1.Tenant{Id: "t-alice", Username: "alice", Status: s})
	}
	require.True(t, f.apply(t, status("suspended")).Success)
	f.web.down = true
	require.False(t, f.apply(t, status("active")).Success)
	f.web.down, f.web.calls = false, nil
	require.True(t, f.apply(t, status("active")).Success)
	assert.Equal(t, []string{"resume"}, f.web.calls, "only a resume undoes the suspension")

	require.True(t, f.apply(t, status("suspended")).Success)
	f.web.down = true
	require.False(t, f.apply(t, status("active")).Success)
	f.web.down, f.web.calls = false, nil
	require.True(t, f.reconcile(t, "t-alice"))
	assert.Contains(t, f.web.calls, "resume")
}

// Taking over a site waits for the account that still has to remove it.
func TestTakingOverAPendingSiteWaitsForItsAccount(t *testing.T) {
	initial := twoTenants(nil, nil)
	initial.Tenants[0].Domains = []*agentv1.Domain{{Name: "moved.example.com"}}
	f := newPendingFixture(t, initial)
	f.web.stuck = "moved.example.com"
	require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Domain{Name: "moved.example.com"})).Success)

	unlock, err := f.store.TenantLocks().Lock(t.Context(), "t-alice")
	require.NoError(t, err)
	defer unlock()
	require.True(t, f.apply(t, change("t-bob", create, &agentv1.Domain{Name: "bob.example.com"})).Success, "other sites do not wait")
	done := make(chan bool, 1)
	go func() {
		res, err := f.client.ApplyChange(context.Background(), change("t-bob", create, &agentv1.Domain{Name: "moved.example.com"}))
		done <- err == nil && res.Success
	}()
	select {
	case <-done:
		t.Fatal("the site was taken over while its account was held")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	assert.True(t, <-done)
}
