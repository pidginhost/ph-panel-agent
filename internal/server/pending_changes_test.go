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
	"google.golang.org/protobuf/proto"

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

func TestPendingRecordIsolation(t *testing.T) {
	for name, raw := range map[string][]byte{
		"malformed":     {0xff},
		"wrong account": {10, 5, 't', '-', 'b', 'o', 'b'},
		"oversized":     append([]byte{10, 7}, []byte("t-alice"+strings.Repeat("\x00", 5<<20))...),
	} {
		t.Run(name, func(t *testing.T) {
			f := newPendingFixture(t, twoTenants(nil, nil))
			require.NoError(t, f.store.Set("pending_changes", "t-alice", raw))
			_, err := f.orch.ReconcilePending(t.Context(), f.store, f.state(t), "t-alice", true)
			require.Error(t, err)
			res := f.apply(t, change("t-bob", create, &agentv1.Domain{Name: "bob.example.com"}))
			require.True(t, res.Success, res.Message)
			require.True(t, f.reconcile(t, "t-bob"))
			got, err := f.store.Get("pending_changes", "t-alice")
			require.NoError(t, err)
			require.Equal(t, raw, got)
		})
	}
}

func TestPendingOwnerSurvivesReassignment(t *testing.T) {
	for _, finish := range []string{"reconcile", "sync delete", "repeat delete"} {
		t.Run(finish, func(t *testing.T) {
			f := newPendingFixture(t, aliceWithDatabases("active"), "database:alice_shop", "user:alice_shop_u")
			f.refuse = "DROP "
			req := change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})
			require.False(t, f.apply(t, req).Success)
			f.refuse = ""
			// A rollback agent knows only desired state, not the new retry record.
			st := f.state(t)
			bob := &agentv1.Tenant{Id: "t-bob", Username: "bob", Status: "active",
				Databases: []*agentv1.Database{{Name: "bob_shop", Username: "alice_shop_u", Engine: "mysql"}}}
			st.Tenants = append(st.Tenants, bob)
			require.NoError(t, orchestrator.SaveDesiredState(f.store, st))
			switch finish {
			case "reconcile":
				_, err := f.orch.ReconcilePending(t.Context(), f.store, st, "t-alice", true)
				if err != nil {
					require.ErrorIs(t, err, db.ErrOwnership)
				}
			case "sync delete":
				_, err := f.client.SyncState(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{bob}})
				if err != nil {
					require.ErrorContains(t, err, "ownership")
				}
			case "repeat delete":
				f.apply(t, req)
			}
			assert.True(t, f.mariadb.snapshot()["user:alice_shop_u"])
		})
	}
}

func TestPendingDatabaseOwnerHistory(t *testing.T) {
	for _, op := range []string{"sync", "failed readd", "resume", "failed rename"} {
		t.Run(op, func(t *testing.T) {
			f := newPendingFixture(t, aliceWithDatabases("active"), "database:alice_shop", "user:alice_shop_u")
			next := &agentv1.Database{Name: "alice_shop", Engine: "mariadb", Username: "alice_new"}
			if op != "failed rename" {
				f.refuse = "DROP "
				require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: next.Name})).Success)
				f.refuse = ""
			}
			start := len(f.exec.History())
			switch op {
			case "sync":
				st := f.state(t)
				st.Tenants[0].Databases = []*agentv1.Database{next}
				res, err := f.client.SyncState(t.Context(), st)
				require.NoError(t, err)
				require.True(t, res.Success)
			case "resume":
				status := func(s string) *agentv1.ChangeRequest {
					return change("t-alice", update, &agentv1.Tenant{Id: "t-alice", Status: s})
				}
				require.True(t, f.apply(t, status("suspended")).Success)
				require.True(t, f.apply(t, change("t-alice", create, next)).Success)
				require.True(t, f.apply(t, status("active")).Success)
			default:
				f.refuse = "CREATE DATABASE"
				require.False(t, f.apply(t, change("t-alice", create, next)).Success)
				start = len(f.exec.History())
				f.refuse = ""
				f.restart(t)
				require.True(t, f.reconcile(t, "t-alice"))
			}
			assert.True(t, slices.ContainsFunc(f.exec.History()[start:], func(rec platform.CmdRecord) bool {
				return strings.Contains(strings.Join(rec.Args, " "), "SELECT Db FROM mysql.db WHERE User = 'alice_shop_u'")
			}), "must revoke the former owner's grants")
			assert.True(t, f.mariadb.snapshot()["database:alice_shop"])
		})
	}
}

func TestPendingReuseBeforeSave(t *testing.T) {
	for _, site := range []bool{false, true} {
		t.Run(map[bool]string{true: "site", false: "database"}[site], func(t *testing.T) {
			st := aliceWithDatabases("active")
			st.Tenants[0].Domains = []*agentv1.Domain{{Name: "move.example.com"}}
			f := newPendingFixture(t, st, "database:alice_shop", "user:alice_shop_u")
			f.web.down, f.refuse = true, "DROP "
			require.False(t, f.apply(t, change("t-alice", remove, st.Tenants[0].Domains[0])).Success)
			require.False(t, f.apply(t, change("t-alice", remove, st.Tenants[0].Databases[0])).Success)
			f.web.down, f.refuse = false, ""
			desired := f.state(t)
			if site {
				desired.Tenants = append(desired.Tenants, &agentv1.Tenant{Id: "t-bob", Username: "bob", Domains: st.Tenants[0].Domains})
			} else {
				desired.Tenants[0].Databases = st.Tenants[0].Databases
			}
			// An unrelated failure leaves the old state on disk after publication.
			desired.Tenants = append(desired.Tenants, &agentv1.Tenant{Id: "t-absent", Username: "absent", Runtime: &agentv1.RuntimeConfig{Runtime: "php"}})
			res, err := f.client.SyncState(t.Context(), desired)
			require.NoError(t, err)
			require.False(t, res.Success)
			f.restart(t)
			require.True(t, f.reconcile(t, "t-alice"))
			if site {
				assert.True(t, f.web.sites["move.example.com"])
			} else {
				assert.True(t, f.mariadb.snapshot()["database:alice_shop"])
			}
		})
	}
}

func TestPendingLoginImportRefused(t *testing.T) {
	// The cluster import RPC checks a PostgreSQL database and login
	// together. A single admission check must still see the reservation.
	pair := []db.Object{
		{Engine: "postgresql", Kind: db.KindDatabase, Name: "alice_shop"},
		{Engine: "postgresql", Kind: db.KindUser, Name: "alice_shop_u"},
	}
	for _, removed := range []string{"database", "login"} {
		t.Run(removed, func(t *testing.T) {
			st := aliceWithDatabases("active")
			tenant := st.Tenants[0]
			tenant.Databases[0].Engine = "postgresql"
			tenant.DatabaseUsers = []*agentv1.DatabaseUser{{Username: "alice_shop_u", Engine: "postgresql"}}
			tenant.Databases[0].Username = ""
			f := newPendingFixture(t, st)
			next := proto.Clone(st).(*agentv1.DesiredState)
			if removed == "database" {
				next.Tenants[0].Databases = nil
			} else {
				next.Tenants[0].DatabaseUsers = nil
			}
			require.NoError(t, orchestrator.FinishChange(f.store, st, next, tenant.Id, false))
			for _, obj := range pair {
				require.NoError(t, orchestrator.RequireDatabaseObjects(f.store, tenant.Id, []db.Object{obj}))
			}
			require.ErrorIs(t, orchestrator.RequireDatabaseObjects(f.store, tenant.Id, pair), db.ErrOwnership)
		})
	}
}

func TestPendingSkipsFailedAdmission(t *testing.T) {
	initial := twoTenants(nil, nil)
	initial.Tenants[0].Domains = []*agentv1.Domain{{Name: "old.example.com"}}
	f := newPendingFixture(t, initial)
	f.web.down = true
	require.False(t, f.apply(t, change("t-alice", remove, initial.Tenants[0].Domains[0])).Success)
	f.web.down = false
	_, err := f.orch.ReconcilePending(t.Context(), f.store, f.state(t), "t-alice", false)
	require.NoError(t, err)
	require.True(t, f.web.sites["old.example.com"])
	require.True(t, f.reconcile(t, "t-alice"))
	require.Empty(t, f.web.sites)
}

func TestSyncSiteTransferWithdrawsFirst(t *testing.T) {
	st := twoTenants(nil, nil)
	st.Tenants[0].Domains = []*agentv1.Domain{{Name: "move.example.com"}}
	f := newPendingFixture(t, st)
	st.Tenants = []*agentv1.Tenant{st.Tenants[1]}
	st.Tenants[0].Domains = []*agentv1.Domain{{Name: "move.example.com"}}
	res, err := f.client.SyncState(t.Context(), st)
	require.NoError(t, err)
	require.True(t, res.Success)
	assert.True(t, f.web.sites["move.example.com"])
}

func TestPendingSiteLockAfterWaiting(t *testing.T) {
	st := twoTenants(nil, nil)
	st.Tenants[0].Domains = []*agentv1.Domain{{Name: "move.example.com"}}
	f := newPendingFixture(t, st)
	unlockBob, err := f.store.TenantLocks().Lock(t.Context(), "t-bob")
	require.NoError(t, err)
	defer unlockBob()
	done := make(chan bool, 1)
	go func() {
		res, err := f.client.ApplyChange(t.Context(), change("t-bob", create, st.Tenants[0].Domains[0]))
		done <- err == nil && res.Success
	}()
	select {
	case <-done:
		t.Fatal("change did not wait")
	case <-time.After(100 * time.Millisecond):
	}
	// The first read by the waiting change preceded this failed removal.
	after := f.state(t)
	after.Tenants[0].Domains = nil
	require.NoError(t, orchestrator.FinishChange(f.store, st, after, "t-alice", false))
	unlockAlice, err := f.store.TenantLocks().Lock(t.Context(), "t-alice")
	require.NoError(t, err)
	defer unlockAlice()
	unlockBob()
	select {
	case <-done:
		t.Fatal("change missed the new pending site holder")
	case <-time.After(200 * time.Millisecond):
	}
	unlockAlice()
	require.True(t, <-done)
}

func TestPendingOwnerAfterInterruptedSync(t *testing.T) {
	f := newPendingFixture(t, aliceWithDatabases("active"), "database:alice_shop", "user:alice_shop_u")
	f.refuse = "DROP "
	require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})).Success)
	st := f.state(t)
	st.Tenants[0].Databases = []*agentv1.Database{{Name: "alice_shop", Engine: "mariadb", Username: "alice_new"}}
	f.refuse = "CREATE DATABASE"
	res, err := f.client.SyncState(t.Context(), st)
	require.NoError(t, err)
	require.False(t, res.Success)
	f.restart(t)
	f.refuse = ""
	start := len(f.exec.History())
	res, err = f.client.SyncState(t.Context(), st)
	require.NoError(t, err)
	require.True(t, res.Success)
	assert.True(t, slices.ContainsFunc(f.exec.History()[start:], func(rec platform.CmdRecord) bool {
		return strings.Contains(strings.Join(rec.Args, " "), "SELECT Db FROM mysql.db WHERE User = 'alice_shop_u'")
	}))
}

func TestPendingSuspendedCreation(t *testing.T) {
	f := newPendingFixture(t, twoTenants(nil, nil))
	request := change("t-new", create, &agentv1.Tenant{Id: "t-new", Username: "newacct", Status: "suspended",
		Databases: []*agentv1.Database{{Name: "new_db", Engine: "mariadb", Username: "new_u"}},
	})
	f.refuse = "CREATE DATABASE"
	require.False(t, f.apply(t, request).Success)
	f.restart(t)
	f.refuse = ""
	res := f.apply(t, request)
	require.True(t, res.Success, res.Message)
	require.True(t, f.mariadb.snapshot()["database:new_db"])
}

func TestPendingRetryWithOperationID(t *testing.T) {
	f := newPendingFixture(t, twoTenants(nil, nil))
	cache, err := state.NewIdempotency(f.store, time.Hour)
	require.NoError(t, err)
	f.client, _ = startProvisioningClient(t, f.orch, f.store, cache)
	domain := &agentv1.Domain{Name: "example.com"}
	require.True(t, f.apply(t, change("t-alice", create, domain)).Success)
	del := change("t-alice", remove, domain)
	del.OperationId = "del"
	f.web.down = true
	require.False(t, f.apply(t, del).Success)
	f.web.down = false
	require.True(t, f.apply(t, del).Success)
	require.Empty(t, f.web.sites)
	require.True(t, f.apply(t, change("t-alice", create, domain)).Success)
	require.True(t, f.apply(t, del).Success)
	require.True(t, f.web.sites[domain.Name])
}

func TestPendingDoesNotTrustUnclaimedNames(t *testing.T) {
	f := newPendingFixture(t, twoTenants(nil, nil), "database:unrelated", "user:unrelated")
	raw, err := proto.Marshal(&agentv1.Tenant{Id: "t-alice", Databases: []*agentv1.Database{{Name: "unrelated", Engine: "mariadb", Username: "unrelated"}}})
	require.NoError(t, err)
	require.NoError(t, f.store.Set("pending_changes", "t-alice", raw))
	_, err = f.orch.ReconcilePending(t.Context(), f.store, f.state(t), "t-alice", true)
	require.ErrorIs(t, err, db.ErrOwnership)
	assert.Len(t, f.mariadb.snapshot(), 2)
}

func TestPendingSharedOwnerStillAdmitted(t *testing.T) {
	st := aliceWithDatabases("active")
	st.Tenants[0].Databases = append(st.Tenants[0].Databases, &agentv1.Database{Name: "second", Username: "alice_shop_u", Engine: "mysql"})
	f := newPendingFixture(t, st, "database:alice_shop", "database:second", "user:alice_shop_u")
	f.refuse = "DROP "
	require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})).Success)
	require.NoError(t, orchestrator.RequireDatabaseObjects(f.store, "t-alice", []db.Object{{Engine: "mysql", Kind: db.KindUser, Name: "alice_shop_u"}}))
	f.refuse = ""
	require.True(t, f.reconcile(t, "t-alice"))
	assert.True(t, f.mariadb.snapshot()["user:alice_shop_u"])
}

func TestPendingCaseFoldedDatabase(t *testing.T) {
	f := newPendingFixture(t, aliceWithDatabases("active"), "database:alice_shop", "user:alice_shop_u")
	f.refuse = "DROP "
	require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})).Success)
	f.refuse = ""
	// The catalog may fold case. An admission may neither adopt a different
	// spelling without probing it nor leave a conflicting drop behind.
	require.False(t, f.apply(t, change("t-alice", create, &agentv1.Database{Name: "Alice_shop", Engine: "mariadb", Username: "alice_shop_u"})).Success)
}

func TestPendingOtherEngineDoesNotCancelRemoval(t *testing.T) {
	st := aliceWithDatabases("active")
	st.Tenants = append(st.Tenants, &agentv1.Tenant{Id: "t-bob", Username: "bob", Databases: []*agentv1.Database{{Name: "alice_shop", Engine: "postgresql", Username: "bob_u"}}})
	f := newPendingFixture(t, st, "database:alice_shop", "user:alice_shop_u")
	f.refuse = "DROP "
	require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})).Success)
	f.refuse = ""
	require.True(t, f.reconcile(t, "t-alice"))
	assert.False(t, f.mariadb.snapshot()["database:alice_shop"])
}

func TestPendingValidOversizeRecord(t *testing.T) {
	f := newPendingFixture(t, twoTenants(nil, nil))
	raw, err := proto.Marshal(&agentv1.Tenant{Id: "t-alice", CronJobs: []*agentv1.CronJob{{Id: strings.Repeat("x", 5<<20)}}})
	require.NoError(t, err)
	require.NoError(t, f.store.Set("pending_changes", "t-alice", raw))
	_, err = f.orch.ReconcilePending(t.Context(), f.store, f.state(t), "t-alice", true)
	require.ErrorContains(t, err, "too large")
	require.True(t, f.apply(t, change("t-bob", create, &agentv1.Domain{Name: "new.example.com"})).Success)
}

func TestPendingUnchangedDatabaseNeedsNoUpdate(t *testing.T) {
	for _, status := range []string{"active", "suspended"} {
		t.Run(status, func(t *testing.T) {
			f := newPendingFixture(t, aliceWithDatabases(status), "database:alice_shop", "user:alice_shop_u")
			f.web.down = status == "active"
			res := f.apply(t, change("t-alice", create, &agentv1.Domain{Name: "alice.example.com"}))
			require.Equal(t, !f.web.down, res.Success)
			raw, err := f.store.Get("pending_database_updates", "t-alice")
			require.NoError(t, err)
			assert.Empty(t, raw, "unrelated web changes must not schedule credential updates")
		})
	}
}

func TestPendingOwnerReusedBeforeDatabase(t *testing.T) {
	f := newPendingFixture(t, aliceWithDatabases("active"), "database:alice_shop", "user:alice_shop_u")
	f.refuse = "DROP "
	require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})).Success)
	f.refuse = ""
	require.True(t, f.apply(t, change("t-alice", create, &agentv1.Database{Name: "alice_other", Engine: "mariadb", Username: "alice_shop_u"})).Success)
	f.restart(t)
	start := len(f.exec.History())
	require.True(t, f.apply(t, change("t-alice", create, &agentv1.Database{Name: "alice_shop", Engine: "mariadb", Username: "alice_new"})).Success)
	queries := 0
	for _, rec := range f.exec.History()[start:] {
		if strings.Contains(strings.Join(rec.Args, " "), "SELECT Db FROM mysql.db WHERE User = 'alice_shop_u'") {
			queries++
		}
	}
	assert.Equal(t, 2, queries, "check both the live database and the former grant")
}

func TestPendingDatabaseSpellingAfterRestart(t *testing.T) {
	for _, op := range []string{"older agent", "engine alias"} {
		t.Run(op, func(t *testing.T) {
			f := newPendingFixture(t, aliceWithDatabases("active"), "database:alice_shop", "user:alice_shop_u")
			f.refuse = "DROP "
			require.False(t, f.apply(t, change("t-alice", remove, &agentv1.Database{Name: "alice_shop"})).Success)
			f.refuse = ""
			if op == "older agent" {
				st := aliceWithDatabases("active")
				st.Tenants[0].Databases[0].Name = "Alice_shop"
				require.NoError(t, orchestrator.SaveDesiredState(f.store, st))
				f.restart(t)
				_, err := f.orch.ReconcilePending(t.Context(), f.store, st, "t-alice", true)
				if err != nil {
					require.ErrorIs(t, err, db.ErrOwnership)
				}
			} else {
				res := f.apply(t, change("t-alice", create, &agentv1.Database{Name: "alice_shop", Engine: "mysql", Username: "alice_new"}))
				require.True(t, res.Success, res.Message)
			}
			assert.True(t, f.mariadb.snapshot()["database:alice_shop"])
		})
	}
}

// Older agents could record one site for two accounts. The server has one
// vhost for it, and the account the panel still names must keep it.
func TestSiteRecordedForTwoAccounts(t *testing.T) {
	site := func() []*agentv1.Domain { return []*agentv1.Domain{{Name: "moved.test"}} }
	for name, tc := range map[string]struct {
		tenant string
		kind   agentv1.ChangeType
		change any
	}{
		"unrelated change":        {"new", agentv1.ChangeType_CREATE, &agentv1.Domain{Name: "other.test"}},
		"old account drops it":    {"old", agentv1.ChangeType_DELETE, &agentv1.Domain{Name: "moved.test"}},
		"old account is deleted":  {"old", agentv1.ChangeType_DELETE, &agentv1.Tenant{Id: "old", Username: "alice"}},
		"old account gets a site": {"old", agentv1.ChangeType_CREATE, &agentv1.Domain{Name: "third.test"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPendingFixture(t, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				{Id: "old", Username: "alice", Status: "active", Domains: site()},
				{Id: "new", Username: "bobby", Status: "active", Domains: site()},
			}})
			result, err := f.client.ApplyChange(t.Context(), change(tc.tenant, tc.kind, tc.change))
			require.NoError(t, err)
			assert.True(t, result.GetSuccess(), result.GetMessage())
			assert.True(t, f.web.sites["moved.test"], "the site of the new account went offline")
		})
	}
}

// A sync that takes a shared site from both accounts must take it offline,
// and one that takes it from one account must not.
func TestSyncRemovesASharedSiteNobodyKeeps(t *testing.T) {
	tenant := func(id, user string, sites ...string) *agentv1.Tenant {
		out := &agentv1.Tenant{Id: id, Username: user, Status: "active"}
		for _, name := range sites {
			out.Domains = append(out.Domains, &agentv1.Domain{Name: name})
		}
		return out
	}
	for name, tc := range map[string]struct {
		desired []*agentv1.Tenant
		served  bool
	}{
		"both drop it":      {[]*agentv1.Tenant{tenant("old", "alice"), tenant("new", "bobby")}, false},
		"both are deleted":  {nil, false},
		"one keeps it":      {[]*agentv1.Tenant{tenant("old", "alice"), tenant("new", "bobby", "moved.test")}, true},
		"the other deleted": {[]*agentv1.Tenant{tenant("new", "bobby", "moved.test")}, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPendingFixture(t, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				tenant("old", "alice", "moved.test"), tenant("new", "bobby", "moved.test"),
			}})
			result, err := f.client.SyncState(t.Context(), &agentv1.DesiredState{Tenants: tc.desired})
			require.NoError(t, err)
			require.True(t, result.GetSuccess(), result.String())
			assert.Equal(t, tc.served, f.web.sites["moved.test"])
		})
	}
}
