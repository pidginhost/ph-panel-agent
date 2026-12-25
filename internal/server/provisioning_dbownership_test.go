package server_test

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// dbOwnershipFixture runs the real db provisioner over a mock MariaDB whose
// existence probes all answer existing (or all answer missing).
type dbOwnershipFixture struct {
	client agentv1.ProvisioningServiceClient
	store  *state.Store
	exec   *platform.MockExecutor
}

func newDBOwnershipFixture(t *testing.T, initial *agentv1.DesiredState, objectsExist bool) *dbOwnershipFixture {
	t.Helper()
	exec := platform.NewMockExecutor()
	stdout := ""
	if objectsExist {
		stdout = "1\n"
	}
	exec.Register("mariadb", platform.CmdResult{ExitCode: 0, Stdout: stdout}, nil)
	return newDBOwnershipFixtureOn(t, initial, exec)
}

// newDBOwnershipFixtureOn is newDBOwnershipFixture over a caller's MariaDB.
func newDBOwnershipFixtureOn(t *testing.T, initial *agentv1.DesiredState, exec *platform.MockExecutor) *dbOwnershipFixture {
	t.Helper()
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	reg.Register(db.NewProvisioner(map[string]platform.Executor{"mariadb": exec}))
	orch := orchestrator.New(reg, "/home", true, false, false)

	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	if initial != nil {
		require.NoError(t, orchestrator.SaveDesiredState(store, initial))
	}
	client, _ := startProvisioningClient(t, orch, store, nil)
	return &dbOwnershipFixture{client: client, store: store, exec: exec}
}

func (f *dbOwnershipFixture) apply(t *testing.T, req *agentv1.ChangeRequest) *agentv1.ChangeResult {
	t.Helper()
	res, err := f.client.ApplyChange(context.Background(), req)
	require.NoError(t, err)
	return res
}

func (f *dbOwnershipFixture) state(t *testing.T) *agentv1.DesiredState {
	t.Helper()
	st, err := orchestrator.LoadDesiredState(f.store)
	require.NoError(t, err)
	return st
}

// mutatingSQL returns every command that could change the server, from its
// arguments or standard input. Existence probes run with -N -B and are
// read-only.
func (f *dbOwnershipFixture) mutatingSQL() []string {
	var out []string
	for _, rec := range f.exec.History() {
		joined := strings.Join(rec.Args, " ") + " " + rec.Stdin
		for _, verb := range []string{"CREATE", "GRANT", "ALTER", "DROP", "REVOKE"} {
			if strings.Contains(joined, verb) {
				out = append(out, joined)
				break
			}
		}
	}
	return out
}

func createDatabase(tenantID string, d *agentv1.Database) *agentv1.ChangeRequest {
	return &agentv1.ChangeRequest{TenantId: tenantID, Type: agentv1.ChangeType_CREATE, Change: &agentv1.ChangeRequest_Database{Database: d}}
}

func twoTenants(aliceDBs []*agentv1.Database, bobDBs []*agentv1.Database) *agentv1.DesiredState {
	return &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t-alice", Username: "alice", Status: "active", Databases: aliceDBs},
		{Id: "t-bob", Username: "bob", Status: "active", Databases: bobDBs},
	}}
}

func TestApplyChangeRefusesADatabaseAnotherTenantRecords(t *testing.T) {
	initial := twoTenants([]*agentv1.Database{{Name: "alice_shop", Engine: "mariadb", Username: "alice_shop_u", Password: "a"}}, nil)
	f := newDBOwnershipFixture(t, initial, false)

	for _, tc := range []struct {
		req  *agentv1.ChangeRequest
		want string
	}{
		{createDatabase("t-bob", &agentv1.Database{Name: "alice_shop", Engine: "mariadb", Username: "bob_u", Password: "known-to-bob"}), "another tenant"},
		{createDatabase("t-bob", &agentv1.Database{Name: "ALICE_SHOP", Engine: "mysql", Username: "bob_u", Password: "known-to-bob"}), "another tenant"},
		{createDatabase("t-bob", &agentv1.Database{Name: "bob_db", Engine: "mariadb", Username: "alice_shop_u", Password: "known-to-bob"}), "another tenant"},
		{&agentv1.ChangeRequest{TenantId: "t-bob", Type: agentv1.ChangeType_CREATE, Change: &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUser{
			Username: "alice_shop_u", Engine: "mariadb", Password: "known-to-bob",
		}}}, "another tenant"},
		{&agentv1.ChangeRequest{TenantId: "t-bob", Type: agentv1.ChangeType_CREATE, Change: &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUser{
			Username: "bob_ro", Engine: "mariadb", Password: "pw",
			Grants: []*agentv1.DatabaseGrant{{DatabaseName: "alice_shop", Privileges: []string{"ALL"}}},
		}}}, "not one of this tenant's databases"},
	} {
		res := f.apply(t, tc.req)
		assert.False(t, res.Success, "change %v must be refused", tc.req.Change)
		assert.Contains(t, res.Message, tc.want, "%v", tc.req.Change)
	}
	assert.True(t, proto.Equal(initial, f.state(t)), "a refused change must not reach the stored desired state")
	assert.Empty(t, f.mutatingSQL())
}

func TestApplyChangeRefusesReservedDatabaseNames(t *testing.T) {
	initial := twoTenants(nil, nil)
	f := newDBOwnershipFixture(t, initial, false)

	for _, req := range []*agentv1.ChangeRequest{
		createDatabase("t-bob", &agentv1.Database{Name: "mysql", Engine: "mariadb", Username: "bob_u", Password: "pw"}),
		createDatabase("t-bob", &agentv1.Database{Name: "Performance_Schema", Engine: "mariadb", Username: "bob_u", Password: "pw"}),
		createDatabase("t-bob", &agentv1.Database{Name: "bob_db", Engine: "mariadb", Username: "root", Password: "pw"}),
		{TenantId: "t-bob", Type: agentv1.ChangeType_CREATE, Change: &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUser{
			Username: "mysql", Engine: "mariadb", Password: "pw",
		}}},
		{TenantId: "t-carol", Type: agentv1.ChangeType_CREATE, Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id: "t-carol", Username: "carol", Status: "active",
			Databases: []*agentv1.Database{{Name: "sys", Engine: "mariadb", Username: "carol_u", Password: "pw"}},
		}}},
	} {
		res := f.apply(t, req)
		assert.False(t, res.Success, "change %v must be refused", req.Change)
		assert.Contains(t, res.Message, "reserved", "%v", req.Change)
	}
	assert.True(t, proto.Equal(initial, f.state(t)))
	assert.Empty(t, f.exec.History(), "a reserved name must not reach the server at all")
}

func TestApplyChangeRefusesAnExistingDatabaseNoTenantRecords(t *testing.T) {
	initial := twoTenants(nil, nil)
	f := newDBOwnershipFixture(t, initial, true)

	res := f.apply(t, createDatabase("t-bob", &agentv1.Database{Name: "roundcube", Engine: "mariadb", Username: "bob_rc", Password: "known-to-bob"}))
	assert.False(t, res.Success)
	assert.Contains(t, res.Message, "already exists")

	res = f.apply(t, &agentv1.ChangeRequest{TenantId: "t-bob", Type: agentv1.ChangeType_CREATE, Change: &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUser{
		Username: "exporter", Engine: "mariadb", Password: "known-to-bob",
	}}})
	assert.False(t, res.Success)
	assert.Contains(t, res.Message, "already exists")

	// Nothing was recorded, so the next reconcile has nothing to adopt.
	assert.True(t, proto.Equal(initial, f.state(t)))
	assert.NotEmpty(t, f.exec.History(), "the refusal comes from a server probe")
	assert.Empty(t, f.mutatingSQL(), "no GRANT, ALTER or CREATE may run against a foreign object")
}

func TestApplyChangeKeepsATenantsRecordedDatabaseWorking(t *testing.T) {
	// The database exists on the server and in the tenant's state, as every
	// database provisioned before these checks does.
	initial := twoTenants(nil, []*agentv1.Database{{Name: "bob_blog", Engine: "mariadb", Username: "bob_blog_u", Password: "old"}})
	f := newDBOwnershipFixture(t, initial, true)

	res := f.apply(t, &agentv1.ChangeRequest{TenantId: "t-bob", Type: agentv1.ChangeType_UPDATE, Change: &agentv1.ChangeRequest_Database{Database: &agentv1.Database{
		Name: "bob_blog", Engine: "mariadb", Username: "bob_blog_u", Password: "rotated",
	}}})
	require.True(t, res.Success, res.Message)
	require.NotEmpty(t, f.mutatingSQL(), "the rotation must reach the server")
	assert.Contains(t, strings.Join(f.mutatingSQL(), "\n"), "ALTER USER")
}

func TestApplyChangeRefusesToDropWhatAnotherTenantRecords(t *testing.T) {
	// Both tenants recorded "shop" before names were checked.
	initial := twoTenants(
		[]*agentv1.Database{{Name: "shop", Engine: "mariadb", Username: "alice_shop_u", Password: "a"}},
		[]*agentv1.Database{{Name: "shop", Engine: "mariadb", Username: "bob_shop_u", Password: "b"}},
	)
	f := newDBOwnershipFixture(t, initial, true)

	res := f.apply(t, &agentv1.ChangeRequest{TenantId: "t-bob", Type: agentv1.ChangeType_DELETE, Change: &agentv1.ChangeRequest_Database{Database: &agentv1.Database{Name: "shop"}}})
	assert.False(t, res.Success)
	assert.Contains(t, res.Message, "drop")

	res = f.apply(t, &agentv1.ChangeRequest{TenantId: "t-bob", Type: agentv1.ChangeType_DELETE, Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "t-bob"}}})
	assert.False(t, res.Success)
	assert.Contains(t, res.Message, "drop")

	assert.True(t, proto.Equal(initial, f.state(t)))
	assert.Empty(t, f.mutatingSQL(), "no DROP may run")
}

func TestSyncStateRefusesDatabasesTwoTenantsClaim(t *testing.T) {
	f := newDBOwnershipFixture(t, nil, false)

	_, err := f.client.SyncState(context.Background(), twoTenants(
		[]*agentv1.Database{{Name: "shop", Engine: "mariadb", Username: "alice_shop_u", Password: "a"}},
		[]*agentv1.Database{{Name: "shop", Engine: "mariadb", Username: "bob_shop_u", Password: "b"}},
	))
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Nil(t, f.state(t))
	assert.Empty(t, f.mutatingSQL())
}

func TestSyncStateCanRetryAfterPartialDatabaseCreation(t *testing.T) {
	f := newDBOwnershipFixture(t, nil, false)
	desired := twoTenants([]*agentv1.Database{{Name: "app", Engine: "mariadb", Username: "owner", Password: "pw"}}, nil)
	// The DB provisioner succeeds, but the runtime provisioner is missing.
	desired.Tenants[1].Runtime = &agentv1.RuntimeConfig{Runtime: "php"}
	first, err := f.client.SyncState(context.Background(), desired)
	require.NoError(t, err)
	require.False(t, first.Success)
	require.NotEmpty(t, f.mutatingSQL())
	f.exec.Register("mariadb", platform.CmdResult{Stdout: "1\n"}, nil)
	desired.Tenants[1].Runtime = nil
	second, err := f.client.SyncState(context.Background(), desired)
	require.NoError(t, err, "retry must recognize objects admitted before the failed sync")
	require.True(t, second.Success)
}

func TestApplyChangeRejectsEngineSwitchWithoutPoisoningState(t *testing.T) {
	initial := twoTenants([]*agentv1.Database{{Name: "app", Engine: "mariadb", Username: "owner"}}, nil)
	f := newDBOwnershipFixture(t, initial, false)
	res := f.apply(t, &agentv1.ChangeRequest{TenantId: "t-alice", Type: agentv1.ChangeType_UPDATE, Change: &agentv1.ChangeRequest_Database{Database: &agentv1.Database{Name: "app", Engine: "postgresql", Username: "owner"}}})
	assert.False(t, res.Success)
	assert.True(t, proto.Equal(initial, f.state(t)))
}

func TestConcurrentTenantsCannotClaimTheSameDatabase(t *testing.T) {
	f := newDBOwnershipFixture(t, twoTenants(nil, nil), false)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	f.exec.RegisterInputFunc("mariadb", func(stdin string, _ []string) (platform.CmdResult, error) {
		if strings.Contains(stdin, "CREATE DATABASE") {
			once.Do(func() { entered <- struct{}{}; <-release })
		}
		return platform.CmdResult{}, nil
	})
	type reply struct {
		result *agentv1.ChangeResult
		err    error
	}
	replies := make(chan reply, 2)
	call := func(tenant, user string) {
		result, err := f.client.ApplyChange(context.Background(), createDatabase(tenant, &agentv1.Database{Name: "contended", Engine: "mariadb", Username: user}))
		replies <- reply{result, err}
	}
	go call("t-alice", "alice_u")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first provision did not start")
	}
	go call("t-bob", "bob_u")
	// The first tenant is still in DDL; no other request may pass admission.
	// Tenants hold only their own locks, so the second request does not wait
	// for the first: the admission recorded before DDL refuses it at once.
	select {
	case got := <-replies:
		require.NoError(t, got.err)
		assert.False(t, got.result.Success, "second request passed admission during first tenant's DDL")
		assert.Contains(t, got.result.Message, "another tenant")
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("second request did not finish while the first tenant was in DDL")
	}
	close(release)
	select {
	case got := <-replies:
		require.NoError(t, got.err)
		assert.True(t, got.result.Success, got.result.GetMessage())
	case <-time.After(5 * time.Second):
		t.Fatal("provisioning did not finish")
	}
	saved := f.state(t)
	require.Len(t, saved.Tenants[0].Databases, 1)
	assert.Empty(t, saved.Tenants[1].Databases)
}

func TestSyncStateRejectsDuplicateTenantIDsBeforeDDL(t *testing.T) {
	f := newDBOwnershipFixture(t, nil, false)
	desired := twoTenants([]*agentv1.Database{{Name: "mysql", Engine: "mariadb", Username: "owner"}}, nil)
	desired.Tenants[1].Id = desired.Tenants[0].Id
	_, err := f.client.SyncState(context.Background(), desired)
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Empty(t, f.exec.History())
	assert.Nil(t, f.state(t))
}

// The panel drops a database's grants with its row, so the request names only
// the database. A grant left here made admission refuse the whole change.
func TestDeletingAGrantedDatabaseRemovesItsGrants(t *testing.T) {
	initial := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-bob", Username: "bob", Status: "active",
		Databases: []*agentv1.Database{
			{Name: "bob_db", Engine: "mariadb", Username: "bob_u"},
			{Name: "bob_kept", Engine: "mariadb", Username: "bob_u"},
		},
		DatabaseUsers: []*agentv1.DatabaseUser{{
			Username: "bob_ro", Engine: "mysql",
			Grants: []*agentv1.DatabaseGrant{
				{DatabaseName: "bob_db", Privileges: []string{"SELECT"}},
				{DatabaseName: "bob_kept", Privileges: []string{"SELECT"}},
			},
		}},
	}}}
	f := newDBOwnershipFixture(t, initial, false)
	res := f.apply(t, &agentv1.ChangeRequest{TenantId: "t-bob", Type: agentv1.ChangeType_DELETE,
		Change: &agentv1.ChangeRequest_Database{Database: &agentv1.Database{Name: "bob_db"}}})
	require.True(t, res.Success, res.Message)

	sql := strings.Join(f.mutatingSQL(), "\n")
	assert.Contains(t, sql, "DROP DATABASE IF EXISTS `bob_db`")
	assert.NotContains(t, sql, "DROP USER")
	tenant := f.state(t).Tenants[0]
	require.Len(t, tenant.Databases, 1)
	require.Len(t, tenant.DatabaseUsers[0].Grants, 1)
	assert.Equal(t, "bob_kept", tenant.DatabaseUsers[0].Grants[0].DatabaseName)
}
