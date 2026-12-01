package orchestrator_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// dbOrchestrator wires a real db provisioner over a mock executor whose
// existence probes answer existing.
func dbOrchestrator(t *testing.T, existing bool) (*orchestrator.Orchestrator, *platform.MockExecutor) {
	t.Helper()
	exec := platform.NewMockExecutor()
	stdout := ""
	if existing {
		stdout = "1\n"
	}
	exec.Register("mariadb", platform.CmdResult{ExitCode: 0, Stdout: stdout}, nil)
	reg := provisioner.NewRegistry()
	reg.Register(db.NewProvisioner(map[string]platform.Executor{"mariadb": exec}))
	return orchestrator.New(reg, "/home", false, false, false), exec
}

func tenantWithDBs(id string, dbs ...*agentv1.Database) *agentv1.Tenant {
	return &agentv1.Tenant{Id: id, Username: id, Status: "active", Databases: dbs}
}

func stateOf(tenants ...*agentv1.Tenant) *agentv1.DesiredState {
	return &agentv1.DesiredState{Tenants: tenants}
}

func noMutatingSQL(t *testing.T, exec *platform.MockExecutor) {
	t.Helper()
	for _, rec := range exec.History() {
		joined := strings.Join(rec.Args, " ")
		for _, verb := range []string{"CREATE", "GRANT", "ALTER", "DROP", "REVOKE"} {
			assert.NotContains(t, joined, verb)
		}
	}
}

func TestPreflightDatabasesRefusesAnotherTenantsDatabase(t *testing.T) {
	orch, exec := dbOrchestrator(t, false)
	shop := &agentv1.Database{Name: "shop", Engine: "mariadb", Username: "shop_owner"}
	current := stateOf(tenantWithDBs("t1", shop), tenantWithDBs("t2"))
	desired := stateOf(tenantWithDBs("t1", shop), tenantWithDBs("t2", &agentv1.Database{Name: "shop", Engine: "mariadb", Username: "t2_u"}))

	err := orch.PreflightDatabases(context.Background(), current, desired, "t2")
	require.Error(t, err)
	assert.True(t, errors.Is(err, db.ErrOwnership), "got %v", err)
	assert.Empty(t, exec.History(), "an ownership refusal needs no server probe")
}

func TestPreflightDatabasesRefusesExistingUnrecordedObject(t *testing.T) {
	orch, exec := dbOrchestrator(t, true)
	current := stateOf(tenantWithDBs("t1"))
	desired := stateOf(tenantWithDBs("t1", &agentv1.Database{Name: "roundcube", Engine: "mariadb", Username: "t1_rc"}))

	err := orch.PreflightDatabases(context.Background(), current, desired, "t1")
	require.Error(t, err)
	assert.True(t, errors.Is(err, db.ErrUnrecordedObject), "got %v", err)
	assert.NotEmpty(t, exec.History())
	noMutatingSQL(t, exec)
}

func TestPreflightDatabasesTrustsWhatTheTenantAlreadyRecords(t *testing.T) {
	// A legacy tenant's database exists on the server; rotating its password
	// must not be mistaken for adopting a foreign object.
	orch, exec := dbOrchestrator(t, true)
	current := stateOf(tenantWithDBs("t1", &agentv1.Database{Name: "blog", Engine: "mariadb", Username: "blog_u", Password: "old"}))
	desired := stateOf(tenantWithDBs("t1", &agentv1.Database{Name: "blog", Engine: "mariadb", Username: "blog_u", Password: "new"}))

	require.NoError(t, orch.PreflightDatabases(context.Background(), current, desired, "t1"))
	assert.Empty(t, exec.History(), "recorded objects are not probed")
}

func TestPreflightDatabasesRefusesATenantDeleteThatDropsAnotherTenantsDatabase(t *testing.T) {
	orch, _ := dbOrchestrator(t, false)
	shop := &agentv1.Database{Name: "shop", Engine: "mariadb", Username: "shop_owner"}
	current := stateOf(tenantWithDBs("t1", shop), tenantWithDBs("t2", &agentv1.Database{Name: "shop", Engine: "mariadb", Username: "t2_shop"}))
	desired := stateOf(tenantWithDBs("t1", shop))

	err := orch.PreflightDatabases(context.Background(), current, desired, "t2")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "drop")
}

func TestPreflightDatabasesNeedsADatabaseProvisionerForNewObjects(t *testing.T) {
	orch := orchestrator.New(provisioner.NewRegistry(), "/home", false, false, false)
	current := stateOf(tenantWithDBs("t1"))
	desired := stateOf(tenantWithDBs("t1", &agentv1.Database{Name: "t1_db", Engine: "mariadb", Username: "t1_u"}))

	err := orch.PreflightDatabases(context.Background(), current, desired, "t1")
	require.Error(t, err)
}

func TestPreflightDatabasesIgnoresChangesWithoutDatabases(t *testing.T) {
	orch := orchestrator.New(provisioner.NewRegistry(), "/home", false, false, false)
	current := stateOf(&agentv1.Tenant{Id: "t1", Username: "t1", Status: "active"})
	desired := stateOf(&agentv1.Tenant{Id: "t1", Username: "t1", Status: "suspended"})
	require.NoError(t, orch.PreflightDatabases(context.Background(), current, desired, "t1"))
	require.NoError(t, orch.PreflightDatabases(context.Background(), nil, desired, "t1"))
}

func TestDatabaseHoldingsIndexesDesiredState(t *testing.T) {
	holdings := orchestrator.DatabaseHoldings(stateOf(
		&agentv1.Tenant{Id: "t1", Databases: []*agentv1.Database{{Name: "shop", Engine: "mysql", Username: "shop_owner"}},
			DatabaseUsers: []*agentv1.DatabaseUser{{Username: "shop_ro", Engine: "mariadb"}}},
	))
	assert.True(t, holdings.HeldByOther("t2", db.Object{Engine: "mariadb", Kind: db.KindDatabase, Name: "SHOP"}))
	assert.True(t, holdings.HeldByOther("t2", db.Object{Engine: "mariadb", Kind: db.KindUser, Name: "shop_owner"}))
	assert.True(t, holdings.HeldByOther("t2", db.Object{Engine: "mysql", Kind: db.KindUser, Name: "shop_ro"}))
	assert.False(t, holdings.HeldByOther("t1", db.Object{Engine: "mariadb", Kind: db.KindDatabase, Name: "shop"}))
	assert.False(t, holdings.HeldByOther("t2", db.Object{Engine: "postgresql", Kind: db.KindDatabase, Name: "shop"}))
	assert.False(t, orchestrator.DatabaseHoldings(nil).HeldByOther("t2", db.Object{Engine: "mariadb", Kind: db.KindDatabase, Name: "shop"}))
}

func TestRefuseObjectsHeldByOthersReadsStoredState(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	shared := db.SharedDatabaseName("2b17e0e5-5411-4a0b-9c1d-5e6f7a8b9c0d")
	obj := func(kind, name string) db.Object { return db.Object{Engine: "mariadb", Kind: kind, Name: name} }

	require.NoError(t, orchestrator.RefuseObjectsHeldByOthers(store, "t-victim", obj(db.KindDatabase, shared)),
		"an agent without desired state holds nothing")

	// A tenant that named a database after another tenant's shared
	// database before names were checked.
	require.NoError(t, orchestrator.SaveDesiredState(store, stateOf(
		tenantWithDBs("t-squatter", &agentv1.Database{Name: shared, Engine: "mariadb", Username: "squat_u"}),
	)))
	err = orchestrator.RefuseObjectsHeldByOthers(store, "t-victim", obj(db.KindDatabase, shared), obj(db.KindUser, shared))
	require.Error(t, err)
	assert.True(t, errors.Is(err, db.ErrOwnership), "got %v", err)

	err = orchestrator.RefuseObjectsHeldByOthers(store, "t-victim", obj(db.KindDatabase, "victim_db"), obj(db.KindUser, "squat_u"))
	require.Error(t, err, "the user namespace is checked too")

	require.NoError(t, orchestrator.RefuseObjectsHeldByOthers(store, "t-squatter", obj(db.KindDatabase, shared)),
		"a tenant's own records are not another tenant's")
}

func TestReconcileDoesNotReapplyLegacyForeignGrants(t *testing.T) {
	orch, exec := dbOrchestrator(t, true)
	desired := stateOf(tenantWithDBs("t1", &agentv1.Database{Name: "shop", Engine: "mariadb", Username: "owner"}), tenantWithDBs("t2", &agentv1.Database{Name: "shop", Engine: "mariadb", Username: "intruder"}))
	result, err := orch.Reconcile(context.Background(), desired)
	require.NoError(t, err)
	assert.False(t, result.Success)
	noMutatingSQL(t, exec)
}

func TestPreflightRefusesOwnershipTransferWithinOneSnapshot(t *testing.T) {
	orch, exec := dbOrchestrator(t, false)
	current := stateOf(tenantWithDBs("t1", &agentv1.Database{Name: "shop", Engine: "mariadb", Username: "owner"}))
	desired := stateOf(tenantWithDBs("t2", &agentv1.Database{Name: "shop", Engine: "mariadb", Username: "new_owner"}))
	require.ErrorIs(t, orch.PreflightDatabases(context.Background(), current, desired, "t2"), db.ErrOwnership)
	assert.Empty(t, exec.History())
}
