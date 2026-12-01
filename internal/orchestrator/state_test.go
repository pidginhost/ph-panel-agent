package orchestrator_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestStatePersistAndLoad(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	desired := &agentv1.DesiredState{
		NodeId: "node1",
		Tenants: []*agentv1.Tenant{
			{
				Id: "t1", Username: "alice", Status: "active",
				Databases: []*agentv1.Database{{Name: "db1", Password: "secret123"}},
				Domains:   []*agentv1.Domain{{Name: "example.com", Ssl: &agentv1.SSLConfig{CustomKey: []byte("privkey")}}},
			},
		},
	}

	require.NoError(t, orchestrator.SaveDesiredState(store, desired))

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.NotNil(t, loaded)

	assert.Equal(t, "node1", loaded.NodeId)
	require.Len(t, loaded.Tenants, 1)
	assert.Equal(t, "alice", loaded.Tenants[0].Username)
	assert.Equal(t, "db1", loaded.Tenants[0].Databases[0].Name)
	assert.Equal(t, "example.com", loaded.Tenants[0].Domains[0].Name)

	// Custom SSL keys are deliberately persisted as plaintext in the
	// local 0600 bbolt state. Later unrelated tenant changes run the
	// full provisioner graph again, so replacing the key with a digest
	// would replay the digest into key.pem and break nginx reload.
	assert.Equal(t, []byte("privkey"), loaded.Tenants[0].Domains[0].Ssl.CustomKey)

	// Database passwords are deliberately persisted as plaintext.
	// The FileService + DatabaseService need the original to run
	// `mysql -u <u> -p<pw>` on a tenant's behalf after an agent
	// restart; digesting them silently breaks every tenant DB on
	// the first restart. The bbolt file is 0600 and only the
	// agent uid can read it. Caught 2026-04-30 for database
	// passwords and 2026-05-11 for custom SSL keys.
	assert.Equal(t, "secret123", loaded.Tenants[0].Databases[0].Password)
}

func TestLoadDesiredStateEmpty(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	loaded, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	assert.Nil(t, loaded)
}

func tenantIDs(ds *agentv1.DesiredState) []string {
	ids := make([]string, 0, len(ds.GetTenants()))
	for _, t := range ds.GetTenants() {
		ids = append(ids, t.Id)
	}
	return ids
}

func findTenant(ds *agentv1.DesiredState, id string) *agentv1.Tenant {
	for _, t := range ds.GetTenants() {
		if t.Id == id {
			return t
		}
	}
	return nil
}

// TestSaveTenantDesiredState_TouchesOnlyNamedTenants pins the fix for the
// cross-tenant lost update: a caller persisting its own tenant must not
// write back its (possibly stale) copy of any other tenant or node field.
func TestSaveTenantDesiredState_TouchesOnlyNamedTenants(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		NodeId: "node-1",
		Tenants: []*agentv1.Tenant{
			{Id: "ta", Username: "alice", Status: "active"},
			{Id: "tb", Username: "bob", Status: "suspended"}, // changed by someone else
			{Id: "tc", Username: "carol", Status: "active"},
		},
	}))

	// The caller's snapshot is stale for every tenant except ta.
	snapshot := &agentv1.DesiredState{
		NodeId: "stale-node",
		Tenants: []*agentv1.Tenant{
			{Id: "ta", Username: "alice", Status: "suspended"},
			{Id: "tb", Username: "bob", Status: "active"},
		},
	}
	require.NoError(t, orchestrator.SaveTenantDesiredState(store, snapshot, "ta"))

	got, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	assert.Equal(t, "node-1", got.NodeId)
	assert.Equal(t, []string{"ta", "tb", "tc"}, tenantIDs(got), "order and membership of other tenants must not change")
	assert.Equal(t, "suspended", findTenant(got, "ta").Status)
	assert.Equal(t, "suspended", findTenant(got, "tb").Status, "a stale copy of another tenant was written back")
	assert.NotNil(t, findTenant(got, "tc"), "a tenant missing from the snapshot was dropped")
}

func TestSaveTenantDesiredState_RemovesAndAppends(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	// Nothing stored yet: saving a tenant creates the state.
	require.NoError(t, orchestrator.SaveTenantDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "ta", Username: "alice"}},
	}, "ta"))
	require.NoError(t, orchestrator.SaveTenantDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "tb", Username: "bob"}},
	}, "tb"))

	got, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	assert.Equal(t, []string{"ta", "tb"}, tenantIDs(got))

	// A named tenant absent from the source is removed.
	require.NoError(t, orchestrator.SaveTenantDesiredState(store, &agentv1.DesiredState{}, "ta"))
	got, err = orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	assert.Equal(t, []string{"tb"}, tenantIDs(got))
}

func TestSaveTenantDesiredState_RefusesUndecodableState(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	garbage := []byte{0xff, 0xff, 0xff}
	require.NoError(t, store.Set("desired_state", "current", garbage))

	err = orchestrator.SaveTenantDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "ta", Username: "alice"}},
	}, "ta")
	require.Error(t, err, "a single-tenant save must not paper over state it cannot read")

	raw, err := store.Get("desired_state", "current")
	require.NoError(t, err)
	assert.Equal(t, garbage, raw)
}

// TestSaveSyncedDesiredState_KeepsTenantsOutsideTheSync pins that a full
// sync persists the tenants it held and the node fields, and leaves alone a
// tenant another caller created after the sync took its snapshot.
func TestSaveSyncedDesiredState_KeepsTenantsOutsideTheSync(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		NodeId: "old-node",
		Tenants: []*agentv1.Tenant{
			{Id: "ta", Username: "alice", Status: "active"},
			{Id: "tb", Username: "bob", Status: "active"},
			{Id: "tc", Username: "carol", Status: "active"}, // created during the sync
		},
	}))

	desired := &agentv1.DesiredState{
		NodeId:   "node-1",
		Hostname: "host-1",
		Tenants: []*agentv1.Tenant{
			{Id: "ta", Username: "alice", Status: "suspended"},
			{Id: "td", Username: "dave", Status: "active"},
		},
	}
	require.NoError(t, orchestrator.SaveSyncedDesiredState(store, desired, []string{"ta", "tb", "td"}))

	got, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	assert.Equal(t, "node-1", got.NodeId)
	assert.Equal(t, "host-1", got.Hostname)
	assert.Equal(t, []string{"ta", "tc", "td"}, tenantIDs(got))
	assert.Equal(t, "suspended", findTenant(got, "ta").Status)
}

// TestSaveSyncedDesiredState_RefusesUndecodableState: an unreadable stored
// value hides which database names other tenants hold, so a sync must not
// replace it. SyncState refuses such a state before provisioning, and the
// save refuses too rather than overwrite it.
func TestSaveSyncedDesiredState_RefusesUndecodableState(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	garbage := []byte{0xff, 0xff, 0xff}
	require.NoError(t, store.Set("desired_state", "current", garbage))

	desired := &agentv1.DesiredState{
		NodeId:  "node-1",
		Tenants: []*agentv1.Tenant{{Id: "ta", Username: "alice", Status: "active"}},
	}
	require.Error(t, orchestrator.SaveSyncedDesiredState(store, desired, []string{"ta"}))

	raw, err := store.Get("desired_state", "current")
	require.NoError(t, err)
	assert.Equal(t, garbage, raw)
}
