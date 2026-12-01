package orchestrator_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestDatabaseAdmissionPersistsOwnershipBeforeDDL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	exec := platform.NewMockExecutor()
	exec.Register("mariadb", platform.CmdResult{}, nil)
	checker := db.NewProvisioner(map[string]platform.Executor{"mariadb": exec})
	objects := []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "app"}, {Engine: "mariadb", Kind: db.KindUser, Name: "owner"}}
	require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "alice", objects, checker.CheckUnrecorded))
	require.NoError(t, store.Close())
	store, err = state.Open(path)
	require.NoError(t, err)
	// Simulate a partial create and process restart, before desired-state save.
	exec.Register("mariadb", platform.CmdResult{Stdout: "1\n"}, nil)
	require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "alice", objects, checker.CheckUnrecorded))
	require.ErrorIs(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "bob", objects, checker.CheckUnrecorded), db.ErrOwnership)
	require.NoError(t, orchestrator.RequireDatabaseObjects(store, "alice", objects))
	require.ErrorIs(t, orchestrator.RequireDatabaseObjects(store, "bob", objects), db.ErrOwnership)
}

func TestDatabaseAdmissionDoesNotReserveRejectedNames(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	exec := platform.NewMockExecutor()
	exec.Register("mariadb", platform.CmdResult{Stdout: "1\n"}, nil)
	checker := db.NewProvisioner(map[string]platform.Executor{"mariadb": exec})
	objects := []db.Object{{Engine: "mariadb", Kind: db.KindUser, Name: "exporter"}}
	require.ErrorIs(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "alice", objects, checker.CheckUnrecorded), db.ErrUnrecordedObject)
	require.ErrorIs(t, orchestrator.RequireDatabaseObjects(store, "alice", objects), db.ErrOwnership)
	raw, err := store.Get("database_ownership", "claims")
	require.NoError(t, err)
	assert.Empty(t, raw)
}

func TestAdmissionRecognizesLegacySharedCredentials(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	id := "01234567-89ab-4cde-8000-000000000001"
	// Ownership derives from the stored key; the encrypted blob is deliberately opaque.
	require.NoError(t, store.Set("shared_db", id, []byte("opaque sealed credentials")))
	objects := []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: db.SharedDatabaseName(id)}, {Engine: "mariadb", Kind: db.KindUser, Name: db.SharedDatabaseName(id)}}
	require.NoError(t, orchestrator.RequireDatabaseObjects(store, id, objects))
	require.ErrorIs(t, orchestrator.RequireDatabaseObjects(store, "other", objects), db.ErrOwnership)
}

func TestAdmissionReleasesRemovedObjectsButKeepsPendingMigration(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	objects := []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "app"}, {Engine: "mariadb", Kind: db.KindUser, Name: "owner"}}
	check := func(context.Context, []db.Object) error { return nil }
	require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "alice", objects, check))
	require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "bob", []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "pending"}}, check))
	before := stateOf(tenantWithDBs("alice", &agentv1.Database{Name: "app", Engine: "mariadb", Username: "owner"}))
	require.NoError(t, orchestrator.ReleaseDatabaseClaims(store, before, nil))
	require.ErrorIs(t, orchestrator.RequireDatabaseObjects(store, "alice", objects), db.ErrOwnership)
	require.NoError(t, orchestrator.RequireDatabaseObjects(store, "bob", []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "pending"}}))
	require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "carol", objects, check))
}

func TestRecordSharedDatabaseClaimsOutlivesTheSharedCredentials(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	id := "01234567-89ab-4cde-8000-000000000002"
	require.NoError(t, store.Set("shared_db", id, []byte("opaque sealed credentials")))

	require.NoError(t, store.Transact(func(tx *state.Tx) error {
		if err := orchestrator.RecordSharedDatabaseClaims(tx); err != nil {
			return err
		}
		return tx.DeleteBucket("shared_db")
	}))

	objects := []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: db.SharedDatabaseName(id)}, {Engine: "mariadb", Kind: db.KindUser, Name: db.SharedDatabaseName(id)}}
	require.NoError(t, orchestrator.RequireDatabaseObjects(store, id, objects))
	require.ErrorIs(t, orchestrator.RequireDatabaseObjects(store, "other", objects), db.ErrOwnership)
}
