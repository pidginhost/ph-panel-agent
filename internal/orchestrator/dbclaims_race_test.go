package orchestrator_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Admission runs under the admitting tenant's lock only, so two tenants can
// admit at the same time. The server probe sits between the ownership check
// and the record; these tests stop one admission inside its probe and let
// another writer change the claims meanwhile.

func blockingProbe() (check func(context.Context, []db.Object) error, probing <-chan struct{}, release func()) {
	started := make(chan struct{})
	done := make(chan struct{})
	return func(context.Context, []db.Object) error {
		close(started)
		<-done
		return nil
	}, started, func() { close(done) }
}

func admitAsync(store *state.Store, tenantID string, objects []db.Object, check func(context.Context, []db.Object) error) <-chan error {
	out := make(chan error, 1)
	go func() {
		out <- orchestrator.AdmitDatabaseObjects(context.Background(), store, tenantID, objects, check)
	}()
	return out
}

func noProbe(context.Context, []db.Object) error { return nil }

// TestAdmissionRefusesNameClaimedWhileProbing: bob claims a name while alice
// is probing the server for it. Alice's record must see bob's claim and fail,
// not overwrite it and leave both tenants owning the name.
func TestAdmissionRefusesNameClaimedWhileProbing(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	shop := []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "shop"}}

	check, probing, release := blockingProbe()
	alice := admitAsync(store, "alice", shop, check)
	<-probing // alice passed her ownership check and is probing the server

	require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "bob", shop, noProbe))
	release()

	require.ErrorIs(t, <-alice, db.ErrOwnership, "alice's admission overwrote bob's claim")
	require.NoError(t, orchestrator.RequireDatabaseObjects(store, "bob", shop))
	require.ErrorIs(t, orchestrator.RequireDatabaseObjects(store, "alice", shop), db.ErrOwnership)
}

// TestAdmissionKeepsClaimsReleasedWhileProbing: a claim released while
// another tenant is probing must stay released. Recording from a stale copy
// of the claims would bring it back and lock the name away forever.
func TestAdmissionKeepsClaimsReleasedWhileProbing(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	app := []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "app"}}
	require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "alice", app, noProbe))

	check, probing, release := blockingProbe()
	bob := admitAsync(store, "bob", []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "pending"}}, check)
	<-probing

	aliceHadApp := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "alice", Databases: []*agentv1.Database{{Name: "app", Engine: "mariadb"}},
	}}}
	require.NoError(t, orchestrator.ReleaseDatabaseClaims(store, aliceHadApp, nil))
	release()
	require.NoError(t, <-bob)

	require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "carol", app, noProbe),
		"bob's admission brought back alice's released claim")
}

// TestCommitTenantDesiredStateReleasesDroppedAdmissions: a successful save
// frees the names the tenant dropped, in the same transaction, while other
// tenants' pending admissions survive. A partial-failure save keeps them.
func TestCommitTenantDesiredStateReleasesDroppedAdmissions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		save     func(*state.Store, *agentv1.DesiredState, ...string) error
		released bool
	}{
		{"commit", orchestrator.CommitTenantDesiredState, true},
		{"partial failure save", orchestrator.SaveTenantDesiredState, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer store.Close()
			app := []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "app"}}
			pending := []db.Object{{Engine: "mariadb", Kind: db.KindDatabase, Name: "pending"}}
			require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "alice", app, noProbe))
			require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), store, "bob", pending, noProbe))
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				{Id: "alice", Databases: []*agentv1.Database{{Name: "app", Engine: "mariadb"}}},
			}}))

			require.NoError(t, tc.save(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "alice"}}}, "alice"))

			err = orchestrator.AdmitDatabaseObjects(context.Background(), store, "carol", app, noProbe)
			if tc.released {
				require.NoError(t, err, "alice's dropped database stayed claimed")
			} else {
				require.ErrorIs(t, err, db.ErrOwnership, "a partial failure must keep the admission")
			}
			require.NoError(t, orchestrator.RequireDatabaseObjects(store, "bob", pending))
		})
	}
}
