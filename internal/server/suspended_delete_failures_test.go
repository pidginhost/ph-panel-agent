package server_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
)

func TestSuspendedDeletesReleaseAdmissionsOnlyAfterSuccess(t *testing.T) {
	for _, transition := range []struct {
		name, from, to string
		apply          bool
	}{
		{"apply", "suspended", "suspended", true},
		{"suspended sync", "suspended", "suspended", false},
		{"suspend", "active", "suspended", false},
		{"resume", "suspended", "active", false},
	} {
		for _, kind := range []string{db.KindDatabase, db.KindUser} {
			for _, outcome := range []string{"success", "drop failure"} {
				t.Run(transition.name+"/"+kind+"/"+outcome, func(t *testing.T) {
					server, exec := newFakeMariaDB("database:alice_shop", "user:alice_shop_u", "user:alice_ro")
					exec.RegisterFunc("mariadb", func(args []string) (platform.CmdResult, error) {
						if outcome == "drop failure" && strings.Contains(args[len(args)-1], "DROP ") {
							return platform.CmdResult{ExitCode: 1, Stderr: "drop refused"}, nil
						}
						return server.run(args)
					})
					f := newDBOwnershipFixtureOn(t, nil, exec)
					objects := []db.Object{
						{Engine: "mariadb", Kind: db.KindDatabase, Name: "alice_shop"},
						{Engine: "mariadb", Kind: db.KindUser, Name: "alice_shop_u"},
						{Engine: "mariadb", Kind: db.KindUser, Name: "alice_ro"},
					}
					require.NoError(t, orchestrator.AdmitDatabaseObjects(context.Background(), f.store, "t-alice", objects,
						func(context.Context, []db.Object) error { return nil }))
					initial := aliceWithDatabases(transition.from)
					require.NoError(t, orchestrator.SaveDesiredState(f.store, initial))
					desired := proto.Clone(initial).(*agentv1.DesiredState)
					desired.Tenants[0].Status = transition.to
					req := &agentv1.ChangeRequest{TenantId: "t-alice", Type: agentv1.ChangeType_DELETE}
					removed := objects[:2]
					if kind == db.KindDatabase {
						desired.Tenants[0].Databases = nil
						req.Change = &agentv1.ChangeRequest_Database{Database: &agentv1.Database{Name: "alice_shop"}}
					} else {
						desired.Tenants[0].DatabaseUsers = nil
						req.Change = &agentv1.ChangeRequest_DatabaseUser{DatabaseUser: &agentv1.DatabaseUser{
							Username: "alice_ro", Engine: "mariadb",
						}}
						removed = objects[2:]
					}

					var success bool
					if transition.apply {
						success = f.apply(t, req).Success
					} else {
						result, err := f.client.SyncState(context.Background(), desired)
						require.NoError(t, err)
						success = result.Success
					}
					require.Equal(t, outcome == "success", success)
					physical := server.snapshot()
					for _, obj := range removed {
						assert.Equal(t, !success, physical[obj.Kind+":"+obj.Name])
						err := orchestrator.RequireDatabaseObjects(f.store, "t-alice", []db.Object{obj})
						if success {
							assert.ErrorIs(t, err, db.ErrOwnership, "a successful drop must release admission")
						} else {
							assert.NoError(t, err, "a failed drop must keep admission")
						}
					}
					stored := f.state(t)
					if success || transition.apply {
						assert.True(t, proto.Equal(desired, stored), "an apply keeps intent even after partial failure")
					} else {
						assert.True(t, proto.Equal(initial, stored), "a failed full sync must retain its previous state")
					}
				})
			}
		}
	}
}
