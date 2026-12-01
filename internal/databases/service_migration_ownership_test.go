package databases

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	dbprov "github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// clusterMemberService is a database service on a cluster member whose
// desired state already holds another tenant's PostgreSQL database.
func clusterMemberService(t *testing.T) *Service {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id:            "t-owner",
		Databases:     []*agentv1.Database{{Name: "shop", Engine: "postgresql", Username: "shop_u", Password: "owner-secret"}},
		DatabaseUsers: []*agentv1.DatabaseUser{{Username: "shop_ro", Engine: "postgresql"}},
	}}}))
	return NewService(store)
}

func TestCreateMigratedDatabaseRefusesNamesItMayNotTake(t *testing.T) {
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		database string
		username string
		code     codes.Code
	}{
		{name: "another tenant's database", database: "shop", username: "new_u", code: codes.FailedPrecondition},
		{name: "another tenant's owner", database: "new_db", username: "shop_u", code: codes.FailedPrecondition},
		{name: "another tenant's user", database: "new_db", username: "shop_ro", code: codes.FailedPrecondition},
		{name: "postgres database", database: "postgres", username: "new_u", code: codes.InvalidArgument},
		{name: "replication role", database: "new_db", username: "replicator", code: codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := clusterMemberService(t)
			svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
				t.Fatal("must not create a database the tenant may not take")
				return nil
			}
			_, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
				TenantId: "t-new", Database: tc.database, Engine: "postgresql", Username: tc.username,
				SealedCredential: sealed, SealKey: key,
			})
			require.Error(t, err)
			assert.Equal(t, tc.code, status.Code(err), err.Error())
		})
	}
}

func TestCreateMigratedDatabaseAcceptsTheTenantsOwnNames(t *testing.T) {
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	svc := clusterMemberService(t)
	svc.probeMigrated = func(context.Context, string, string) (bool, error) { return false, nil }
	called := 0
	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
		called++
		return nil
	}
	// A migration resumed after the account's pointer moved finds its own
	// records; they are not another tenant's.
	_, err = svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId: "t-owner", Database: "shop", Engine: "postgresql", Username: "shop_u",
		SealedCredential: sealed, SealKey: key,
	})
	require.NoError(t, err)
	_, err = svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
		TenantId: "t-new", Database: "new_db", Engine: "postgresql", Username: "new_u",
		SealedCredential: sealed, SealKey: key,
	})
	require.NoError(t, err)
	assert.Equal(t, 2, called)
}

func TestImportMigratedDatabaseRefusesAnotherTenantsDatabase(t *testing.T) {
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)

	for _, header := range []*agentv1.ImportMigratedDatabaseHeader{
		{TenantId: "t-new", Database: "shop", Engine: "postgresql", Username: "new_u", SealedCredential: sealed, SealKey: key},
		{TenantId: "t-new", Database: "new_db", Engine: "postgresql", Username: "shop_u", SealedCredential: sealed, SealKey: key},
	} {
		svc := clusterMemberService(t)
		svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
			t.Fatal("must not import into a database another tenant holds")
			return nil
		}
		stream := &importStream{ctx: context.Background(), recvs: []recvResult{
			{req: headerReq(header)},
			{req: chunkReq([]byte("COPY data;"))},
		}}
		err := svc.ImportMigratedDatabase(stream)
		require.Error(t, err)
		assert.Equal(t, codes.FailedPrecondition, status.Code(err), err.Error())
	}
}

func TestMigrationAdmissionRefusesUnrecordedObjects(t *testing.T) {
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)
	for _, replica := range []bool{false, true} {
		t.Run(fmt.Sprint(replica), func(t *testing.T) {
			svc := clusterMemberService(t)
			svc.probeMigrated = func(context.Context, string, string) (bool, error) {
				if replica {
					return false, dbprov.ErrReplicaSkip
				}
				return true, nil
			}
			svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error {
				t.Fatal("unadmitted migration must not run DDL")
				return nil
			}
			resp, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{
				TenantId: "t-new", Database: "operator_db", Engine: "postgresql", Username: "operator_role", SealedCredential: sealed, SealKey: key,
			})
			if replica {
				require.NoError(t, err)
				assert.False(t, resp.Created)
			} else {
				require.Error(t, err)
				assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			}
			require.ErrorIs(t, orchestrator.RequireDatabaseObjects(svc.store, "t-new", []dbprov.Object{{Engine: "postgresql", Kind: dbprov.KindDatabase, Name: "operator_db"}}), dbprov.ErrOwnership)
		})
	}
}

func TestMigrationAdmissionSurvivesFailureAndAcceptsDesiredState(t *testing.T) {
	svc := clusterMemberService(t)
	svc.probeMigrated = func(context.Context, string, string) (bool, error) { return false, nil }
	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error { return errors.New("partial create") }
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)
	req := &agentv1.CreateMigratedDatabaseRequest{TenantId: "t-new", Database: "new_db", Engine: "postgresql", Username: "new_u", SealedCredential: sealed, SealKey: key}
	_, err = svc.CreateMigratedDatabase(context.Background(), req)
	require.Error(t, err)
	svc.probeMigrated = func(context.Context, string, string) (bool, error) { return true, nil }
	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error { return nil }
	res, err := svc.CreateMigratedDatabase(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, res.Created)
	current, err := orchestrator.LoadDesiredState(svc.store)
	require.NoError(t, err)
	desired := proto.Clone(current).(*agentv1.DesiredState)
	desired.Tenants = append(desired.Tenants, &agentv1.Tenant{Id: "t-new", Databases: []*agentv1.Database{{Name: "new_db", Engine: "postgresql", Username: "new_u"}}})
	exec := platform.NewMockExecutor()
	exec.Register("runuser", platform.CmdResult{Stdout: "1\n"}, nil)
	reg := provisioner.NewRegistry()
	reg.Register(dbprov.NewProvisioner(map[string]platform.Executor{"postgresql": exec}))
	orch := orchestrator.New(reg, "/home", false, false, false)
	require.NoError(t, orch.AdmitDatabases(context.Background(), svc.store, current, desired, "t-new"))
	assert.Empty(t, exec.History(), "a migration-created target is already admitted")
}

func TestMigrationKeepsCaseDistinctPostgresNames(t *testing.T) {
	svc := clusterMemberService(t)
	svc.probeMigrated = func(context.Context, string, string) (bool, error) { return false, nil }
	svc.createMigrated = func(context.Context, provisioner.DatabaseInfo) error { return nil }
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)
	res, err := svc.CreateMigratedDatabase(context.Background(), &agentv1.CreateMigratedDatabaseRequest{TenantId: "t-new", Database: "SHOP", Engine: "postgresql", Username: "new_u", SealKey: key, SealedCredential: sealed})
	require.NoError(t, err)
	assert.True(t, res.Created)
}
