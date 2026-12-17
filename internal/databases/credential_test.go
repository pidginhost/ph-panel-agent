package databases

import (
	"context"
	"errors"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// The database clients act on meta-commands read from their input -- `\copy`,
// `\i` and `\!` for psql, `system` and `source` for the mariadb client -- so
// whoever authored the SQL decides what the client process does. The SQL comes
// from a tenant through db-manager, and from a stranger's backup during a
// cPanel migration. Every invocation therefore has to name the tenant's own
// account, so the blast radius is the tenant's own files rather than the node.

func TestExecuteSQLRunsAsTheTenant(t *testing.T) {
	svc := newCredentialTestService(t)

	var got *tenantcmd.Credential
	svc.execute = func(_ context.Context, cred *tenantcmd.Credential, _ *agentv1.Database, _ string) (*agentv1.ExecuteSQLResponse, error) {
		got = cred
		return &agentv1.ExecuteSQLResponse{}, nil
	}

	_, err := svc.ExecuteSQL(context.Background(), &agentv1.ExecuteSQLRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Sql:      "SELECT 1",
	})
	require.NoError(t, err)
	require.Equal(t, &tenantcmd.Credential{UID: 1001, GID: 1001}, got)
}

func TestExportDatabaseRunsAsTheTenant(t *testing.T) {
	svc := newCredentialTestService(t)

	var got *tenantcmd.Credential
	svc.dump = func(_ context.Context, cred *tenantcmd.Credential, _ *agentv1.Database) ([]byte, error) {
		got = cred
		return []byte("-- dump"), nil
	}

	_, err := svc.ExportDatabase(context.Background(), &agentv1.ExportDatabaseRequest{
		TenantId: "tenant-1",
		Database: "app_db",
	})
	require.NoError(t, err)
	require.Equal(t, &tenantcmd.Credential{UID: 1001, GID: 1001}, got)
}

func TestImportDatabaseRunsAsTheTenant(t *testing.T) {
	svc := newCredentialTestService(t)

	var got *tenantcmd.Credential
	svc.importDump = func(_ context.Context, cred *tenantcmd.Credential, _ *agentv1.Database, _ []byte) error {
		got = cred
		return nil
	}

	_, err := svc.ImportDatabase(context.Background(), &agentv1.ImportDatabaseRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Data:     []byte("SELECT 1;"),
	})
	require.NoError(t, err)
	require.Equal(t, &tenantcmd.Credential{UID: 1001, GID: 1001}, got)
}

// TestImportCpanelDumpRunsAsTheDestinationTenant is the migration path: the
// dump is authored end to end by whoever owned the source cPanel account and
// an operator restores it as routine business, so the client must not be root.
func TestImportCpanelDumpRunsAsTheDestinationTenant(t *testing.T) {
	svc := newCredentialTestService(t)

	var got *tenantcmd.Credential
	svc.runImport = func(_ context.Context, cred *tenantcmd.Credential, _ []string, _ io.Reader, _ string, _ ...string) (string, error) {
		got = cred
		return "", nil
	}

	cred := &tenantcmd.Credential{UID: 2002, GID: 2002}
	require.NoError(t, svc.ImportCpanelDump(context.Background(), cred, "alice", "mariadb", "app_db", "alice", "secret", strings.NewReader("SELECT 1;")))
	require.Equal(t, cred, got)
}

// TestExecuteSQLFailsWhenTheTenantAccountCannotBeResolved keeps a node from
// falling back to a root client when the tenant's system account is missing.
func TestExecuteSQLFailsWhenTheTenantAccountCannotBeResolved(t *testing.T) {
	svc := newCredentialTestService(t)
	svc.credential = func(*agentv1.Tenant) (*tenantcmd.Credential, error) {
		return nil, errors.New("no such user")
	}
	svc.execute = func(context.Context, *tenantcmd.Credential, *agentv1.Database, string) (*agentv1.ExecuteSQLResponse, error) {
		t.Fatal("the client must not run when the tenant account is unresolved")
		return nil, nil
	}

	_, err := svc.ExecuteSQL(context.Background(), &agentv1.ExecuteSQLRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Sql:      "SELECT 1",
	})
	require.Error(t, err)
}

func newCredentialTestService(t *testing.T) *Service {
	t.Helper()
	svc := newDatabaseTestService(t)
	svc.credential = func(*agentv1.Tenant) (*tenantcmd.Credential, error) {
		return &tenantcmd.Credential{UID: 1001, GID: 1001}, nil
	}
	return svc
}

func TestDatabaseClientsRefuseMissingCredentialUnderRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent")
	}
	svc := newDatabaseTestService(t)
	// MariaDB statement statistics are read with the agent's own access, so
	// the tenant-facing slow-query client is PostgreSQL's.
	require.NoError(t, orchestrator.SaveDesiredState(svc.store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "tenant-1",
			Databases: []*agentv1.Database{
				{Name: "app_db", Engine: "mariadb", Username: "alice", Password: "secret"},
				{Name: "pg_app", Engine: "postgresql", Username: "alice", Password: "secret"},
			},
		}},
	}))
	// Even if the resolver accidentally returned the non-root fallback on a
	// root node, Run must independently refuse every tenant-facing launch.
	svc.credential = func(*agentv1.Tenant) (*tenantcmd.Credential, error) { return nil, nil }
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"execute", func() error {
			_, err := svc.ExecuteSQL(context.Background(), &agentv1.ExecuteSQLRequest{TenantId: "tenant-1", Database: "app_db", Sql: "SELECT 1"})
			return err
		}},
		{"tables", func() error {
			_, err := svc.ListTables(context.Background(), &agentv1.ListTablesRequest{TenantId: "tenant-1", Database: "app_db"})
			return err
		}},
		{"columns", func() error {
			_, err := svc.ListColumns(context.Background(), &agentv1.ListColumnsRequest{TenantId: "tenant-1", Database: "app_db", Table: "items"})
			return err
		}},
		{"data", func() error {
			_, err := svc.GetTableData(context.Background(), &agentv1.GetTableDataRequest{TenantId: "tenant-1", Database: "app_db", Table: "items"})
			return err
		}},
		{"slow queries", func() error {
			_, err := svc.ListSlowQueries(context.Background(), &agentv1.ListSlowQueriesRequest{TenantId: "tenant-1", Database: "pg_app"})
			return err
		}},
		{"export", func() error {
			_, err := svc.ExportDatabase(context.Background(), &agentv1.ExportDatabaseRequest{TenantId: "tenant-1", Database: "app_db"})
			return err
		}},
		{"stream export", func() error {
			return svc.ExportDatabaseStream(&agentv1.ExportDatabaseStreamRequest{TenantId: "tenant-1", Database: "app_db"}, &chunkSink{ctx: context.Background()})
		}},
		{"import", func() error {
			_, err := svc.ImportDatabase(context.Background(), &agentv1.ImportDatabaseRequest{TenantId: "tenant-1", Database: "app_db", Data: []byte("SELECT 1;")})
			return err
		}},
		{"cpanel", func() error {
			return svc.ImportCpanelDump(context.Background(), nil, "alice", "mariadb", "app_db", "alice", "secret", strings.NewReader("SELECT 1;"))
		}},
		{"cluster import", func() error {
			db := &agentv1.Database{Name: "pg_app", Engine: "postgresql", Username: "app_pg_user", Password: "secret"}
			return importClusterDatabaseDump(context.Background(), nil, db, []byte("SELECT 1;"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorContains(t, tc.run(), "cannot run a tenant command as root")
		})
	}
}

func TestCredentialForTenantUsesTheNodeAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		cred, err := credentialForTenant(nil)
		require.NoError(t, err)
		require.Nil(t, cred)
		return
	}
	for _, tc := range []struct {
		name   string
		tenant *agentv1.Tenant
	}{
		{"nil", nil},
		{"empty", &agentv1.Tenant{}},
		{"whitespace", &agentv1.Tenant{Username: " \t "}},
		{"missing", &agentv1.Tenant{Username: "phpanel-test-missing-account"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cred, err := credentialForTenant(tc.tenant)
			require.Error(t, err)
			require.Nil(t, cred)
		})
	}
	u, err := user.Lookup("nobody")
	require.NoError(t, err)
	uid, err := strconv.Atoi(u.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(u.Gid)
	require.NoError(t, err)
	cred, err := credentialForTenant(&agentv1.Tenant{Username: u.Username})
	require.NoError(t, err)
	require.Equal(t, &tenantcmd.Credential{UID: uid, GID: gid}, cred)
}
