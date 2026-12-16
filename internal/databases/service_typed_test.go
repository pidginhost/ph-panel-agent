package databases

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

func TestListTablesUsesTypedSQLAndParsesRows(t *testing.T) {
	svc := newDatabaseTestService(t)
	var seenSQL string
	svc.execute = func(_ context.Context, _ *tenantcmd.Credential, db *agentv1.Database, sql string) (*agentv1.ExecuteSQLResponse, error) {
		require.Equal(t, "app_db", db.Name)
		seenSQL = sql
		return rows(
			[]string{"table_name", "row_count", "data_size", "comment", "engine"},
			[]string{"users", "12", "4096", "Customer logins", "InnoDB"},
		), nil
	}

	resp, err := svc.ListTables(context.Background(), &agentv1.ListTablesRequest{
		TenantId: "tenant-1",
		Database: "app_db",
	})
	require.NoError(t, err)

	assert.Contains(t, seenSQL, "information_schema.TABLES")
	assert.Contains(t, seenSQL, "TABLE_SCHEMA = 'app_db'")
	require.Len(t, resp.Tables, 1)
	assert.Equal(t, &agentv1.DatabaseTable{
		Name:     "users",
		RowCount: 12,
		DataSize: 4096,
		Comment:  "Customer logins",
		Engine:   "InnoDB",
	}, resp.Tables[0])
}

func TestListColumnsUsesTypedSQLAndParsesPrimaryKey(t *testing.T) {
	svc := newDatabaseTestService(t)
	var seenSQL string
	svc.execute = func(_ context.Context, _ *tenantcmd.Credential, _ *agentv1.Database, sql string) (*agentv1.ExecuteSQLResponse, error) {
		seenSQL = sql
		return rows(
			[]string{"name", "type", "nullable", "default_value", "column_key", "extra", "max_length", "ordinal_position"},
			[]string{"id", "bigint", "NO", "", "PRI", "auto_increment", "", "1"},
		), nil
	}

	resp, err := svc.ListColumns(context.Background(), &agentv1.ListColumnsRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Table:    "users",
	})
	require.NoError(t, err)

	assert.Contains(t, seenSQL, "information_schema.COLUMNS")
	assert.Contains(t, seenSQL, "TABLE_NAME = 'users'")
	require.Len(t, resp.Columns, 1)
	assert.Equal(t, &agentv1.DatabaseColumn{
		Name:            "id",
		DataType:        "bigint",
		Nullable:        false,
		IsPrimaryKey:    true,
		IsAutoIncrement: true,
		OrdinalPosition: 1,
	}, resp.Columns[0])
}

func TestGetTableDataBuildsTypedQueriesAndParsesRows(t *testing.T) {
	svc := newDatabaseTestService(t)
	var seen []string
	svc.execute = func(_ context.Context, _ *tenantcmd.Credential, _ *agentv1.Database, sql string) (*agentv1.ExecuteSQLResponse, error) {
		seen = append(seen, sql)
		switch len(seen) {
		case 1:
			return rows(
				[]string{"id", "name"},
				[]string{"1", "Ada"},
				[]string{"2", "Grace"},
			), nil
		case 2:
			return rows([]string{"count"}, []string{"2"}), nil
		case 3:
			return rows([]string{"column_name"}, []string{"id"}), nil
		default:
			t.Fatalf("unexpected query %d: %s", len(seen), sql)
			return nil, nil
		}
	}

	resp, err := svc.GetTableData(context.Background(), &agentv1.GetTableDataRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Table:    "users",
		Offset:   10,
		Limit:    2,
		SortBy:   "name",
		SortDir:  "desc",
		Filters: []*agentv1.DatabaseColumnFilter{
			{Column: "status", Operator: "=", Value: "active"},
		},
	})
	require.NoError(t, err)

	assert.Equal(t, "SELECT * FROM `users` WHERE `status` = 'active' ORDER BY `name` DESC LIMIT 2 OFFSET 10", seen[0])
	assert.Equal(t, "SELECT COUNT(*) FROM `users` WHERE `status` = 'active'", seen[1])
	assert.Contains(t, seen[2], "information_schema.KEY_COLUMN_USAGE")
	assert.Equal(t, []string{"id", "name"}, resp.Columns)
	assert.Equal(t, int64(2), resp.TotalRows)
	assert.Equal(t, []string{"id"}, resp.PrimaryKeyColumns)
	require.Len(t, resp.Rows, 2)
	assert.Equal(t, "Ada", resp.Rows[0].Values[1].Value)
}

func TestGetTableDataRejectsUnsafeTypedRequest(t *testing.T) {
	svc := newDatabaseTestService(t)
	svc.execute = func(context.Context, *tenantcmd.Credential, *agentv1.Database, string) (*agentv1.ExecuteSQLResponse, error) {
		t.Fatal("unsafe request should be rejected before SQL execution")
		return nil, nil
	}

	_, err := svc.GetTableData(context.Background(), &agentv1.GetTableDataRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Table:    "users; DROP TABLE users",
		Limit:    10,
	})
	require.Error(t, err)
}

// Tenant logins cannot read performance_schema, which holds every session's
// statement text, so the digest read runs with the agent's server access and
// filters to the tenant's own schema.
func TestListSlowQueriesUsesEngineStatsAndParsesRows(t *testing.T) {
	svc := newDatabaseTestService(t)
	svc.execute = func(context.Context, *tenantcmd.Credential, *agentv1.Database, string) (*agentv1.ExecuteSQLResponse, error) {
		t.Fatal("a tenant login cannot read MariaDB statement statistics")
		return nil, nil
	}
	var seenSQL string
	svc.queryMariaDBStats = func(_ context.Context, sql string) (*agentv1.ExecuteSQLResponse, error) {
		seenSQL = sql
		return rows(
			[]string{"digest", "sample", "count", "total_time_ms", "avg_time_ms", "max_time_ms", "rows_examined", "rows_sent", "first_seen", "last_seen"},
			[]string{"abc123", "SELECT * FROM users WHERE id = ?", "7", "245.5", "35.071", "90.25", "700", "7", "2026-05-10 12:00:00", "2026-05-10 12:15:00"},
		), nil
	}

	resp, err := svc.ListSlowQueries(context.Background(), &agentv1.ListSlowQueriesRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Limit:    5,
	})
	require.NoError(t, err)

	assert.Contains(t, seenSQL, "performance_schema.events_statements_summary_by_digest")
	assert.Contains(t, seenSQL, "SCHEMA_NAME = 'app_db'")
	assert.Contains(t, seenSQL, "LIMIT 5")
	require.Len(t, resp.Queries, 1)
	assert.Equal(t, &agentv1.SlowQuerySample{
		Digest:       "abc123",
		Sample:       "SELECT * FROM users WHERE id = ?",
		Count:        7,
		TotalTimeMs:  245.5,
		AvgTimeMs:    35.071,
		MaxTimeMs:    90.25,
		RowsExamined: 700,
		RowsSent:     7,
		FirstSeen:    "2026-05-10 12:00:00",
		LastSeen:     "2026-05-10 12:15:00",
	}, resp.Queries[0])
}

// pg_stat_statements hides other roles' statements from a tenant login, so
// the PostgreSQL read keeps the tenant's own account.
func TestListSlowQueriesReadsPostgresStatsAsTheTenant(t *testing.T) {
	svc := newDatabaseTestService(t)
	require.NoError(t, orchestrator.SaveDesiredState(svc.store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:        "tenant-1",
			Databases: []*agentv1.Database{{Name: "pg_app", Engine: "postgresql", Username: "alice", Password: "fake-pw"}},
		}},
	}))
	svc.queryMariaDBStats = func(context.Context, string) (*agentv1.ExecuteSQLResponse, error) {
		t.Fatal("PostgreSQL statistics are read as the tenant")
		return nil, nil
	}
	var seenSQL string
	var seenCred *tenantcmd.Credential
	svc.execute = func(_ context.Context, cred *tenantcmd.Credential, db *agentv1.Database, sql string) (*agentv1.ExecuteSQLResponse, error) {
		require.Equal(t, "pg_app", db.Name)
		seenSQL, seenCred = sql, cred
		return rows([]string{"queryid", "query", "calls", "total", "mean", "max", "rows", "rows", "first", "last"}), nil
	}

	_, err := svc.ListSlowQueries(context.Background(), &agentv1.ListSlowQueriesRequest{TenantId: "tenant-1", Database: "pg_app"})
	require.NoError(t, err)
	assert.Contains(t, seenSQL, "FROM pg_stat_statements")
	assert.Equal(t, &tenantcmd.Credential{UID: 1001, GID: 1001}, seenCred)
}

func TestListSlowQueriesRejectsUnsafeDatabase(t *testing.T) {
	svc := newDatabaseTestService(t)
	svc.execute = func(context.Context, *tenantcmd.Credential, *agentv1.Database, string) (*agentv1.ExecuteSQLResponse, error) {
		t.Fatal("unsafe request should be rejected before SQL execution")
		return nil, nil
	}
	svc.queryMariaDBStats = func(context.Context, string) (*agentv1.ExecuteSQLResponse, error) {
		t.Fatal("unsafe request should be rejected before SQL execution")
		return nil, nil
	}

	_, err := svc.ListSlowQueries(context.Background(), &agentv1.ListSlowQueriesRequest{
		TenantId: "tenant-1",
		Database: "other_db",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not accessible")
}

func TestExportDatabaseUsesNativeDumpAndValidatesOwnership(t *testing.T) {
	svc := newDatabaseTestService(t)
	var called bool
	svc.dump = func(_ context.Context, _ *tenantcmd.Credential, db *agentv1.Database) ([]byte, error) {
		called = true
		require.Equal(t, "app_db", db.Name)
		require.Equal(t, "alice", db.Username)
		return []byte("CREATE TABLE users (id int);\n"), nil
	}

	resp, err := svc.ExportDatabase(context.Background(), &agentv1.ExportDatabaseRequest{
		TenantId: "tenant-1",
		Database: "app_db",
	})
	require.NoError(t, err)

	assert.True(t, called)
	assert.Equal(t, "app_db.sql", resp.Filename)
	assert.Equal(t, "application/sql", resp.ContentType)
	assert.Equal(t, "mariadb", resp.Engine)
	assert.Equal(t, []byte("CREATE TABLE users (id int);\n"), resp.Data)

	_, err = svc.ExportDatabase(context.Background(), &agentv1.ExportDatabaseRequest{
		TenantId: "tenant-1",
		Database: "other_db",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not accessible")
}

func TestImportDatabaseUsesNativeImporterAndRejectsEmptyDump(t *testing.T) {
	svc := newDatabaseTestService(t)
	var imported []byte
	svc.importDump = func(_ context.Context, _ *tenantcmd.Credential, db *agentv1.Database, dump []byte) error {
		require.Equal(t, "app_db", db.Name)
		imported = append([]byte(nil), dump...)
		return nil
	}

	resp, err := svc.ImportDatabase(context.Background(), &agentv1.ImportDatabaseRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Data:     []byte("CREATE TABLE users (id int);\n"),
	})
	require.NoError(t, err)

	assert.Equal(t, []byte("CREATE TABLE users (id int);\n"), imported)
	assert.True(t, resp.Success)
	assert.Equal(t, "database import completed", resp.Message)
	assert.Equal(t, int64(len(imported)), resp.BytesImported)

	_, err = svc.ImportDatabase(context.Background(), &agentv1.ImportDatabaseRequest{
		TenantId: "tenant-1",
		Database: "app_db",
		Data:     []byte(" \n\t"),
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dump data is required")
}

func TestPostgresConnectionArgsForceTCPPasswordAuth(t *testing.T) {
	args := postgresConnectionArgs(&agentv1.Database{
		Name:     "app_pg",
		Username: "alice_pg",
	})

	assert.Equal(t, []string{
		"--host=127.0.0.1",
		"--username=alice_pg",
		"--dbname=app_pg",
	}, args)
}

func newDatabaseTestService(t *testing.T) *Service {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "tenant-1",
			Databases: []*agentv1.Database{{
				Name:     "app_db",
				Engine:   "mariadb",
				Username: "alice",
				Password: "secret",
			}},
		}, {
			Id: "tenant-2",
			Databases: []*agentv1.Database{{
				Name:     "other_db",
				Engine:   "mariadb",
				Username: "bob",
				Password: "other-secret",
			}},
		}},
	}))
	svc := NewService(store)
	// These tests replace execution to inspect SQL and framing; account
	// resolution is covered separately and must not depend on host users.
	svc.credential = func(*agentv1.Tenant) (*tenantcmd.Credential, error) {
		return &tenantcmd.Credential{UID: 1001, GID: 1001}, nil
	}
	return svc
}

func rows(columns []string, rawRows ...[]string) *agentv1.ExecuteSQLResponse {
	resp := &agentv1.ExecuteSQLResponse{Columns: columns}
	for _, raw := range rawRows {
		row := &agentv1.SQLRow{Values: make([]*agentv1.SQLValue, len(raw))}
		for i, value := range raw {
			row.Values[i] = &agentv1.SQLValue{Value: value}
		}
		resp.Rows = append(resp.Rows, row)
	}
	return resp
}
