package db_test

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
)

// postgresTestExecutor runs the production engine's SQL against an explicitly
// supplied, disposable PostgreSQL server instead of a local runuser socket.
type postgresTestExecutor struct{ env []string }

func (e postgresTestExecutor) Run(ctx context.Context, command string, args ...string) (platform.CmdResult, error) {
	if command != "runuser" || len(args) < 5 || args[3] != "psql" {
		return platform.CmdResult{}, fmt.Errorf("unexpected engine command")
	}
	return platform.NewRealExecutor().RunEnv(ctx, e.env, "psql", append([]string{"-X"}, args[4:]...)...)
}

// RunInput carries the role DDL the engine sends on standard input.
func (e postgresTestExecutor) RunInput(ctx context.Context, stdin string, command string, args ...string) (platform.CmdResult, error) {
	if command != "runuser" || len(args) < 5 || args[3] != "psql" {
		return platform.CmdResult{}, fmt.Errorf("unexpected engine command")
	}
	return platform.NewRealExecutor().RunInputEnv(ctx, e.env, stdin, "psql", append([]string{"-X"}, args[4:]...)...)
}

func TestPostgresOwnershipWithLiveCatalog(t *testing.T) {
	port := os.Getenv("PHPANEL_TEST_POSTGRES_PORT")
	if port == "" {
		t.Skip("set PHPANEL_TEST_POSTGRES_PORT for a disposable PostgreSQL server")
	}
	e := postgresTestExecutor{env: []string{"PATH=" + os.Getenv("PATH"), "PGHOST=127.0.0.1", "PGPORT=" + port, "PGUSER=postgres", "PGDATABASE=postgres", "PGPASSWORD=" + os.Getenv("PHPANEL_TEST_POSTGRES_PASSWORD")}}
	ctx := context.Background()
	sql := func(query string) string {
		t.Helper()
		res, err := e.Run(ctx, "runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-tAc", query)
		require.NoError(t, err)
		require.Zero(t, res.ExitCode, res.Stderr)
		return res.Stdout
	}
	sql(`CREATE ROLE "CaseReader" LOGIN PASSWORD 'initial'; CREATE ROLE casereader LOGIN PASSWORD 'foreign';`)
	t.Cleanup(func() { sql(`DROP ROLE IF EXISTS "CaseReader"; DROP ROLE IF EXISTS casereader;`) })
	before := tenantWith("alice", nil, []provisioner.DatabaseUserInfo{{Engine: "postgresql", Username: "CaseReader"}})
	after := tenantWith("alice", nil, []provisioner.DatabaseUserInfo{{Engine: "postgresql", Username: "CaseReader"}, {Engine: "postgresql", Username: "casereader", Password: "replacement"}})
	objects, err := db.CheckTenantChange("alice", before, after, db.NewHoldings([]*provisioner.TenantInfo{after}))
	require.NoError(t, err)
	verifier := db.NewProvisioner(map[string]platform.Executor{"postgresql": e})
	require.ErrorIs(t, verifier.CheckUnrecorded(ctx, objects), db.ErrUnrecordedObject)
	engine := db.NewPostgreSQLEngine(e).WithLeaderGuard()
	exists, err := engine.ObjectExists(ctx, db.KindUser, "CaseReader")
	require.NoError(t, err)
	assert.True(t, exists)
	_, err = engine.SyncDatabaseUser(ctx, provisioner.DatabaseUserInfo{Engine: "postgresql", Username: "CaseReader", Password: "rotated"}, &before.DatabaseUsers[0])
	require.NoError(t, err, "recorded legacy roles remain manageable")
	assert.Contains(t, sql(`SELECT rolname FROM pg_roles WHERE rolname IN ('CaseReader', 'casereader') ORDER BY rolname;`), "CaseReader\ncasereader")
}

func TestPostgresTenantDatabasesRefuseOtherRolesWithLiveCatalog(t *testing.T) {
	port := os.Getenv("PHPANEL_TEST_POSTGRES_PORT")
	if port == "" {
		t.Skip("set PHPANEL_TEST_POSTGRES_PORT for a disposable PostgreSQL server")
	}
	e := postgresTestExecutor{env: []string{"PATH=" + os.Getenv("PATH"), "PGHOST=127.0.0.1", "PGPORT=" + port, "PGUSER=postgres", "PGDATABASE=postgres", "PGPASSWORD=" + os.Getenv("PHPANEL_TEST_POSTGRES_PASSWORD")}}
	ctx := context.Background()
	sql := func(query string) string {
		t.Helper()
		res, err := e.Run(ctx, "runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-tAc", query)
		require.NoError(t, err)
		require.Zero(t, res.ExitCode, res.Stderr)
		return res.Stdout
	}
	sql(`CREATE ROLE acl_other LOGIN;`)
	t.Cleanup(func() {
		sql(`DROP DATABASE IF EXISTS acl_db;`)
		sql(`DROP ROLE IF EXISTS acl_owner; DROP ROLE IF EXISTS acl_other; DROP ROLE IF EXISTS acl_reader;`)
	})
	privileges := `SELECT has_database_privilege('acl_other', 'acl_db', 'CONNECT'), has_database_privilege('acl_other', 'acl_db', 'TEMP'), has_database_privilege('acl_owner', 'acl_db', 'CONNECT'), has_database_privilege('acl_owner', 'acl_db', 'TEMP');`
	engine := db.NewPostgreSQLEngine(e)
	info := provisioner.DatabaseInfo{Name: "acl_db", Engine: "postgresql", Username: "acl_owner", Password: "fake-owner-pw"}

	_, err := engine.SyncDatabase(ctx, info, nil)
	require.NoError(t, err)
	assert.Equal(t, "f|f|t|t\n", sql(privileges), "only the owner may connect or create temporary tables")

	reader := provisioner.DatabaseUserInfo{Username: "acl_reader", Engine: "postgresql", Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: info.Name, Privileges: []string{"SELECT"}}}}
	_, err = engine.SyncDatabaseUser(ctx, reader, nil)
	require.NoError(t, err)
	// A database created before the agent revoked them still has them.
	sql(`GRANT CONNECT, TEMP ON DATABASE acl_db TO PUBLIC;`)
	_, err = engine.SyncDatabase(ctx, info, &info)
	require.NoError(t, err)
	assert.Equal(t, "f|f|t|t\n", sql(privileges))
	const checkReader = "SELECT has_database_privilege('acl_reader', 'acl_db', 'CONNECT'), has_database_privilege('acl_reader', 'acl_db', 'TEMP');"
	assert.Equal(t, "t|f\n", sql(checkReader))
	_, err = engine.SyncDatabaseUser(ctx, reader, &reader)
	require.NoError(t, err)
	assert.Equal(t, "t|f\n", sql(checkReader))
}
