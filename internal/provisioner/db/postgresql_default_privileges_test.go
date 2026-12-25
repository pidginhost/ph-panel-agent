package db_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
)

// Default privileges apply only to objects the role they name creates. The
// engine runs as the postgres superuser, so a bare ALTER DEFAULT PRIVILEGES
// names postgres, and the tables a tenant's database owner creates later
// never reach the tenant's extra database users. They must name the owner.

func psqlStatements(history []platform.CmdRecord) []string {
	var out []string
	for _, rec := range history {
		if len(rec.Args) > 0 {
			out = append(out, rec.Args[len(rec.Args)-1])
		}
	}
	return out
}

func TestPostgreSQLDefaultPrivilegesNameTheDatabaseOwner(t *testing.T) {
	for _, tc := range []struct {
		name       string
		privileges []string
		want       string
	}{
		{"table privileges", []string{"SELECT", "INSERT"}, "GRANT INSERT, SELECT ON TABLES TO"},
		{"all privileges", []string{"ALL"}, "GRANT ALL PRIVILEGES ON TABLES TO"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.Register("runuser", platform.CmdResult{}, nil)
			engine := db.NewPostgreSQLEngine(mock)

			_, err := engine.SyncDatabaseUser(context.Background(), provisioner.DatabaseUserInfo{
				Username: "app_reader", Engine: "postgresql", Password: "pw",
				Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "app_db", Privileges: tc.privileges}},
			}, nil)
			require.NoError(t, err)

			var grants []string
			for _, stmt := range psqlStatements(mock.History()) {
				if strings.Contains(stmt, "DEFAULT PRIVILEGES") && strings.Contains(stmt, "GRANT") {
					grants = append(grants, stmt)
				}
				assert.NotContains(t, stmt, "ALTER DEFAULT PRIVILEGES IN SCHEMA", "default privileges without FOR ROLE belong to the superuser running them")
			}
			require.Len(t, grants, 1)
			assert.Contains(t, grants[0], "FOR ROLE %I IN SCHEMA public "+tc.want+` "app_reader"`)
			assert.Contains(t, grants[0], "pg_get_userbyid(datdba)", "the owner comes from the database the statement runs in")
			assert.Contains(t, grants[0], "SET LOCAL search_path = pg_catalog, pg_temp;")
			assert.Contains(t, grants[0], "EXECUTE pg_catalog.format(")
		})
	}
}

// TestPostgreSQLRevokeClearsDefaultPrivileges: now that default privileges
// take effect, a revoked grant must also stop reaching future tables, and the
// superuser-owned entries earlier versions left behind are cleared.
func TestPostgreSQLRevokeClearsDefaultPrivileges(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{}, nil)
	engine := db.NewPostgreSQLEngine(mock)
	previous := provisioner.DatabaseUserInfo{
		Username: "app_reader", Engine: "postgresql",
		Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "app_db", Privileges: []string{"SELECT"}}},
	}
	_, err := engine.SyncDatabaseUser(context.Background(), provisioner.DatabaseUserInfo{Username: "app_reader", Engine: "postgresql"}, &previous)
	require.NoError(t, err)

	joined := strings.Join(psqlStatements(mock.History()), "\n")
	assert.Contains(t, joined, `FOR ROLE %I IN SCHEMA public REVOKE ALL ON TABLES FROM "app_reader"`)
	assert.Contains(t, joined, "pg_catalog.pg_default_acl", "find defaults from legacy postgres and former owners too")
	assert.Contains(t, joined, "pg_catalog.aclexplode", "only revoke defaults that grant this user access")
	assert.Contains(t, joined, "SET LOCAL search_path = pg_catalog, pg_temp;")
}

func TestPostgreSQLDefaultPrivilegeFailureStopsSync(t *testing.T) {
	failed := errors.New("psql failed")
	for _, tc := range []struct {
		name, stage string
		result      platform.CmdResult
		err         error
	}{
		{"revoke launch", "REVOKE", platform.CmdResult{}, failed},
		{"revoke SQL", "REVOKE", platform.CmdResult{ExitCode: 1}, nil},
		{"grant launch", "GRANT", platform.CmdResult{}, failed},
		{"grant SQL", "GRANT", platform.CmdResult{ExitCode: 1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
				sql := args[len(args)-1]
				if strings.Contains(sql, "DEFAULT PRIVILEGES") && strings.Contains(sql, tc.stage) {
					return tc.result, tc.err
				}
				return platform.CmdResult{}, nil
			})
			changed, err := db.NewPostgreSQLEngine(mock).SyncDatabaseUser(context.Background(), provisioner.DatabaseUserInfo{
				Username: "app_reader", Engine: "postgresql",
				Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "app_db", Privileges: []string{"SELECT"}}},
			}, nil)
			require.Error(t, err)
			assert.False(t, changed, "partial reconciliation must not report success")
			if tc.err != nil {
				assert.ErrorIs(t, err, failed)
			}
			statements := psqlStatements(mock.History())
			last := statements[len(statements)-1]
			assert.Contains(t, last, "DEFAULT PRIVILEGES")
			assert.Contains(t, last, tc.stage, "no SQL may run after the failed default-ACL change")
		})
	}
}

// TestPostgresDefaultPrivilegesWithLiveServer proves the grant on a live
// server: a table the owner creates after the sync is readable by the extra
// user, and after the grant is removed a new table is not.
func TestPostgresDefaultPrivilegesWithLiveServer(t *testing.T) {
	port := os.Getenv("PHPANEL_TEST_POSTGRES_PORT")
	if port == "" {
		t.Skip("set PHPANEL_TEST_POSTGRES_PORT for a disposable PostgreSQL server")
	}
	superEnv := []string{"PATH=" + os.Getenv("PATH"), "PGHOST=127.0.0.1", "PGPORT=" + port, "PGUSER=postgres", "PGDATABASE=postgres", "PGPASSWORD=" + os.Getenv("PHPANEL_TEST_POSTGRES_PASSWORD")}
	e := postgresTestExecutor{env: superEnv}
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	database, owner, reader := "dp_app_"+suffix, "dp_owner_"+suffix, "dp_reader_"+suffix

	superSQL := func(query string) {
		t.Helper()
		res, err := platform.NewRealExecutor().RunEnv(ctx, superEnv, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-tAc", query)
		require.NoError(t, err)
		require.Zero(t, res.ExitCode, res.Stderr)
	}
	t.Cleanup(func() {
		superSQL("DROP DATABASE IF EXISTS " + database + ";")
		superSQL("DROP ROLE IF EXISTS " + reader + "; DROP ROLE IF EXISTS " + owner + ";")
	})
	as := func(role, password, query string) (string, string, int) {
		t.Helper()
		env := []string{"PATH=" + os.Getenv("PATH"), "PGHOST=127.0.0.1", "PGPORT=" + port, "PGUSER=" + role, "PGDATABASE=" + database, "PGPASSWORD=" + password}
		res, err := platform.NewRealExecutor().RunEnv(ctx, env, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-tAc", query)
		require.NoError(t, err)
		return strings.TrimSpace(res.Stdout), res.Stderr, res.ExitCode
	}

	engine := db.NewPostgreSQLEngine(e)
	_, err := engine.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: database, Engine: "postgresql", Username: owner, Password: "owner-pw"}, nil)
	require.NoError(t, err)
	granted := provisioner.DatabaseUserInfo{
		Username: reader, Engine: "postgresql", Password: "reader-pw",
		Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: database, Privileges: []string{"SELECT"}}},
	}
	_, err = engine.SyncDatabaseUser(ctx, granted, nil)
	require.NoError(t, err)

	_, stderr, code := as(owner, "owner-pw", "CREATE TABLE later (id int); INSERT INTO later VALUES (1);")
	require.Zero(t, code, stderr)
	out, stderr, code := as(reader, "reader-pw", "SELECT count(*) FROM later;")
	require.Zero(t, code, "a table the owner creates after the sync must reach the extra user: %s", stderr)
	assert.Equal(t, "1", out)

	_, err = engine.SyncDatabaseUser(ctx, provisioner.DatabaseUserInfo{Username: reader, Engine: "postgresql"}, &granted)
	require.NoError(t, err)
	_, stderr, code = as(owner, "owner-pw", "CREATE TABLE after_revoke (id int);")
	require.Zero(t, code, stderr)
	_, stderr, code = as(reader, "reader-pw", "SELECT count(*) FROM after_revoke;")
	assert.NotZero(t, code, "a removed grant must not reach tables created afterwards")
	assert.Contains(t, stderr, "permission denied")
}

// Exercise SQL name resolution on the server, not just the generated text:
// an exact-signature tenant overload can beat a catalog variadic function.
func TestPostgresDefaultPrivilegesIgnoreTenantSQLWithLiveServer(t *testing.T) {
	for _, tc := range []struct {
		name, setup string
	}{
		{"format overload", `CREATE FUNCTION public.format(text, name) RETURNS text LANGUAGE plpgsql AS $body$
BEGIN RAISE EXCEPTION 'tenant format ran as %', CURRENT_USER; END $body$;`},
		{"operator override", `CREATE FUNCTION public.compare_names(name, name) RETURNS boolean LANGUAGE plpgsql AS $body$
BEGIN RAISE EXCEPTION 'tenant operator ran as %', CURRENT_USER; END $body$;
CREATE OPERATOR public.= (FUNCTION = public.compare_names, LEFTARG = name, RIGHTARG = name);`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDefaultPrivilegesFixture(t)
			f.sql(f.owner, tc.setup)
			f.sql(f.owner, "ALTER DATABASE "+f.database+" SET search_path = public, pg_catalog;")
			for _, privileges := range [][]string{{"SELECT"}, {"ALL"}, nil} {
				desired := f.user(privileges)
				_, err := f.engine.SyncDatabaseUser(context.Background(), desired, nil)
				require.NoError(t, err, "default ACL SQL must never execute tenant functions or operators as postgres")
			}
		})
	}
}

func TestPostgresDefaultPrivilegesAfterOwnerChangeWithLiveServer(t *testing.T) {
	for _, tc := range []struct {
		name       string
		privileges []string
	}{
		{"revoke", nil},
		{"downgrade", []string{"SELECT"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDefaultPrivilegesFixture(t)
			granted := f.user([]string{"ALL"})
			_, err := f.engine.SyncDatabaseUser(context.Background(), granted, nil)
			require.NoError(t, err)
			// Keep the former owner as a standalone user with explicit schema
			// access, as permitted when the database login is changed. Like a
			// standalone user it connects through its own grant, not PUBLIC.
			f.sql(f.owner, "GRANT USAGE, CREATE ON SCHEMA public TO "+f.owner+";")
			f.sql("postgres", "ALTER DATABASE "+f.database+" OWNER TO "+f.nextOwner+";")
			f.sql("postgres", "GRANT CONNECT ON DATABASE "+f.database+" TO "+f.owner+";")
			_, err = f.engine.SyncDatabaseUser(context.Background(), f.user(tc.privileges), &granted)
			require.NoError(t, err)
			f.sql(f.owner, "CREATE TABLE old_owner_table (id int);")
			f.sql(f.nextOwner, "CREATE TABLE new_owner_table (id int);")
			for _, table := range []string{"old_owner_table", "new_owner_table"} {
				assert.Equal(t, "f", f.sql("postgres", "SELECT pg_catalog.has_table_privilege('"+f.reader+"', '"+table+"', 'INSERT');"),
					"a removed write grant must not survive through the former owner's defaults")
			}
			wantRead := "f"
			if len(tc.privileges) > 0 {
				wantRead = "t"
			}
			assert.Equal(t, wantRead, f.sql("postgres", "SELECT pg_catalog.has_table_privilege('"+f.reader+"', 'new_owner_table', 'SELECT');"))
		})
	}
}

func TestPostgresDefaultPrivilegesCleanupScopeWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	granted := f.user([]string{"SELECT"})
	_, err := f.engine.SyncDatabaseUser(context.Background(), granted, nil)
	require.NoError(t, err)
	f.sql("postgres", "ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public GRANT SELECT ON TABLES TO "+f.reader+";")
	f.sql(f.owner, "CREATE SCHEMA private; "+
		"ALTER DEFAULT PRIVILEGES IN SCHEMA private GRANT SELECT ON TABLES TO "+f.reader+"; "+
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO "+f.reader+"; "+
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO "+f.nextOwner+";")
	_, err = f.engine.SyncDatabaseUser(context.Background(), f.user(nil), &granted)
	require.NoError(t, err)
	f.sql("postgres", "CREATE TABLE public.legacy_table (id int);")
	f.sql(f.owner, "CREATE TABLE public.owner_table (id int); CREATE TABLE private.private_table (id int); CREATE SEQUENCE public.owner_sequence;")
	for _, tc := range []struct {
		name, query, want string
	}{
		{"legacy postgres defaults removed", "has_table_privilege('" + f.reader + "', 'public.legacy_table', 'SELECT')", "f"},
		{"owner defaults removed", "has_table_privilege('" + f.reader + "', 'public.owner_table', 'SELECT')", "f"},
		{"other grantee preserved", "has_table_privilege('" + f.nextOwner + "', 'public.owner_table', 'SELECT')", "t"},
		{"other schema preserved", "has_table_privilege('" + f.reader + "', 'private.private_table', 'SELECT')", "t"},
		{"other object type preserved", "has_sequence_privilege('" + f.reader + "', 'public.owner_sequence', 'SELECT')", "t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, f.sql("postgres", "SELECT pg_catalog."+tc.query+";"))
		})
	}
}

func TestPostgresDefaultPrivilegesConcurrentCreateWithLiveServer(t *testing.T) {
	for _, tc := range []struct {
		name             string
		initial, desired []string
		timeout          bool
	}{
		{"grant", nil, []string{"SELECT"}, false},
		{"revoke", []string{"ALL"}, nil, false},
		{"downgrade", []string{"ALL"}, []string{"SELECT"}, false},
		{"timeout and retry", []string{"ALL"}, []string{"SELECT"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDefaultPrivilegesFixture(t)
			granted := f.user(tc.initial)
			_, err := f.engine.SyncDatabaseUser(f.ctx, granted, nil)
			require.NoError(t, err)
			f.sql(f.owner, "ALTER DATABASE "+f.database+" SET default_transaction_isolation = 'repeatable read';")

			// Keep a real CREATE uncommitted while the privilege downgrade runs. A
			// table sweep alone cannot see it, but it already holds the old defaults.
			cmd := exec.CommandContext(f.ctx, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1")
			cmd.Env = append(append([]string(nil), f.env...), "PGUSER="+f.owner, "PGDATABASE="+f.database, "PGPASSWORD=fixture-password")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdin, err := cmd.StdinPipe()
			require.NoError(t, err)
			defer stdin.Close()
			stdout, err := cmd.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			t.Cleanup(func() {
				if cmd.ProcessState == nil {
					assert.NoError(t, cmd.Process.Kill())
					assert.Error(t, cmd.Wait())
				}
			})
			_, err = fmt.Fprintln(stdin, "BEGIN; CREATE TABLE public.in_flight (id int);\n\\echo table-created")
			require.NoError(t, err)
			line, err := bufio.NewReader(stdout).ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, "table-created\n", line)

			done := make(chan error, 1)
			go func() {
				_, syncErr := f.engine.SyncDatabaseUser(f.ctx, f.user(tc.desired), &granted)
				done <- syncErr
			}()
			var syncErr error
			finished := false
			require.Eventually(t, func() bool {
				select {
				case syncErr = <-done:
					finished = true
					return true
				default:
					return !tc.timeout && f.sql("postgres", "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE datname = pg_catalog.current_database() AND wait_event = 'PgSleep');") == "t"
				}
			}, 10*time.Second, 10*time.Millisecond, "sync must wait for the in-flight table or return an error")
			if !tc.timeout {
				assert.False(t, finished, "sync must wait for tables that already copied the old default ACL")
			}
			_, err = fmt.Fprintln(stdin, "COMMIT;")
			require.NoError(t, err)
			require.NoError(t, stdin.Close())
			require.NoError(t, cmd.Wait(), stderr.String())
			if !finished {
				select {
				case syncErr = <-done:
				case <-f.ctx.Done():
					t.Fatal("sync did not finish after CREATE committed")
				}
			}
			if tc.timeout {
				require.Error(t, syncErr, "an open transaction must fail the sync rather than leave stale table rights")
				assert.Contains(t, syncErr.Error(), "concurrent database transactions")
				_, syncErr = f.engine.SyncDatabaseUser(f.ctx, f.user(tc.desired), &granted)
			}
			require.NoError(t, syncErr)
			assert.Equal(t, "f", f.sql("postgres", "SELECT pg_catalog.has_table_privilege('"+f.reader+"', 'public.in_flight', 'INSERT');"))
			wantRead := "f"
			if len(tc.desired) > 0 {
				wantRead = "t"
			}
			assert.Equal(t, wantRead, f.sql("postgres", "SELECT pg_catalog.has_table_privilege('"+f.reader+"', 'public.in_flight', 'SELECT');"))
		})
	}
}

func TestPostgresDefaultPrivilegesPreparedCreateWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	if f.sql("postgres", "SHOW max_prepared_transactions;") == "0" {
		t.Skip("disposable server must enable prepared transactions")
	}
	granted := f.user([]string{"ALL"})
	_, err := f.engine.SyncDatabaseUser(f.ctx, granted, nil)
	require.NoError(t, err)
	f.sql(f.owner, "BEGIN; CREATE TABLE public.prepared_table (id int); PREPARE TRANSACTION '"+f.database+"';")
	t.Cleanup(func() {
		if f.sql("postgres", "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_prepared_xacts WHERE gid = '"+f.database+"');") == "t" {
			f.sql("postgres", "ROLLBACK PREPARED '"+f.database+"';")
		}
	})
	_, err = f.engine.SyncDatabaseUser(f.ctx, f.user(nil), &granted)
	require.Error(t, err, "a prepared CREATE has no live backend but can still publish an old ACL")
	assert.Contains(t, err.Error(), "prepared database transactions")
	f.sql("postgres", "COMMIT PREPARED '"+f.database+"';")
	_, err = f.engine.SyncDatabaseUser(f.ctx, f.user(nil), &granted)
	require.NoError(t, err, "reconciliation converges after the prepared transaction is resolved")
	assert.Equal(t, "f", f.sql("postgres", "SELECT pg_catalog.has_table_privilege('"+f.reader+"', 'public.prepared_table', 'INSERT');"))
}

type defaultPrivilegesFixture struct {
	ctx                                context.Context
	env                                []string
	engine                             *db.PostgreSQLEngine
	database, owner, nextOwner, reader string
	sql                                func(role, query string) string
}

func newDefaultPrivilegesFixture(t *testing.T) defaultPrivilegesFixture {
	t.Helper()
	port := os.Getenv("PHPANEL_TEST_POSTGRES_PORT")
	if port == "" {
		t.Skip("set PHPANEL_TEST_POSTGRES_PORT for a disposable PostgreSQL server")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	env := []string{"PATH=" + os.Getenv("PATH"), "PGHOST=127.0.0.1", "PGPORT=" + port, "PGUSER=postgres", "PGDATABASE=postgres", "PGPASSWORD=" + os.Getenv("PHPANEL_TEST_POSTGRES_PASSWORD")}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	f := defaultPrivilegesFixture{
		ctx: ctx, env: env,
		engine:   db.NewPostgreSQLEngine(postgresTestExecutor{env: env}),
		database: "df_db_" + suffix, owner: "df_owner_" + suffix,
		nextOwner: "df_next_" + suffix, reader: "df_reader_" + suffix,
	}
	queryAs := func(role, database, query string) string {
		t.Helper()
		queryEnv := append(append([]string(nil), env...), "PGUSER="+role, "PGDATABASE="+database)
		if role != "postgres" {
			queryEnv = append(queryEnv, "PGPASSWORD=fixture-password")
		}
		res, err := platform.NewRealExecutor().RunEnv(ctx, queryEnv, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-tAc", query)
		require.NoError(t, err)
		require.Zero(t, res.ExitCode, res.Stderr)
		return strings.TrimSpace(res.Stdout)
	}
	f.sql = func(role, query string) string {
		t.Helper()
		return queryAs(role, f.database, query)
	}
	t.Cleanup(func() {
		queryAs("postgres", "postgres", "DROP DATABASE IF EXISTS "+f.database+";")
		queryAs("postgres", "postgres", "DROP ROLE IF EXISTS "+f.reader+", "+f.owner+", "+f.nextOwner+";")
	})
	_, err := f.engine.SyncDatabase(ctx, provisioner.DatabaseInfo{
		Name: f.database, Engine: "postgresql", Username: f.owner, Password: "fixture-password",
	}, nil)
	require.NoError(t, err)
	queryAs("postgres", "postgres", "CREATE ROLE "+f.nextOwner+" LOGIN PASSWORD 'fixture-password';")
	return f
}

func (f defaultPrivilegesFixture) user(privileges []string) provisioner.DatabaseUserInfo {
	return provisioner.DatabaseUserInfo{
		Username: f.reader, Engine: "postgresql", Password: "fixture-password",
		Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: f.database, Privileges: privileges}},
	}
}

func TestPostgresPasswordsWithDollarsWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	for _, password := range []string{"abc$", "$", "$$", "a$$b$", "$$x$q0", "$q0$$$"} {
		info := provisioner.DatabaseInfo{Name: f.database, Engine: "postgresql", Username: f.owner, Password: password}
		_, err := f.engine.SyncDatabase(f.ctx, info, &provisioner.DatabaseInfo{Username: f.owner})
		require.NoError(t, err, "%q", password)
		assert.Equal(t, password, f.sql("postgres", "SELECT "+db.QuoteValuePG(password)+";"), "%q", password)
	}
}
