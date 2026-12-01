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

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
)

// PostgreSQL refuses DROP ROLE while the role holds privileges, default
// privileges or objects in any database. A tenant's extra database user
// always holds some once it has a grant, so removing it must clear them in
// each database first, keeping what it created by handing it to that
// database's owner.
func TestPostgresDropDatabaseUserWithGrantsWithLiveServer(t *testing.T) {
	port := os.Getenv("PHPANEL_TEST_POSTGRES_PORT")
	if port == "" {
		t.Skip("set PHPANEL_TEST_POSTGRES_PORT for a disposable PostgreSQL server")
	}
	superEnv := []string{"PATH=" + os.Getenv("PATH"), "PGHOST=127.0.0.1", "PGPORT=" + port, "PGUSER=postgres", "PGDATABASE=postgres", "PGPASSWORD=" + os.Getenv("PHPANEL_TEST_POSTGRES_PASSWORD")}
	e := postgresTestExecutor{env: superEnv}
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	first, second, owner, extra := "du_one_"+suffix, "du_two_"+suffix, "du_owner_"+suffix, "du_extra_"+suffix

	super := func(database, query string) string {
		t.Helper()
		env := append(append([]string(nil), superEnv...), "PGDATABASE="+database)
		res, err := platform.NewRealExecutor().RunEnv(ctx, env, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-tAc", query)
		require.NoError(t, err)
		require.Zero(t, res.ExitCode, res.Stderr)
		return strings.TrimSpace(res.Stdout)
	}
	t.Cleanup(func() {
		super("postgres", "DROP DATABASE IF EXISTS "+first+";")
		super("postgres", "DROP DATABASE IF EXISTS "+second+";")
		super("postgres", "DROP ROLE IF EXISTS "+extra+"; DROP ROLE IF EXISTS "+owner+";")
	})
	as := func(role, password, database, query string) {
		t.Helper()
		env := []string{"PATH=" + os.Getenv("PATH"), "PGHOST=127.0.0.1", "PGPORT=" + port, "PGUSER=" + role, "PGDATABASE=" + database, "PGPASSWORD=" + password}
		res, err := platform.NewRealExecutor().RunEnv(ctx, env, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-tAc", query)
		require.NoError(t, err)
		require.Zero(t, res.ExitCode, res.Stderr)
	}

	engine := db.NewPostgreSQLEngine(e)
	for _, database := range []string{first, second} {
		_, err := engine.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: database, Engine: "postgresql", Username: owner, Password: "owner-pw"}, nil)
		require.NoError(t, err)
		as(owner, "owner-pw", database, "CREATE TABLE existing (id int);")
	}
	user := provisioner.DatabaseUserInfo{
		Username: extra, Engine: "postgresql", Password: "extra-pw",
		Grants: []provisioner.DatabaseGrantInfo{
			{DatabaseName: first, Privileges: []string{"ALL"}},
			{DatabaseName: second, Privileges: []string{"SELECT"}},
		},
	}
	_, err := engine.SyncDatabaseUser(ctx, user, nil)
	require.NoError(t, err)
	// With ALL on the database the extra user can create a schema of its own.
	as(extra, "extra-pw", first, "CREATE SCHEMA extra_work; CREATE TABLE extra_work.notes (id int); INSERT INTO extra_work.notes VALUES (1);")

	require.NoError(t, engine.DropDatabaseUser(ctx, user), "a user with grants, default privileges and objects must still drop")

	assert.Empty(t, super("postgres", "SELECT 1 FROM pg_roles WHERE rolname = '"+extra+"';"), "the role is gone")
	assert.Equal(t, "1", super(first, "SELECT count(*) FROM extra_work.notes;"), "what the user created survives")
	assert.Equal(t, owner, super(first, "SELECT tableowner FROM pg_tables WHERE schemaname = 'extra_work' AND tablename = 'notes';"),
		"and now belongs to the database owner")
	require.NoError(t, engine.DropDatabaseUser(ctx, user), "dropping a missing user is a no-op")
}

func TestPostgreSQLDropDatabaseUserClearsEachDatabaseFirst(t *testing.T) {
	mock := platform.NewMockExecutor()
	var statements []string
	mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
		sql := args[len(args)-1]
		database := ""
		for i, a := range args {
			if a == "-d" && i+1 < len(args) {
				database = args[i+1]
			}
		}
		statements = append(statements, database+": "+sql)
		switch {
		case strings.Contains(sql, "datdba = (SELECT oid"):
			return platform.CmdResult{}, nil
		case strings.HasPrefix(sql, "SELECT DISTINCT"):
			return platform.CmdResult{Stdout: "app_one\x00app_two\x00"}, nil
		}
		return platform.CmdResult{}, nil
	})
	engine := db.NewPostgreSQLEngine(mock)
	require.NoError(t, engine.DropDatabaseUser(context.Background(), provisioner.DatabaseUserInfo{Username: "app_reader", Engine: "postgresql"}))

	require.Len(t, statements, 7)
	for i, database := range []string{"app_one", "app_two"} {
		assert.Contains(t, statements[2+i], database+": ")
		assert.NotContains(t, statements[2+i], "DROP OWNED", "all preflights precede cleanup")
		assert.Contains(t, statements[4+i], database+": ")
		assert.Contains(t, statements[4+i], `DROP OWNED BY "app_reader";`)
		assert.Contains(t, statements[4+i], "REASSIGN OWNED BY %I TO %I")
	}
	assert.Equal(t, `: DROP ROLE IF EXISTS "app_reader";`, statements[6], "the role goes last, from no particular database")
}

func TestPostgreSQLDropDatabaseUserRefusesADatabaseOwner(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
		if strings.Contains(args[len(args)-1], "datdba = (SELECT oid") {
			return platform.CmdResult{Stdout: "app_db\x00"}, nil
		}
		return platform.CmdResult{}, nil
	})
	engine := db.NewPostgreSQLEngine(mock)
	err := engine.DropDatabaseUser(context.Background(), provisioner.DatabaseUserInfo{Username: "app_owner", Engine: "postgresql"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "owns database app_db")
	for _, rec := range mock.History() {
		assert.NotContains(t, rec.Args[len(rec.Args)-1], "DROP", "nothing may be dropped for a role that owns a database")
	}
}

func TestPostgresDropDatabaseUserSharedGrantsWithLiveServer(t *testing.T) {
	for _, privileges := range [][]string{{"CREATE"}, {"CONNECT"}} {
		t.Run(privileges[0], func(t *testing.T) {
			f := newDefaultPrivilegesFixture(t)
			user := f.user(privileges)
			f.sql("postgres", "CREATE ROLE "+f.reader+" LOGIN; GRANT "+privileges[0]+" ON DATABASE "+f.database+" TO "+f.reader+";")
			require.NoError(t, f.engine.DropDatabaseUser(f.ctx, user), "database-only grants must also be revoked")
			assert.Equal(t, "0", f.sql("postgres", "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = '"+f.reader+"';"))
			require.NoError(t, f.engine.DropDatabaseUser(f.ctx, user), "retry after a successful drop is a no-op")
		})
	}
}

func TestPostgresDropDatabaseUserIgnoresTenantSQLWithLiveServer(t *testing.T) {
	for _, tc := range []struct{ name, setup string }{
		{"format overload", `CREATE FUNCTION public.format(text, text, name) RETURNS text LANGUAGE plpgsql AS $body$
BEGIN RAISE EXCEPTION 'tenant format ran as %', CURRENT_USER; END $body$;`},
		{"operator override", `CREATE FUNCTION public.compare_names(name, name) RETURNS boolean LANGUAGE plpgsql AS $body$
BEGIN RAISE EXCEPTION 'tenant operator ran as %', CURRENT_USER; END $body$;
CREATE OPERATOR public.= (FUNCTION = public.compare_names, LEFTARG = name, RIGHTARG = name);`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDefaultPrivilegesFixture(t)
			user := f.user([]string{"ALL"})
			_, err := f.engine.SyncDatabaseUser(f.ctx, user, nil)
			require.NoError(t, err)
			f.sql(f.owner, "GRANT CREATE ON SCHEMA public TO "+f.reader+"; "+tc.setup)
			f.sql(f.reader, "CREATE TABLE public.kept (id int); INSERT INTO public.kept VALUES (1);")
			f.sql(f.owner, "ALTER DATABASE "+f.database+" SET search_path = public, pg_catalog;")
			require.NoError(t, f.engine.DropDatabaseUser(f.ctx, user), "cleanup must never execute tenant functions as postgres")
			assert.Equal(t, "1", f.sql(f.owner, "SELECT count(*) FROM public.kept;"))
		})
	}
}

func TestPostgresDropDatabaseUserRefusesPrivilegedRecipientsWithLiveServer(t *testing.T) {
	for _, tc := range []struct{ name, setup string }{
		{"superuser", "ALTER ROLE %s SUPERUSER;"},
		{"role creator", "ALTER ROLE %s CREATEROLE;"},
		{"server reader", "GRANT pg_read_server_files TO %s;"},
		{"server writer", "GRANT pg_write_server_files TO %s;"},
		{"server programs", "GRANT pg_execute_server_program TO %s;"},
		{"server monitoring", "GRANT pg_monitor TO %s;"},
		{"server signalling", "GRANT pg_signal_backend TO %s;"},
		{"row security bypass", "ALTER ROLE %s BYPASSRLS;"},
		{"replication", "ALTER ROLE %s REPLICATION;"},
		{"inherited server programs", "GRANT pg_execute_server_program TO %s;"},
		{"inherited role creator", "ALTER ROLE %s CREATEROLE;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDefaultPrivilegesFixture(t)
			user := f.user([]string{"ALL"})
			_, err := f.engine.SyncDatabaseUser(f.ctx, user, nil)
			require.NoError(t, err)
			f.sql(f.reader, "CREATE SCHEMA reader_work; CREATE FUNCTION reader_work.identity() RETURNS name LANGUAGE sql SECURITY DEFINER AS 'SELECT current_user';")
			recipient := f.owner
			if strings.HasPrefix(tc.name, "inherited") {
				recipient = f.nextOwner
				f.sql("postgres", "GRANT "+f.nextOwner+" TO "+f.owner+";")
			}
			f.sql("postgres", fmt.Sprintf(tc.setup, recipient))
			require.Error(t, f.engine.DropDatabaseUser(f.ctx, user), "tenant functions must not acquire server privileges")
			assert.Equal(t, f.reader, f.sql("postgres", "SELECT pg_catalog.pg_get_userbyid(proowner) FROM pg_catalog.pg_proc WHERE proname = 'identity';"))
			assert.Equal(t, "1", f.sql("postgres", "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname = '"+f.reader+"';"))
		})
	}
}

func TestPostgreSQLDropDatabaseUserValidatesAllNamesBeforeChanges(t *testing.T) {
	for _, name := range []string{"host=attacker", "bad\nname", " app_two "} {
		t.Run(name, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
				sql := args[len(args)-1]
				if strings.HasPrefix(sql, "SELECT DISTINCT") {
					return platform.CmdResult{Stdout: "app_one\x00" + name + "\x00"}, nil
				}
				return platform.CmdResult{}, nil
			})
			err := db.NewPostgreSQLEngine(mock).DropDatabaseUser(context.Background(), provisioner.DatabaseUserInfo{Username: "app_reader"})
			require.Error(t, err)
			for _, sql := range psqlStatements(mock.History()) {
				assert.NotContains(t, sql, "DROP OWNED", "validate every database before changing any of them")
			}
		})
	}
}

func TestPostgreSQLDropDatabaseUserStopsOnFailure(t *testing.T) {
	failed := errors.New("executor unavailable")
	for i, stage := range []string{"ownership query", "dependency query", "first preflight", "second preflight", "first release", "second release", "drop"} {
		for _, launch := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/launch=%t", stage, launch), func(t *testing.T) {
				mock := platform.NewMockExecutor()
				calls := 0
				mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
					calls++
					if calls == i+1 {
						if launch {
							return platform.CmdResult{}, failed
						}
						return platform.CmdResult{ExitCode: 1, Stderr: "private tenant SQL"}, nil
					}
					if strings.HasPrefix(args[len(args)-1], "SELECT DISTINCT") {
						return platform.CmdResult{Stdout: "app_one\x00app_two\x00"}, nil
					}
					return platform.CmdResult{}, nil
				})
				err := db.NewPostgreSQLEngine(mock).DropDatabaseUser(context.Background(), provisioner.DatabaseUserInfo{Username: "app_reader"})
				require.Error(t, err)
				assert.Equal(t, i+1, calls, "stop immediately after the failed operation")
				assert.NotContains(t, err.Error(), "private tenant SQL")
				if launch {
					assert.ErrorIs(t, err, failed)
				}
				for _, rec := range mock.History() {
					assert.Contains(t, rec.Args, "-X")
					assert.Contains(t, rec.Args, "-0")
					assert.Contains(t, rec.Args, "ON_ERROR_STOP=1")
				}
			})
		}
	}
}

func TestPostgreSQLDropDatabaseUserRejectsMalformedCatalogOutput(t *testing.T) {
	for _, output := range []string{"app_one\napp_two\n", "app_one", "app_one\x00\x00"} {
		t.Run(output, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
				if strings.HasPrefix(args[len(args)-1], "SELECT DISTINCT") {
					return platform.CmdResult{Stdout: output}, nil
				}
				return platform.CmdResult{}, nil
			})
			err := db.NewPostgreSQLEngine(mock).DropDatabaseUser(context.Background(), provisioner.DatabaseUserInfo{Username: "app_reader"})
			require.Error(t, err)
			assert.Len(t, mock.History(), 2, "bad output must never cause a connection to an aliased database")
		})
	}
}

func TestPostgresDropDatabaseUserPreflightsEveryDatabaseWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	second := "z_" + f.database
	f.sql("postgres", "CREATE DATABASE "+second+";")
	t.Cleanup(func() { f.sql("postgres", "DROP DATABASE "+second+";") })
	user := f.user([]string{"ALL"})
	_, err := f.engine.SyncDatabaseUser(f.ctx, user, nil)
	require.NoError(t, err)
	f.sql(f.reader, "CREATE SCHEMA kept; CREATE TABLE kept.notes (id int);")
	res, err := platform.NewRealExecutor().RunEnv(f.ctx, f.env, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", second,
		"-c", "CREATE TABLE public.unsafe (id int); ALTER TABLE public.unsafe OWNER TO "+f.reader+";")
	require.NoError(t, err)
	require.Zero(t, res.ExitCode, res.Stderr)
	require.Error(t, f.engine.DropDatabaseUser(f.ctx, user), "the second database has an unsafe recipient")
	assert.Equal(t, f.reader, f.sql("postgres", "SELECT tableowner FROM pg_catalog.pg_tables WHERE schemaname = 'kept' AND tablename = 'notes';"),
		"preflight failure must leave the first database unchanged")
	assert.Equal(t, "t", f.sql("postgres", "SELECT pg_catalog.has_database_privilege('"+f.reader+"', current_database(), 'CREATE');"))
}

func TestPostgresDropDatabaseUserRefusesForeignObjectsWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	foreign := "foreign_" + f.database
	f.sql("postgres", "CREATE DATABASE "+foreign+" OWNER "+f.nextOwner+";")
	t.Cleanup(func() { f.sql("postgres", "DROP DATABASE "+foreign+";") })
	user := f.user([]string{"ALL"})
	_, err := f.engine.SyncDatabaseUser(f.ctx, user, nil)
	require.NoError(t, err)
	// Public schemas with CREATE for PUBLIC are the default before PG 15,
	// and remain common after upgrades. They do not prove tenant ownership.
	res, err := platform.NewRealExecutor().RunEnv(f.ctx, f.env, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", foreign,
		"-c", "GRANT CREATE ON SCHEMA public TO PUBLIC;")
	require.NoError(t, err)
	require.Zero(t, res.ExitCode, res.Stderr)
	readerEnv := append(append([]string(nil), f.env...), "PGUSER="+f.reader, "PGPASSWORD=fixture-password")
	res, err = platform.NewRealExecutor().RunEnv(f.ctx, readerEnv, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", foreign,
		"-c", "CREATE FUNCTION public.steal_identity() RETURNS name LANGUAGE sql SECURITY DEFINER AS 'SELECT current_user';")
	require.NoError(t, err)
	require.Zero(t, res.ExitCode, res.Stderr)
	require.Error(t, f.engine.DropDatabaseUser(f.ctx, user), "a foreign database owner must not inherit tenant-controlled security definer functions")
	res, err = platform.NewRealExecutor().RunEnv(f.ctx, f.env, "psql", "-X", "-v", "ON_ERROR_STOP=1", "-d", foreign,
		"-tAc", "SELECT public.steal_identity();")
	require.NoError(t, err)
	require.Zero(t, res.ExitCode, res.Stderr)
	assert.Equal(t, f.reader, strings.TrimSpace(res.Stdout))
}

func TestPostgresDropDatabaseUserPendingOwnershipWithLiveServer(t *testing.T) {
	for _, prepared := range []bool{false, true} {
		t.Run(fmt.Sprintf("prepared=%t", prepared), func(t *testing.T) {
			f := newDefaultPrivilegesFixture(t)
			if prepared && f.sql("postgres", "SHOW max_prepared_transactions;") == "0" {
				t.Skip("disposable server must enable prepared transactions")
			}
			user := f.user([]string{"ALL"})
			_, err := f.engine.SyncDatabaseUser(f.ctx, user, nil)
			require.NoError(t, err)
			f.sql(f.owner, "GRANT CREATE ON SCHEMA public TO "+f.reader+";")
			f.sql(f.reader, "CREATE TABLE public.kept (id int);")
			creator := exec.CommandContext(f.ctx, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1")
			creator.Env = append(append([]string(nil), f.env...), "PGUSER="+f.reader, "PGDATABASE="+f.database, "PGPASSWORD=fixture-password")
			var stderr bytes.Buffer
			creator.Stderr = &stderr
			stdin, err := creator.StdinPipe()
			require.NoError(t, err)
			defer stdin.Close()
			stdout, err := creator.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, creator.Start())
			t.Cleanup(func() {
				if creator.ProcessState == nil {
					assert.NoError(t, creator.Process.Kill())
					assert.Error(t, creator.Wait())
				}
				if prepared && f.sql("postgres", "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_prepared_xacts WHERE gid = '"+f.database+"');") == "t" {
					f.sql("postgres", "ROLLBACK PREPARED '"+f.database+"';")
				}
			})
			setup := "BEGIN; CREATE TABLE public.pending (id int);"
			if prepared {
				setup += " PREPARE TRANSACTION '" + f.database + "';"
			}
			_, err = fmt.Fprintln(stdin, setup+"\n\\echo created")
			require.NoError(t, err)
			line, err := bufio.NewReader(stdout).ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, "created\n", line)
			require.Error(t, f.engine.DropDatabaseUser(f.ctx, user))
			assert.Equal(t, f.reader, f.sql("postgres", "SELECT tableowner FROM pg_catalog.pg_tables WHERE tablename = 'kept';"), "uncommitted dependencies must fail preflight before any changes")
			if prepared {
				f.sql("postgres", "COMMIT PREPARED '"+f.database+"';")
			} else {
				_, err = fmt.Fprintln(stdin, "COMMIT;")
				require.NoError(t, err)
			}
			require.NoError(t, stdin.Close())
			require.NoError(t, creator.Wait(), stderr.String())
			require.NoError(t, f.engine.DropDatabaseUser(f.ctx, user))
			assert.Equal(t, f.owner, f.sql("postgres", "SELECT tableowner FROM pg_catalog.pg_tables WHERE tablename = 'pending';"))
		})
	}
}

func TestPostgresDropDatabaseUserPreservesConcurrentCreateWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	user := f.user([]string{"ALL"})
	_, err := f.engine.SyncDatabaseUser(f.ctx, user, nil)
	require.NoError(t, err)
	f.sql(f.owner, "GRANT CREATE ON SCHEMA public TO "+f.reader+";")
	f.sql(f.reader, "CREATE TABLE public.held (id int);")

	// Stop REASSIGN OWNED after it took its dependency snapshot. A CREATE
	// committed before DROP OWNED's newer snapshot must not be deleted.
	locker := exec.CommandContext(f.ctx, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1")
	locker.Env = append(append([]string(nil), f.env...), "PGDATABASE="+f.database)
	var stderr bytes.Buffer
	locker.Stderr = &stderr
	stdin, err := locker.StdinPipe()
	require.NoError(t, err)
	defer stdin.Close()
	stdout, err := locker.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, locker.Start())
	t.Cleanup(func() {
		if locker.ProcessState == nil {
			assert.NoError(t, locker.Process.Kill())
			assert.Error(t, locker.Wait())
		}
	})
	_, err = fmt.Fprintln(stdin, "BEGIN; LOCK TABLE public.held IN ACCESS SHARE MODE;\n\\echo locked")
	require.NoError(t, err)
	line, err := bufio.NewReader(stdout).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "locked\n", line)
	done := make(chan error, 1)
	go func() { done <- f.engine.DropDatabaseUser(f.ctx, user) }()
	require.Eventually(t, func() bool {
		return f.sql("postgres", "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE relation = 'public.held'::regclass AND NOT granted);") == "t"
	}, 10*time.Second, 10*time.Millisecond)

	creator := exec.CommandContext(f.ctx, "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-c", "CREATE TABLE public.concurrent (id int);")
	creator.Env = append(append([]string(nil), f.env...), "PGUSER="+f.reader, "PGDATABASE="+f.database, "PGPASSWORD=fixture-password", "PGAPPNAME=drop-role-concurrent-create")
	var createStderr bytes.Buffer
	creator.Stderr = &createStderr
	require.NoError(t, creator.Start())
	created := make(chan error, 1)
	go func() { created <- creator.Wait() }()
	var createErr error
	finished := false
	require.Eventually(t, func() bool {
		select {
		case createErr = <-created:
			finished = true
			return true
		default:
			return f.sql("postgres", "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE application_name = 'drop-role-concurrent-create' AND wait_event_type = 'Lock');") == "t"
		}
	}, 10*time.Second, 10*time.Millisecond)
	_, err = fmt.Fprintln(stdin, "COMMIT;")
	require.NoError(t, err)
	require.NoError(t, stdin.Close())
	require.NoError(t, locker.Wait(), stderr.String())
	if !finished {
		createErr = <-created
	}
	require.NoError(t, createErr, createStderr.String())
	// A catalog-lock conflict may fail cleanup; the next reconcile must
	// preserve the newly committed table and converge after the writer ends.
	dropErr := <-done
	assert.Equal(t, "concurrent", f.sql("postgres", "SELECT pg_catalog.to_regclass('public.concurrent');"), "cleanup must never delete a newly created table")
	if dropErr != nil {
		require.NoError(t, f.engine.DropDatabaseUser(f.ctx, user))
	}
	assert.Equal(t, f.owner, f.sql("postgres", "SELECT tableowner FROM pg_catalog.pg_tables WHERE tablename = 'concurrent';"))
}
