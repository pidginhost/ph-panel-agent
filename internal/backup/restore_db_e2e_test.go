package backup_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/backup"
	"github.com/pidginhost/phpanel-server-agent/internal/backupcfg"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// These tests need root, a live MariaDB and/or PostgreSQL, restic, and an
// unprivileged system account for the tenant, so they are opt-in:
//
//	PHPANEL_BACKUP_DB_E2E=1 (or PHPANEL_BACKUP_MARIADB_E2E=1 / PHPANEL_BACKUP_POSTGRES_E2E=1)
//	PHPANEL_BACKUP_DB_E2E_ACCOUNT=<tenant system account>
//
// MariaDB is reached as root through its unix socket, PostgreSQL through
// `sudo -u postgres`, and each test creates and drops its own databases and
// logins. The dump and reload clients run as the named account.

func TestRestoreMariaDBE2E_RestoresContent(t *testing.T) {
	account := backupDBE2EAccount(t, "mariadb")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	r := localResticRunner(t, ctx)
	exec := platform.NewRealExecutor()
	db := mariadbE2EDatabase(t, ctx, exec, "phpanel_mariadb_restore_")
	mariadbAsTenant(t, ctx, exec, db, strings.Join([]string{
		"CREATE TABLE restore_probe (value VARCHAR(32));",
		"INSERT INTO restore_probe VALUES ('before');",
		"CREATE TRIGGER restore_probe_mark BEFORE INSERT ON restore_probe FOR EACH ROW SET NEW.value = CONCAT(NEW.value, '!');",
		"CREATE VIEW restore_view AS SELECT value FROM restore_probe;",
	}, "\n"))

	tenant := backup.TenantSpec{
		ID:             "tenant-" + db.Name,
		Username:       account,
		RetentionClass: "daily",
		Databases:      []backup.DatabaseRef{db},
	}
	res, step, err := r.Backup(ctx, tenant)
	require.NoError(t, err, "step=%s", step)

	runRequired(t, ctx, exec, "mariadb", "-e", fmt.Sprintf("UPDATE `%s`.restore_probe SET value = 'after';", db.Name))
	step, err = r.Restore(ctx, tenant, res.SnapshotID)
	require.NoError(t, err, "step=%s", step)

	got := runRequired(t, ctx, exec, "mariadb", "-N", "-B", "-e", fmt.Sprintf(
		"SELECT value FROM `%s`.restore_view; SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = '%s';",
		db.Name, db.Name))
	require.Equal(t, "before\n1", strings.TrimSpace(got.Stdout))
}

func TestRestorePostgreSQLE2E_RestoresContent(t *testing.T) {
	account := backupDBE2EAccount(t, "postgresql")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	r := localResticRunner(t, ctx)
	exec := platform.NewRealExecutor()
	var reader string
	// Register before the database fixture so its database is removed
	// before the extra role: restored grants otherwise keep the role alive.
	t.Cleanup(func() {
		if reader != "" {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cleanupCancel()
			runRequired(t, cleanupCtx, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--set=ON_ERROR_STOP=1", "--command=DROP ROLE IF EXISTS "+reader+";")
		}
	})
	db := postgresE2EDatabase(t, ctx, exec, "phpanel_pg_restore_")
	reader = db.Name + "_ro"
	runRequired(t, ctx, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--set=ON_ERROR_STOP=1",
		"--command=CREATE ROLE "+reader+" LOGIN PASSWORD '"+randomSecret(t)+"';")
	psqlAsTenant(t, ctx, exec, db, strings.Join([]string{
		"CREATE TABLE restore_probe (id int PRIMARY KEY, value text);",
		"INSERT INTO restore_probe VALUES (1, 'before');",
		"CREATE FUNCTION restore_key(int) RETURNS int LANGUAGE sql IMMUTABLE AS 'SELECT $1 + 1';",
		"CREATE INDEX restore_probe_key ON restore_probe (restore_key(id));",
		"CREATE EXTENSION IF NOT EXISTS pgcrypto;",
	}, "\n"))
	// What earlier versions of SyncDatabaseUser left behind: run as the
	// superuser, so the default privileges belong to postgres and the tenant
	// cannot replay them.
	runRequired(t, ctx, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--set=ON_ERROR_STOP=1", "--dbname="+db.Name,
		"--command=GRANT SELECT ON ALL TABLES IN SCHEMA public TO "+reader+"; ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO "+reader+";")

	tenant := backup.TenantSpec{
		ID:             "tenant-" + db.Name,
		Username:       account,
		RetentionClass: "daily",
		Databases:      []backup.DatabaseRef{db},
	}
	res, step, err := r.Backup(ctx, tenant)
	require.NoError(t, err, "step=%s", step)

	psqlAsTenant(t, ctx, exec, db, "UPDATE restore_probe SET value = 'after';")
	step, err = r.Restore(ctx, tenant, res.SnapshotID)
	require.NoError(t, err, "step=%s", step)

	got := runRequired(t, ctx, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "-At", "--dbname="+db.Name,
		"--command=SELECT value FROM restore_probe;",
		"--command=SELECT tableowner FROM pg_tables WHERE tablename = 'restore_probe';",
		"--command=SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = current_database();",
		"--command=SELECT has_table_privilege('"+reader+"', 'restore_probe', 'SELECT');")
	require.Equal(t, strings.Join([]string{"before", db.Username, db.Username, "t"}, "\n"), strings.TrimSpace(got.Stdout),
		"content, the tenant's ownership and its grants come back")
}

// TestRestoreMariaDBE2E_CraftedDumpNeverRunsAsRoot is the live proof of the
// restore fix. A dump carrying client commands -- what a crafted object name
// makes of an unpatched mariadb-dump's output (CVE-2024-21096) -- used to be
// piped into a root client. The same payload is first shown to run through a
// root client, then restored: the tenant's binary-mode client refuses it, so
// it runs neither as root nor as the tenant.
func TestRestoreMariaDBE2E_CraftedDumpNeverRunsAsRoot(t *testing.T) {
	account := backupDBE2EAccount(t, "mariadb")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	r := localResticRunner(t, ctx)
	exec := platform.NewRealExecutor()
	db := mariadbE2EDatabase(t, ctx, exec, "phpanel_mariadb_crafted_")
	mariadbAsTenant(t, ctx, exec, db, "CREATE TABLE restore_probe (value VARCHAR(32)); INSERT INTO restore_probe VALUES ('before');")

	rootMarker, tenantMarker := e2eMarkers(t, account)
	payload := fmt.Sprintf("\n\\! touch %s %s\nsystem touch %s %s\n", rootMarker, tenantMarker, rootMarker, tenantMarker)

	// Positive control: the payload is live when a root client reads it.
	control, err := exec.RunInput(ctx, "SELECT 1;"+payload, "mariadb", "--database="+db.Name)
	require.NoError(t, err)
	require.Equal(t, 0, control.ExitCode, "control stderr: %s", control.Stderr)
	require.FileExists(t, rootMarker, "the payload must run through a root client, or the check below proves nothing")
	require.NoError(t, os.Remove(rootMarker))
	require.NoError(t, os.Remove(tenantMarker))

	// The real dump client, with the payload appended to what it wrote.
	r.WithDatabaseClientsForTest(nil, func(ctx context.Context, spec tenantcmd.Spec, command string, args ...string) (string, string, error) {
		stdout, stderr, err := tenantcmd.Run(ctx, spec, command, args...)
		if err == nil && command == "mariadb-dump" {
			_, err = io.WriteString(spec.Stdout, payload)
		}
		return stdout, stderr, err
	})
	tenant := backup.TenantSpec{ID: "tenant-" + db.Name, Username: account, RetentionClass: "daily", Databases: []backup.DatabaseRef{db}}
	res, step, err := r.Backup(ctx, tenant)
	require.NoError(t, err, "step=%s", step)

	step, err = r.Restore(ctx, tenant, res.SnapshotID)
	require.Error(t, err, "binary mode refuses the client command, so the reload fails")
	require.Equal(t, "db_reload", step)
	require.Contains(t, err.Error(), "exit status")
	require.NoFileExists(t, rootMarker, "a restored dump must never run a command as root")
	require.NoFileExists(t, tenantMarker, "binary mode must not run the command as the tenant either")
}

// TestRestorePostgreSQLE2E_RefusesAPlainScript: the PostgreSQL reload hands
// the archive to pg_restore, which sends SQL to the server itself. A plain
// script in its place would need psql, which acts on `\!`; the reload refuses
// it before the live database is dropped.
func TestRestorePostgreSQLE2E_RefusesAPlainScript(t *testing.T) {
	account := backupDBE2EAccount(t, "postgresql")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	r := localResticRunner(t, ctx)
	exec := platform.NewRealExecutor()
	db := postgresE2EDatabase(t, ctx, exec, "phpanel_pg_crafted_")
	psqlAsTenant(t, ctx, exec, db, "CREATE TABLE restore_probe (value text); INSERT INTO restore_probe VALUES ('live');")
	rootMarker, _ := e2eMarkers(t, account)

	r.WithDatabaseClientsForTest(nil, func(ctx context.Context, spec tenantcmd.Spec, command string, args ...string) (string, string, error) {
		if command == "pg_dump" {
			_, err := io.WriteString(spec.Stdout, "--\n-- PostgreSQL database dump\n--\n\\! touch "+rootMarker+"\n")
			return "", "", err
		}
		return tenantcmd.Run(ctx, spec, command, args...)
	})
	tenant := backup.TenantSpec{ID: "tenant-" + db.Name, Username: account, RetentionClass: "daily", Databases: []backup.DatabaseRef{db}}
	res, step, err := r.Backup(ctx, tenant)
	require.NoError(t, err, "step=%s", step)

	step, err = r.Restore(ctx, tenant, res.SnapshotID)
	require.Error(t, err)
	require.Equal(t, "db_reload", step)
	require.Contains(t, err.Error(), "custom-format")
	require.NoFileExists(t, rootMarker)
	got := runRequired(t, ctx, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "-At", "--dbname="+db.Name,
		"--command=SELECT value FROM restore_probe;")
	require.Equal(t, "live", strings.TrimSpace(got.Stdout), "the refusal comes before the database is dropped")
}

func TestRestorePostgreSQLE2E_RefusesTruncatedDataBeforeDrop(t *testing.T) {
	account := backupDBE2EAccount(t, "postgresql")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	r := localResticRunner(t, ctx)
	exec := platform.NewRealExecutor()
	db := postgresE2EDatabase(t, ctx, exec, "phpanel_pg_truncated_")
	psqlAsTenant(t, ctx, exec, db, "CREATE TABLE live_data AS SELECT i, md5(i::text) AS value FROM generate_series(1, 1000) AS i;")
	r.WithDatabaseClientsForTest(nil, func(ctx context.Context, spec tenantcmd.Spec, command string, args ...string) (string, string, error) {
		stdout, stderr, err := tenantcmd.Run(ctx, spec, command, args...)
		if err == nil && command == "pg_dump" {
			f, ok := spec.Stdout.(*os.File)
			require.True(t, ok)
			info, statErr := f.Stat()
			require.NoError(t, statErr)
			require.Greater(t, info.Size(), int64(128))
			require.NoError(t, f.Truncate(info.Size()/2))
			// The TOC is intact: --list alone is insufficient preflight.
			input, openErr := os.Open(f.Name()) // #nosec G304 -- the runner's own stage file
			require.NoError(t, openErr)
			defer input.Close()
			_, _, listErr := tenantcmd.Run(ctx, tenantcmd.Spec{
				Timeout: time.Minute, Env: tenantcmd.DatabaseEnv(), Stdin: input, Credential: spec.Credential,
			}, "pg_restore", "--list")
			require.NoError(t, listErr, "the regression must get past listing to reach damaged data")
			_, seekErr := input.Seek(0, io.SeekStart)
			require.NoError(t, seekErr)
			_, _, dataErr := tenantcmd.Run(ctx, tenantcmd.Spec{
				Timeout: time.Minute, Env: tenantcmd.DatabaseEnv(), Stdin: input, Stdout: io.Discard, Credential: spec.Credential,
			}, "pg_restore", "--file=-")
			require.Error(t, dataErr, "positive control must prove the archive data is unreadable")
		}
		return stdout, stderr, err
	})
	tenant := backup.TenantSpec{ID: "tenant-" + db.Name, Username: account, RetentionClass: "daily", Databases: []backup.DatabaseRef{db}}
	res, step, err := r.Backup(ctx, tenant)
	require.NoError(t, err, "step=%s", step)
	step, err = r.Restore(ctx, tenant, res.SnapshotID)
	require.Error(t, err)
	require.Equal(t, "db_reload", step)
	require.Contains(t, err.Error(), "validate archive")
	got := runRequired(t, ctx, exec, "sudo", "-u", "postgres", "psql", "-X", "-At", "--dbname="+db.Name,
		"--command=SELECT count(*) FROM live_data;")
	require.Equal(t, "1000", strings.TrimSpace(got.Stdout), "the live database must survive a corrupt archive")
}

func localResticRunner(t *testing.T, ctx context.Context) *backup.Runner {
	t.Helper()
	cfg, _, stage := fixture(t)
	require.NoError(t, cfg.Set(backupcfg.Settings{
		Enabled:        true,
		RepoURL:        filepath.Join(t.TempDir(), "restic-repo"),
		RepoPassphrase: "local-db-restore-e2e-passphrase",
	}))
	r := backup.NewRunner(cfg, platform.NewRealExecutor(), stage)
	_, err := r.InitRepo(ctx)
	require.NoError(t, err)
	return r
}

func backupDBE2EEnabled(engine string) bool {
	if os.Getenv("PHPANEL_BACKUP_DB_E2E") == "1" {
		return true
	}
	switch engine {
	case "mariadb":
		return os.Getenv("PHPANEL_BACKUP_MARIADB_E2E") == "1"
	case "postgresql":
		return os.Getenv("PHPANEL_BACKUP_POSTGRES_E2E") == "1"
	default:
		return false
	}
}

// backupDBE2EAccount gates a live test and returns the tenant account its
// clients drop to. The drop only happens under a root agent, which is what
// these tests check.
func backupDBE2EAccount(t *testing.T, engine string) string {
	t.Helper()
	if !backupDBE2EEnabled(engine) {
		t.Skip("set PHPANEL_BACKUP_DB_E2E=1 (or the per-engine variable) and PHPANEL_BACKUP_DB_E2E_ACCOUNT to run")
	}
	if os.Geteuid() != 0 {
		t.Skip("the database clients only drop privilege under a root agent")
	}
	account := os.Getenv("PHPANEL_BACKUP_DB_E2E_ACCOUNT")
	if account == "" {
		t.Fatal("PHPANEL_BACKUP_DB_E2E_ACCOUNT must name the unprivileged tenant account the clients run as")
	}
	return account
}

func dbE2ESuffix() string {
	return fmt.Sprintf("%d", time.Now().UTC().UnixNano())
}

func randomSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// mariadbE2EDatabase creates a database and its own login the way the
// provisioner does, and drops both when the test ends.
func mariadbE2EDatabase(t *testing.T, ctx context.Context, exec platform.Executor, prefix string) backup.DatabaseRef {
	t.Helper()
	db := backup.DatabaseRef{Name: prefix + dbE2ESuffix(), Engine: "mariadb", Password: randomSecret(t)}
	db.Username = "u" + db.Name[len(db.Name)-20:]
	t.Cleanup(func() {
		runBestEffort(t, exec, "mariadb", "-e", fmt.Sprintf(
			"DROP DATABASE IF EXISTS `%s`; DROP USER IF EXISTS '%s'@'localhost';", db.Name, db.Username))
	})
	runRequired(t, ctx, exec, "mariadb", "-e", fmt.Sprintf(
		"CREATE DATABASE `%s`; CREATE USER '%s'@'localhost' IDENTIFIED BY '%s'; GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost';",
		db.Name, db.Username, db.Password, db.Name, db.Username))
	return db
}

// postgresE2EDatabase creates a role and a database it owns, and drops both
// when the test ends.
func postgresE2EDatabase(t *testing.T, ctx context.Context, exec platform.Executor, prefix string) backup.DatabaseRef {
	t.Helper()
	db := backup.DatabaseRef{Name: prefix + dbE2ESuffix(), Engine: "postgresql", Password: randomSecret(t)}
	db.Username = "u" + db.Name[len(db.Name)-20:]
	t.Cleanup(func() {
		runBestEffort(t, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--command=DROP DATABASE IF EXISTS "+db.Name+";")
		runBestEffort(t, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--command=DROP ROLE IF EXISTS "+db.Username+";")
	})
	runRequired(t, ctx, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--set=ON_ERROR_STOP=1",
		"--command=CREATE ROLE "+db.Username+" LOGIN PASSWORD '"+db.Password+"';")
	runRequired(t, ctx, exec, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--set=ON_ERROR_STOP=1",
		"--command=CREATE DATABASE "+db.Name+" OWNER "+db.Username+";")
	return db
}

// mariadbAsTenant and psqlAsTenant create test objects as the database's own
// login, so they belong to the tenant the way a real tenant's would.
func mariadbAsTenant(t *testing.T, ctx context.Context, exec platform.EnvExecutor, db backup.DatabaseRef, sql string) {
	t.Helper()
	res, err := exec.RunEnv(ctx, tenantcmd.DatabaseEnv("MYSQL_PWD="+db.Password), "mariadb",
		"--protocol=socket", "--user="+db.Username, "--database="+db.Name, "--execute="+sql)
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode, "stderr: %s", res.Stderr)
}

func psqlAsTenant(t *testing.T, ctx context.Context, exec platform.EnvExecutor, db backup.DatabaseRef, sql string) {
	t.Helper()
	res, err := exec.RunEnv(ctx, tenantcmd.DatabaseEnv("PGPASSWORD="+db.Password), "psql",
		"--no-psqlrc", "--set=ON_ERROR_STOP=1", "--host=127.0.0.1", "--username="+db.Username, "--dbname="+db.Name, "--command="+sql)
	require.NoError(t, err)
	require.Equal(t, 0, res.ExitCode, "stderr: %s", res.Stderr)
}

// e2eMarkers returns a path only root can create (under the test's root-only
// temporary directory) and one the tenant account can create.
func e2eMarkers(t *testing.T, account string) (rootMarker, tenantMarker string) {
	t.Helper()
	rootMarker = filepath.Join(t.TempDir(), "root-marker")
	u, err := user.Lookup(account)
	require.NoError(t, err)
	uid, err := strconv.Atoi(u.Uid)
	require.NoError(t, err)
	gid, err := strconv.Atoi(u.Gid)
	require.NoError(t, err)
	dir, err := os.MkdirTemp("/tmp", "phpanel-backup-e2e-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chown(dir, uid, gid))
	return rootMarker, filepath.Join(dir, "tenant-marker")
}

func runRequired(t *testing.T, ctx context.Context, exec platform.Executor, command string, args ...string) platform.CmdResult {
	t.Helper()
	res, err := exec.Run(ctx, command, args...)
	require.NoError(t, err, "%s %v stderr: %s", command, args, res.Stderr)
	require.Equal(t, 0, res.ExitCode, "%s %v stderr: %s", command, args, res.Stderr)
	return res
}

// runBestEffort cleans up a disposable server. A failure is logged, not
// fatal: the next run uses fresh names.
func runBestEffort(t *testing.T, exec platform.Executor, command string, args ...string) {
	t.Helper()
	res, err := exec.Run(context.Background(), command, args...)
	if err != nil || res.ExitCode != 0 {
		t.Logf("cleanup %s %v: exit %d: %v %s", command, args, res.ExitCode, err, res.Stderr)
	}
}
