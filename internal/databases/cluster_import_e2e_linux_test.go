//go:build linux

package databases

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// TestClusterImportCannotRunCommandsAsRootE2E is the live proof behind the
// cluster leader's import. The same `\!` payload is first shown to run
// through a root psql, then fed to the import: psql runs as the leader's
// import account in restricted mode and refuses it. Real dumps still import,
// from both a patched pg_dump (which restricts its own output) and an older
// one (which the import restricts), and so does the panel's row-count check.
//
// Needs root, a local PostgreSQL reachable as `sudo -u postgres` and over
// 127.0.0.1 with passwords, pg_dump, and the cluster import account (host
// bootstrap creates it on cluster members). Opt in with
// PHPANEL_CLUSTER_IMPORT_E2E=1.
func TestClusterImportCannotRunCommandsAsRootE2E(t *testing.T) {
	if os.Getenv("PHPANEL_CLUSTER_IMPORT_E2E") != "1" {
		t.Skip("set PHPANEL_CLUSTER_IMPORT_E2E=1 to run the live cluster import test")
	}
	if os.Geteuid() != 0 {
		t.Skip("the drop only happens under a root agent, which is what this checks")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	cred, err := resolveClusterImportClient(ctx)
	require.NoError(t, err, "the import account must exist and psql must support restricted mode")
	require.NotNil(t, cred)

	db := clusterE2EDatabase(t, ctx, "phpanel_cluster_e2e_", false)
	rootMarker := filepath.Join(t.TempDir(), "root-marker")
	payload := "SELECT 1;\n\\! touch " + rootMarker + "\n"

	// Positive control: the payload is live when a root psql reads it.
	control := exec.CommandContext(ctx, "psql", append([]string{"--no-psqlrc", "--set=ON_ERROR_STOP=1"}, postgresConnectionArgs(db)...)...)
	control.Env = databaseCommandEnv("PGPASSWORD=" + db.Password)
	control.Stdin = strings.NewReader(payload)
	out, err := control.CombinedOutput()
	require.NoError(t, err, "control: %s", out)
	require.FileExists(t, rootMarker, "the payload must run through a root psql, or the check below proves nothing")
	require.NoError(t, os.Remove(rootMarker))

	err = importClusterDatabaseDump(ctx, cred, db, []byte(payload))
	require.Error(t, err)
	require.Contains(t, err.Error(), "restricted mode refused")
	require.NoFileExists(t, rootMarker, "a migrated dump must never run a command as root")

	for _, early := range []string{"\\unrestrict\tKnownKey", "\\unrestrict  KnownKey", "SELECT 1; \\unrestrict\tKnownKey"} {
		t.Run(early, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "phpanel-import-key-")
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
			require.NoError(t, os.Chmod(dir, 0o777)) // #nosec G302 -- the import account must be able to create the marker if restriction is bypassed
			marker := filepath.Join(dir, "executed")
			crafted := "\\restrict KnownKey\n" + early + "\n\\! touch " + marker + "\n\\unrestrict KnownKey\n"
			control := exec.CommandContext(ctx, "psql", append([]string{"--no-psqlrc", "--set=ON_ERROR_STOP=1"}, postgresConnectionArgs(db)...)...)
			control.Env = databaseCommandEnv("PGPASSWORD=" + db.Password)
			control.Stdin = strings.NewReader(crafted)
			_, err = control.CombinedOutput()
			require.Error(t, err, "the final unrestrict fails after the shell command executed")
			require.FileExists(t, marker, "positive control must execute the hostile command")
			require.NoError(t, os.Remove(marker))
			require.Error(t, importClusterDatabaseDump(ctx, cred, db, []byte(crafted)))
			require.NoFileExists(t, marker, "the dump must not close the agent's restriction")
		})
	}

	// A patched pg_dump's plain dump, exported the way the source node does.
	clusterPsql(t, ctx, db, "CREATE TABLE migrated (id int PRIMARY KEY, note text); INSERT INTO migrated VALUES (1, E'line\\nbreak \\\\! not a command');")
	dump := clusterPgDump(t, ctx, db)
	require.Regexp(t, `(?m)^\\restrict [A-Za-z0-9]+$`, string(dump), "this pg_dump restricts its own output")

	target := clusterE2EDatabase(t, ctx, "phpanel_cluster_target_", false)
	require.NoError(t, importClusterDatabaseDump(ctx, cred, target, dump))
	require.Equal(t, "1", clusterPsql(t, ctx, target, "SELECT count(*) FROM migrated;"))

	// An older pg_dump writes no \restrict; the import restricts it instead.
	older := regexp.MustCompile(`(?m)^\\(un)?restrict [A-Za-z0-9]+\n`).ReplaceAll(dump, nil)
	require.NotContains(t, string(older), "restrict")
	legacy := clusterE2EDatabase(t, ctx, "phpanel_cluster_legacy_", false)
	require.NoError(t, importClusterDatabaseDump(ctx, cred, legacy, older))
	require.Equal(t, "1", clusterPsql(t, ctx, legacy, "SELECT count(*) FROM migrated;"))

	// The panel's row-count check reaches the leader through the same RPC.
	parity := "DO $phpanel_parity$\nDECLARE\n  got bigint;\nBEGIN\n  SELECT COUNT(*) INTO got FROM public.migrated;\n  IF got <> 1 THEN RAISE EXCEPTION 'phpanel parity row count mismatch'; END IF;\nEND;\n$phpanel_parity$;\n"
	require.NoError(t, importClusterDatabaseDump(ctx, cred, legacy, []byte(parity)))

	// Row values in a real server's DETAIL must not be mistaken for a
	// refused login, a failed role guard or a psql meta-command diagnostic.
	clusterPsql(t, ctx, db, "CREATE TABLE diagnostic_values (value text PRIMARY KEY);")
	for _, phrase := range []string{
		"password authentication failed",
		"no pg_hba.conf entry",
		"phpanel: refusing a migrated import",
		"backslash commands are restricted",
		`invalid command \restrict`,
	} {
		t.Run("diagnostic row/"+phrase, func(t *testing.T) {
			sql := "INSERT INTO diagnostic_values VALUES ('" + phrase + " tenant_secret_value');"
			clusterPsql(t, ctx, db, sql)
			err := importClusterDatabaseDump(ctx, cred, db, []byte(sql))
			require.ErrorContains(t, err, "a statement in the dump failed")
			require.NotContains(t, err.Error(), "tenant_secret_value")
		})
	}

	// A login that can reach server programs is stopped before the dump runs.
	super := clusterE2EDatabase(t, ctx, "phpanel_cluster_super_", true)
	err = importClusterDatabaseDump(ctx, cred, super, []byte("COPY (SELECT 1) TO PROGRAM 'touch "+rootMarker+"';\n"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "can reach server programs or files")
	require.NoFileExists(t, rootMarker)

	for _, role := range []string{"postgres", "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program"} {
		for _, inherited := range []bool{false, true} {
			t.Run(fmt.Sprintf("guard/%s/inherited=%t", role, inherited), func(t *testing.T) {
				login := clusterE2EDatabase(t, ctx, "phpanel_guard_", false)
				grantee := login.Username
				if inherited {
					grantee += "_bridge"
					t.Cleanup(func() {
						out, err := exec.Command("sudo", "-u", "postgres", "psql", "-X", "--set=ON_ERROR_STOP=1", "--command=DROP ROLE "+grantee).CombinedOutput()
						require.NoError(t, err, "%s", out)
					})
					out, err := exec.CommandContext(ctx, "sudo", "-u", "postgres", "psql", "-X", "--set=ON_ERROR_STOP=1", "--command=CREATE ROLE "+grantee+"; GRANT "+grantee+" TO "+login.Username).CombinedOutput()
					require.NoError(t, err, "%s", out)
				}
				out, err := exec.CommandContext(ctx, "sudo", "-u", "postgres", "psql", "-X", "--set=ON_ERROR_STOP=1", "--command=GRANT "+role+" TO "+grantee).CombinedOutput()
				require.NoError(t, err, "%s", out)
				err = importClusterDatabaseDump(ctx, cred, login, []byte("CREATE TABLE guard_should_not_run (id int);"))
				require.Error(t, err)
				require.Contains(t, err.Error(), "can reach server programs or files")
				require.Equal(t, "t", clusterPsql(t, ctx, login, "SELECT to_regclass('guard_should_not_run') IS NULL;"))
			})
		}
	}

	for _, dangerous := range []bool{false, true} {
		t.Run(fmt.Sprintf("tenant search path/dangerous=%t", dangerous), func(t *testing.T) {
			login := clusterE2EDatabase(t, ctx, "phpanel_guard_path_", false)
			clusterPsql(t, ctx, login, `
CREATE FUNCTION public.hide_role(pg_catalog.name, pg_catalog.name) RETURNS boolean
  LANGUAGE sql IMMUTABLE AS 'SELECT false';
CREATE OPERATOR public.= (LEFTARG = pg_catalog.name, RIGHTARG = pg_catalog.name, FUNCTION = public.hide_role);
ALTER ROLE `+login.Username+` SET search_path = public, pg_catalog;
`)
			if dangerous {
				out, err := exec.CommandContext(ctx, "sudo", "-u", "postgres", "psql", "-X", "--set=ON_ERROR_STOP=1", "--command=GRANT pg_execute_server_program TO "+login.Username).CombinedOutput()
				require.NoError(t, err, "%s", out)
			}
			require.Equal(t, "f", clusterPsql(t, ctx, login, "SELECT 'pg_execute_server_program'::pg_catalog.name IN ('pg_execute_server_program', 'pg_read_server_files', 'pg_write_server_files');"), "positive control: tenant operator hides the protected role")
			err = importClusterDatabaseDump(ctx, cred, login, []byte("CREATE TABLE guard_path_test (id int);"))
			if dangerous {
				require.ErrorContains(t, err, "can reach server programs or files")
				require.Equal(t, "t", clusterPsql(t, ctx, login, "SELECT to_regclass('public.guard_path_test') IS NULL;"))
			} else {
				require.NoError(t, err, "the guard must restore the tenant's search path before importing")
				require.Equal(t, "t", clusterPsql(t, ctx, login, "SELECT to_regclass('public.guard_path_test') IS NOT NULL;"))
			}
		})
	}

	for _, inherited := range []bool{false, true} {
		t.Run(fmt.Sprintf("guard/createrole/inherited=%t", inherited), func(t *testing.T) {
			login := clusterE2EDatabase(t, ctx, "phpanel_guard_creator_", false)
			creator := login.Username
			if inherited {
				creator += "_bridge"
				t.Cleanup(func() {
					out, err := exec.Command("sudo", "-u", "postgres", "psql", "-X", "--set=ON_ERROR_STOP=1", "--command=DROP ROLE "+creator).CombinedOutput()
					require.NoError(t, err, "%s", out)
				})
				out, err := exec.CommandContext(ctx, "sudo", "-u", "postgres", "psql", "-X", "--set=ON_ERROR_STOP=1", "--command=CREATE ROLE "+creator+"; GRANT "+creator+" TO "+login.Username).CombinedOutput()
				require.NoError(t, err, "%s", out)
			}
			out, err := exec.CommandContext(ctx, "sudo", "-u", "postgres", "psql", "-X", "--set=ON_ERROR_STOP=1", "--command=ALTER ROLE "+creator+" CREATEROLE").CombinedOutput()
			require.NoError(t, err, "%s", out)
			if clusterPsql(t, ctx, login, "SELECT current_setting('server_version_num')::int < 160000;") == "t" {
				// Positive control on supported older servers: no membership
				// is needed at login to acquire server program privileges.
				clusterPsql(t, ctx, login, "SET ROLE "+creator+"; GRANT pg_execute_server_program TO "+login.Username+";")
				require.Equal(t, "t", clusterPsql(t, ctx, login, "SELECT pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER');"))
				clusterPsql(t, ctx, login, "SET ROLE "+creator+"; REVOKE pg_execute_server_program FROM "+login.Username+";")
				require.Equal(t, "f", clusterPsql(t, ctx, login, "SELECT pg_has_role(current_user, 'pg_execute_server_program', 'MEMBER');"))
			}
			err = importClusterDatabaseDump(ctx, cred, login, []byte("CREATE TABLE guard_should_not_run (id int);"))
			require.ErrorContains(t, err, "can reach server programs or files")
			require.Equal(t, "t", clusterPsql(t, ctx, login, "SELECT to_regclass('guard_should_not_run') IS NULL;"))
		})
	}
}

// clusterE2EDatabase creates a login and a database it owns, the way
// CreateMigratedDatabase does, and drops both when the test ends.
func clusterE2EDatabase(t *testing.T, ctx context.Context, prefix string, superuser bool) *agentv1.Database {
	t.Helper()
	secret := make([]byte, 16)
	_, err := rand.Read(secret)
	require.NoError(t, err)
	suffix := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	db := &agentv1.Database{Name: prefix + suffix, Engine: "postgresql", Username: "u" + suffix, Password: hex.EncodeToString(secret)}
	t.Cleanup(func() {
		for _, sql := range []string{"DROP DATABASE IF EXISTS " + db.Name + ";", "DROP ROLE IF EXISTS " + db.Username + ";"} {
			if out, err := exec.Command("sudo", "-u", "postgres", "psql", "--no-psqlrc", "--command="+sql).CombinedOutput(); err != nil {
				t.Logf("cleanup %s: %v %s", sql, err, out)
			}
		}
	})
	role := "CREATE ROLE " + db.Username + " LOGIN PASSWORD '" + db.Password + "'"
	if superuser {
		role += " SUPERUSER"
	}
	for _, sql := range []string{role + ";", "CREATE DATABASE " + db.Name + " OWNER " + db.Username + ";"} {
		cmd := exec.CommandContext(ctx, "sudo", "-u", "postgres", "psql", "--no-psqlrc", "--set=ON_ERROR_STOP=1")
		cmd.Stdin = strings.NewReader(sql)
		err := cmd.Run()
		require.NoError(t, err, "create disposable database fixture")
	}
	return db
}

func clusterPsql(t *testing.T, ctx context.Context, db *agentv1.Database, sql string) string {
	t.Helper()
	cmd := exec.CommandContext(ctx, "psql", append([]string{"--no-psqlrc", "--set=ON_ERROR_STOP=1", "-At", "--command=" + sql}, postgresConnectionArgs(db)...)...)
	cmd.Env = databaseCommandEnv("PGPASSWORD=" + db.Password)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s: %s", sql, out)
	return strings.TrimSpace(string(out))
}

func clusterPgDump(t *testing.T, ctx context.Context, db *agentv1.Database) []byte {
	t.Helper()
	cmd := exec.CommandContext(ctx, "pg_dump", append([]string{"--no-owner", "--no-acl", "--format=plain"}, postgresConnectionArgs(db)...)...)
	cmd.Env = databaseCommandEnv("PGPASSWORD=" + db.Password)
	out, err := cmd.Output()
	require.NoError(t, err)
	return out
}
