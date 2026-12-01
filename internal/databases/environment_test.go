package databases

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

func TestDatabaseCommandEnvExcludesAgentSecrets(t *testing.T) {
	t.Setenv("PHPANEL_BOOTSTRAP__TOKEN", "agent-only-token")
	t.Setenv("UNRELATED_SECRET", "agent-only-secret")
	t.Setenv("MYSQL_PWD", "agent-mysql-password")
	t.Setenv("PGPASSWORD", "agent-postgres-password")
	t.Setenv("HOME", "/root")
	t.Setenv("PGSERVICE", "agent-admin")
	t.Setenv("LANG", "C.UTF-8")
	for _, password := range []string{"MYSQL_PWD=tenant-password", "PGPASSWORD=tenant-password"} {
		t.Run(strings.SplitN(password, "=", 2)[0], func(t *testing.T) {
			env := databaseCommandEnv(password)
			// Never dump the environment in a failed assertion: it may hold
			// real operator secrets if this regression returns.
			assert.True(t, slices.Contains(env, password), "missing tenant password")
			assert.True(t, slices.Contains(env, "PATH="+os.Getenv("PATH")), "missing PATH")
			assert.True(t, slices.Contains(env, "LANG=C.UTF-8"), "missing LANG")
			for _, value := range env {
				key, _, _ := strings.Cut(value, "=")
				assert.Contains(t, []string{"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", strings.SplitN(password, "=", 2)[0]}, key)
			}
		})
	}
}

// Exercise the real launchers: a client meta-command has exactly this access
// to the environment, even after setuid has confined its filesystem access.
func TestDatabaseClientsDoNotInheritAgentSecrets(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	for _, command := range []string{"mariadb", "psql", "mariadb-dump", "pg_dump"} {
		writeDatabaseTimeoutExecutable(t, filepath.Join(bin, command), `#!/bin/sh
if [ "$(id -u)" = 0 ]; then
    echo 'client is still root' >&2
    exit 15
fi
if [ -n "${PHPANEL_BOOTSTRAP__TOKEN+x}" ] || [ -n "${UNRELATED_SECRET+x}" ]; then
    echo 'agent environment leaked to client' >&2
    exit 12
fi
case "$0" in
    *mariadb*) test "$MYSQL_PWD" = tenant-password && test -z "${PGPASSWORD+x}" || exit 13 ;;
    *) test "$PGPASSWORD" = tenant-password && test -z "${MYSQL_PWD+x}" || exit 14 ;;
esac
cat >/dev/null
printf 'column\nvalue\n'
`)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PHPANEL_BOOTSTRAP__TOKEN", "agent-only-token")
	t.Setenv("UNRELATED_SECRET", "agent-only-secret")
	t.Setenv("MYSQL_PWD", "agent-mysql-password")
	t.Setenv("PGPASSWORD", "agent-postgres-password")
	for _, engine := range []string{"mariadb", "postgresql"} {
		db := &agentv1.Database{Name: "app_db", Username: "alice", Password: "tenant-password", Engine: engine}
		for _, tc := range []struct {
			name string
			run  func() error
		}{
			{"execute", func() error { _, err := executeSQLForDatabase(context.Background(), cred, db, "SELECT 1"); return err }},
			{"dump", func() error { _, err := dumpDatabase(context.Background(), cred, db); return err }},
			{"import", func() error { return importDatabaseDump(context.Background(), cred, db, []byte("SELECT 1;")) }},
			{"cpanel", func() error {
				return NewService(nil).ImportCpanelDump(context.Background(), cred, "alice", engine, db.Name, db.Username, db.Password, strings.NewReader("SELECT 1;"))
			}},
		} {
			t.Run(engine+"/"+tc.name, func(t *testing.T) { require.NoError(t, tc.run()) })
		}
	}
}

// Scripts must remain traversable after the client drops uid; t.TempDir's
// parent is root-only when the suite itself runs as root in CI.
func databaseClientTestAccount(t *testing.T) (string, *tenantcmd.Credential) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "phpanel-database-test-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	require.NoError(t, os.Chmod(dir, 0o755))
	if os.Geteuid() == 0 {
		return dir, &tenantcmd.Credential{UID: 1001, GID: 1001}
	}
	return dir, nil
}
