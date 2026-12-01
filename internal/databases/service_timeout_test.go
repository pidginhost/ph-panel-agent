package databases

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

func TestExecuteMySQLTimesOutWithoutCallerDeadline(t *testing.T) {
	oldTimeout := sqlCommandTimeout
	sqlCommandTimeout = 40 * time.Millisecond
	t.Cleanup(func() { sqlCommandTimeout = oldTimeout })

	bin, cred := databaseClientTestAccount(t)
	writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "mariadb"), "#!/bin/sh\nwhile :; do :; done\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := executeMySQL(ctx, cred, &agentv1.Database{
		Name:     "tenantdb",
		Username: "alice",
		Password: "secret",
	}, "select 1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mariadb")
	assert.Contains(t, err.Error(), "timed out after")
}

func TestExecuteMySQLRejectsOutputAboveLimit(t *testing.T) {
	oldOutputLimit := sqlCommandOutputLimitBytes
	sqlCommandOutputLimitBytes = 8
	t.Cleanup(func() { sqlCommandOutputLimitBytes = oldOutputLimit })

	bin, cred := databaseClientTestAccount(t)
	writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "mariadb"), "#!/bin/sh\nprintf 'column\\n0123456789\\n'\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, err := executeMySQL(context.Background(), cred, &agentv1.Database{
		Name:     "tenantdb",
		Username: "alice",
		Password: "secret",
	}, "select 1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output exceeded")
}

func TestDumpMySQLUsesEnvironmentPassword(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "mariadb-dump"), `#!/bin/sh
for arg in "$@"; do
	case "$arg" in
		*secret*) echo "password leaked in args" >&2; exit 12 ;;
	esac
done
if [ "$MYSQL_PWD" != "secret" ]; then
	echo "missing MYSQL_PWD" >&2
	exit 13
fi
printf '%s\n' 'CREATE TABLE users (id int);'
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := dumpMySQL(context.Background(), cred, &agentv1.Database{
		Name:     "tenantdb",
		Username: "alice",
		Password: "secret",
	})
	require.NoError(t, err)
	assert.Contains(t, string(out), "CREATE TABLE users")
}

func TestDumpMySQLRejectsOutputAboveLimit(t *testing.T) {
	oldOutputLimit := sqlDumpOutputLimitBytes
	sqlDumpOutputLimitBytes = 8
	t.Cleanup(func() { sqlDumpOutputLimitBytes = oldOutputLimit })

	bin, cred := databaseClientTestAccount(t)
	writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "mariadb-dump"), "#!/bin/sh\nprintf '0123456789abcdef'\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, err := dumpMySQL(context.Background(), cred, &agentv1.Database{
		Name:     "tenantdb",
		Username: "alice",
		Password: "secret",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dump output exceeded")
}

func TestImportMySQLUsesStdinAndEnvironmentPassword(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "mariadb"), `#!/bin/sh
for arg in "$@"; do
	case "$arg" in
		*secret*) echo "password leaked in args" >&2; exit 12 ;;
	esac
done
if [ "$MYSQL_PWD" != "secret" ]; then
	echo "missing MYSQL_PWD" >&2
	exit 13
fi
input=$(cat)
if [ "$input" != "CREATE TABLE users (id int);" ]; then
	echo "unexpected stdin: $input" >&2
	exit 14
fi
`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	err := importMySQLDump(context.Background(), cred, &agentv1.Database{
		Name:     "tenantdb",
		Username: "alice",
		Password: "secret",
	}, []byte("CREATE TABLE users (id int);"))
	require.NoError(t, err)
}

func TestParseMySQLOutputEnforcesRowLimit(t *testing.T) {
	oldMaxRows := sqlMaxRows
	sqlMaxRows = 1
	t.Cleanup(func() { sqlMaxRows = oldMaxRows })

	_, err := parseMySQLOutput("id\n1\n2\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "row limit")
}

func TestParsePsqlOutputEnforcesRowLimit(t *testing.T) {
	oldMaxRows := sqlMaxRows
	sqlMaxRows = 1
	t.Cleanup(func() { sqlMaxRows = oldMaxRows })

	_, err := parsePsqlOutput(strings.Join([]string{"id", "1", "2"}, "\n"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "row limit")
}

func writeDatabaseTimeoutExecutable(t *testing.T, path, body string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(body), 0o755))
}
