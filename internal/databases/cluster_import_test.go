package databases

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// A migrated PostgreSQL dump is written by pg_dump running as the tenant on
// the source node, so every object name and comment in it is the tenant's,
// and psql acts on meta-commands read from its input (`\!`, `\copy`, `\i`).
// Older pg_dump releases let an object name start a line of the dump
// (CVE-2025-8715). The cluster leader has no tenant account to drop to, so
// psql runs as a dedicated unprivileged account, in psql's restricted mode,
// and only for a login that cannot reach server programs or files.

var clusterImportAccount = &tenantcmd.Credential{UID: 2001, GID: 2001}

func migratedImportStream(t *testing.T, chunks ...string) *importStream {
	t.Helper()
	key := bytes.Repeat([]byte("k"), sealKeySize)
	sealed, err := sealCredential(key, []byte("tenant-pass"))
	require.NoError(t, err)
	recvs := []recvResult{{req: headerReq(&agentv1.ImportMigratedDatabaseHeader{
		TenantId: "tenant-1",
		Database: "pg_app", Engine: "postgresql", Username: "app_pg_user",
		SealedCredential: sealed, SealKey: key,
	})}}
	for _, chunk := range chunks {
		recvs = append(recvs, recvResult{req: chunkReq([]byte(chunk))})
	}
	return &importStream{ctx: context.Background(), recvs: recvs}
}

func TestImportMigratedDatabaseRunsAsTheClusterImportAccount(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	var got *tenantcmd.Credential
	svc.importClusterDump = func(_ context.Context, cred *tenantcmd.Credential, _ *agentv1.Database, _ []byte) error {
		got = cred
		return nil
	}
	require.NoError(t, svc.ImportMigratedDatabase(migratedImportStream(t, "SELECT 1;")))
	require.Equal(t, clusterImportAccount, got, "psql on the leader must run as the import account, never as root")
}

// TestImportMigratedDatabaseRefusesWithoutAnImportAccount keeps a leader that
// lacks the account (or a usable psql) from falling back to a root client. It
// refuses before unsealing anything or reading the dump.
func TestImportMigratedDatabaseRefusesWithoutAnImportAccount(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.clusterImportClient = func(context.Context) (*tenantcmd.Credential, error) {
		return nil, errors.New(`resolve system account "phpanel-dbimport": unknown user phpanel-dbimport`)
	}
	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		t.Fatal("the import must not run without the import account")
		return nil
	}
	stream := migratedImportStream(t, "SELECT 1;")
	err := svc.ImportMigratedDatabase(stream)
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "phpanel-dbimport")
	assert.Equal(t, 1, stream.i, "the dump must not be read once the import cannot run")
}

func TestImportMigratedDatabaseReportsAnUnsupportedPsql(t *testing.T) {
	svc := newClusterMigrationTestService(t)
	svc.clusterImportClient = func(context.Context) (*tenantcmd.Credential, error) {
		return nil, errPsqlCannotRestrict
	}
	err := svc.ImportMigratedDatabase(migratedImportStream(t, "SELECT 1;"))
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestClusterImportInputRestrictsEveryMetaCommand(t *testing.T) {
	restrictLine := regexp.MustCompile(`(?m)^\\restrict ([0-9a-f]{64})$`)

	t.Run("plain SQL is wrapped in a key minted here", func(t *testing.T) {
		dump := []byte("SELECT 1;\n\\! touch /root/owned\n")
		got := readInput(t, dump)
		require.True(t, strings.HasPrefix(got, clusterImportGuard), "the role guard runs before any of the dump")
		rest := strings.TrimPrefix(got, clusterImportGuard)
		m := restrictLine.FindStringSubmatch(rest)
		require.NotNil(t, m, "input must enter restricted mode: %q", rest)
		require.True(t, strings.HasPrefix(rest, m[0]+"\n"), "restricted mode must begin before the dump")
		assert.Equal(t, string(dump), strings.TrimPrefix(rest, m[0]+"\n"))
		assert.NotContains(t, got, "\\unrestrict", "nothing here may leave restricted mode")
	})

	t.Run("each import mints its own key", func(t *testing.T) {
		a := restrictLine.FindStringSubmatch(readInput(t, []byte("SELECT 1;\n")))
		b := restrictLine.FindStringSubmatch(readInput(t, []byte("SELECT 1;\n")))
		require.NotNil(t, a)
		require.NotNil(t, b)
		assert.NotEqual(t, a[1], b[1])
	})

	t.Run("a dump pg_dump already restricted gets a fresh key", func(t *testing.T) {
		dump := "--\n-- PostgreSQL database dump\n--\n\n\\restrict Ab3dEf\n\n-- Dumped by pg_dump version 17.6\nSELECT 1;\n\n\\unrestrict Ab3dEf\n\n"
		got := readInput(t, []byte(dump))
		assert.Regexp(t, restrictLine, got)
		assert.NotContains(t, got, "Ab3dEf", "the input's own key is untrusted")
		assert.NotContains(t, got, "\\unrestrict", "the agent never leaves restricted mode")
		assert.Contains(t, got, "-- Dumped by pg_dump version 17.6\nSELECT 1;\n")
	})

	for _, early := range []string{"\\unrestrict\tAb3dEf", "\\unrestrict  Ab3dEf", "SELECT 1; \\unrestrict\tAb3dEf"} {
		t.Run("early close "+early, func(t *testing.T) {
			dump := "\\restrict Ab3dEf\n" + early + "\n\\! touch /tmp/import-owned\n\\unrestrict Ab3dEf\n"
			got := readInput(t, []byte(dump))
			assert.Regexp(t, restrictLine, got, "input must not know the active restrict key")
			assert.Contains(t, got, early, "do not rewrite tenant data or interpret its psql syntax")
		})
	}

	t.Run("content after the dump's own unrestrict is wrapped", func(t *testing.T) {
		dump := "\\restrict Ab3dEf\nSELECT 1;\n\\unrestrict Ab3dEf\n\\! touch /root/owned\n"
		got := readInput(t, []byte(dump))
		assert.Regexp(t, restrictLine, got, "psql then refuses the dump's own \\restrict and stops")
	})

	t.Run("a restrict line pg_dump could not have written is wrapped", func(t *testing.T) {
		for _, dump := range []string{
			"\\restrict bad-key!\nSELECT 1;\n\\unrestrict bad-key!\n",
			"SELECT 1;\n\\restrict Ab3dEf\n\\unrestrict Ab3dEf\n",
			"\\restrict\nSELECT 1;\n",
		} {
			assert.Regexp(t, restrictLine, readInput(t, []byte(dump)), "dump %q", dump)
		}
	})
}

func readInput(t *testing.T, dump []byte) string {
	t.Helper()
	input, err := clusterImportInput(dump)
	require.NoError(t, err)
	return string(input)
}

func TestPsqlCanRestrict(t *testing.T) {
	for _, tc := range []struct {
		output string
		want   bool
	}{
		{"psql (PostgreSQL) 17.11 (Debian 17.11-0+deb13u1)", true},
		{"psql (PostgreSQL) 17.6", true},
		{"psql (PostgreSQL) 17.5", false},
		{"psql (PostgreSQL) 16.10", true},
		{"psql (PostgreSQL) 16.9 (Ubuntu 16.9-0ubuntu0.24.04.1)", false},
		{"psql (PostgreSQL) 15.14", true},
		{"psql (PostgreSQL) 15.13", false},
		{"psql (PostgreSQL) 14.19", true},
		{"psql (PostgreSQL) 14.18", false},
		{"psql (PostgreSQL) 13.22", true},
		{"psql (PostgreSQL) 13.21", false},
		{"psql (PostgreSQL) 12.22", false},
		{"psql (PostgreSQL) 18.0", true},
		{"psql (PostgreSQL) 19devel", true},
		{"psql (PostgreSQL) 17", false},
		{"not psql", false},
		{"", false},
	} {
		t.Run(tc.output, func(t *testing.T) {
			assert.Equal(t, tc.want, psqlCanRestrict(tc.output))
		})
	}
}

// TestClusterImportRunsPsqlUnprivileged drives the real launcher against a
// stand-in psql that fails unless it runs unprivileged, with a clean
// environment, reading restricted input. Under a root test run (CI) this is
// the proof that the leader's psql no longer runs as root.
func TestClusterImportRunsPsqlUnprivileged(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	stdinCopy := filepath.Join(bin, "stdin")
	writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "psql"), `#!/bin/sh
if [ "$(id -u)" = 0 ]; then
    echo 'psql is still root' >&2
    exit 15
fi
if [ -n "${PHPANEL_BOOTSTRAP__TOKEN+x}" ] || [ -n "${UNRELATED_SECRET+x}" ]; then
    echo 'agent environment leaked to psql' >&2
    exit 12
fi
if [ "$1" = --version ]; then
    test -z "${PGPASSWORD+x}" || exit 13
    echo 'psql (PostgreSQL) 17.6'
    exit 0
fi
test "$PGPASSWORD" = tenant-pass || exit 14
cat > "$(dirname "$0")/stdin"
`)
	require.NoError(t, os.Chmod(bin, 0o777)) // #nosec G302 -- the dropped stand-in records its stdin next to itself
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PHPANEL_BOOTSTRAP__TOKEN", "agent-only-token")
	t.Setenv("UNRELATED_SECRET", "agent-only-secret")
	t.Setenv("PGPASSWORD", "agent-postgres-password")

	require.NoError(t, checkClusterPsql(context.Background(), cred))
	db := &agentv1.Database{Name: "pg_app", Engine: "postgresql", Username: "app_pg_user", Password: "tenant-pass"}
	require.NoError(t, importClusterDatabaseDump(context.Background(), cred, db, []byte("SELECT 1;\n")))

	got, err := os.ReadFile(stdinCopy) // #nosec G304 -- test-owned path
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(got), clusterImportGuard), "psql must read the guard first")
	assert.Contains(t, string(got), "\\restrict ")
	assert.True(t, strings.HasSuffix(string(got), "\nSELECT 1;\n"))
}

func TestCheckClusterPsqlRefusesAPsqlWithoutRestrictedMode(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "psql"), "#!/bin/sh\necho 'psql (PostgreSQL) 16.9'\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	err := checkClusterPsql(context.Background(), cred)
	require.ErrorIs(t, err, errPsqlCannotRestrict)
	assert.Contains(t, err.Error(), "16.9")
}

// TestClusterImportAccountIsRequiredUnderRoot: a root agent on a node without
// the import account refuses rather than dropping to nothing.
func TestClusterImportAccountIsRequiredUnderRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the account is only required under a root agent")
	}
	if _, err := tenantcmd.LookupAccount(tenantcmd.ClusterImportAccount); err == nil {
		t.Skip("this host has the import account")
	}
	cred, err := resolveClusterImportClient(context.Background())
	require.Error(t, err)
	assert.Nil(t, cred)
	assert.Contains(t, err.Error(), tenantcmd.ClusterImportAccount)
}
