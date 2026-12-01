package databases

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// psql quotes the failing statement on stderr, and a migrated dump's
// statements carry the tenant's data. A failed import therefore reports a
// fixed reason and psql's exit, never psql's own text.
func TestClusterImportFailureKeepsSQLOutOfTheError(t *testing.T) {
	for _, tc := range []struct {
		name, stderr string
		exit         int
		want         string
	}{
		{"statement", `ERROR:  duplicate key value violates unique constraint\nDETAIL:  Key (email)=(tenant_secret_value) already exists.\nCONTEXT:  COPY users, line 1`, 3, "a statement in the dump failed"},
		{"meta-command", `backslash commands are restricted; only \\unrestrict is allowed\nLINE 1: tenant_secret_value`, 3, "restricted mode refused"},
		{"guard", `ERROR:  phpanel: refusing a migrated import as a role that can reach server programs or files\nCONTEXT: tenant_secret_value`, 3, "can reach server programs or files"},
		{"login", `psql: error: connection to server at "127.0.0.1", port 5432 failed: FATAL:  password authentication failed for user "tenant_secret_value"`, 2, "refused the import login"},
		{"other", `tenant_secret_value`, 1, "psql failed"},
		{"connection lost", `server closed the connection unexpectedly`, 2, "psql lost its connection to the server"},
		{"old client", `invalid command \\restrict`, 3, "psql does not support restricted mode"},
		{"login phrase in row", `ERROR:  duplicate key value violates unique constraint\nDETAIL:  Key (message)=(password authentication failed tenant_secret_value) already exists.`, 3, "a statement in the dump failed"},
		{"hba phrase in row", `ERROR:  duplicate key value violates unique constraint\nDETAIL:  Key (message)=(no pg_hba.conf entry tenant_secret_value) already exists.`, 3, "a statement in the dump failed"},
		{"guard phrase in row", `ERROR:  duplicate key value violates unique constraint\nDETAIL:  Key (message)=(phpanel: refusing a migrated import tenant_secret_value) already exists.`, 3, "a statement in the dump failed"},
		{"restriction phrase in SQL", `ERROR:  syntax error\nLINE 1: SELECT "backslash commands are restricted tenant_secret_value"`, 3, "a statement in the dump failed"},
		{"old client phrase in row", `ERROR:  duplicate key value violates unique constraint\nDETAIL:  Key (message)=(invalid command \\restrict tenant_secret_value) already exists.`, 3, "a statement in the dump failed"},
		{"guard phrase in notice", `NOTICE:  phpanel: refusing a migrated import tenant_secret_value\nERROR:  syntax error`, 3, "a statement in the dump failed"},
		{"restriction phrase in exception", `ERROR:  backslash commands are restricted tenant_secret_value`, 3, "a statement in the dump failed"},
		{"earlier statement error", `ERROR:  syntax error\nLINE 1: tenant_secret_value\nbackslash commands are restricted; only \\unrestrict is allowed`, 3, "a statement in the dump failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, cred := databaseClientTestAccount(t)
			writeDatabaseTimeoutExecutable(t, filepath.Join(bin, "psql"), fmt.Sprintf("#!/bin/sh\ncat >/dev/null\nprintf '%%b\\n' '%s' >&2\nexit %d\n", tc.stderr, tc.exit))
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

			db := &agentv1.Database{Name: "pg_app", Engine: "postgresql", Username: "app_pg_user", Password: "tenant-password"}
			err := importClusterDatabaseDump(context.Background(), cred, db, []byte("INSERT INTO users VALUES ('tenant_secret_value');\n"))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.NotContains(t, err.Error(), "tenant_secret_value", "psql's text quotes the tenant's data")
			assert.NotContains(t, err.Error(), "tenant-password")
		})
	}
}

// TestImportMigratedDatabaseLogsFailuresOnTheNode: the panel only learns that
// the import failed; the node's log says why, without the credential or SQL.
func TestImportMigratedDatabaseLogsFailuresOnTheNode(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	svc := newClusterMigrationTestService(t)
	svc.importClusterDump = func(context.Context, *tenantcmd.Credential, *agentv1.Database, []byte) error {
		return &clusterImportError{reason: "a statement in the dump failed", cause: errors.New("exit status 3")}
	}
	err := svc.ImportMigratedDatabase(migratedImportStream(t, "INSERT INTO t VALUES ('tenant_secret_value');"))
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Equal(t, "migrated import failed", status.Convert(err).Message(), "the RPC keeps its generic error")

	line := logs.String()
	assert.Contains(t, line, "migrated database import failed")
	assert.Contains(t, line, `"tenant_id":"tenant-1"`)
	assert.Contains(t, line, `"database":"pg_app"`)
	assert.Contains(t, line, "a statement in the dump failed")
	assert.NotContains(t, line, "tenant-pass", "the unsealed credential never reaches the log")
	assert.NotContains(t, line, "tenant_secret_value", "the dump never reaches the log")
}

func TestImportMigratedDatabaseLogsARefusalOnTheNode(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	svc := newClusterMigrationTestService(t)
	svc.clusterImportClient = func(context.Context) (*tenantcmd.Credential, error) {
		return nil, errPsqlCannotRestrict
	}
	err := svc.ImportMigratedDatabase(migratedImportStream(t, "SELECT 1;"))
	require.Error(t, err)
	assert.Contains(t, logs.String(), "migrated database import refused")
	assert.Contains(t, logs.String(), "psql cannot restrict meta-commands")
}
