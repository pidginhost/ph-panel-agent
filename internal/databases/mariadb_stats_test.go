package databases

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
)

func TestMariaDBStatsRequireUnambiguousTenantSchema(t *testing.T) {
	for _, tc := range []struct{ name, schema, other string }{
		{"reserved", "Performance_Schema", "other"},
		{"oversized", strings.Repeat("x", 65), "other"},
		{"whitespace", "app_db ", "other"},
		{"invalid", "app'db", "other"},
		{"conflicting legacy owners", "app_db", "APP_DB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newDatabaseTestService(t)
			require.NoError(t, orchestrator.SaveDesiredState(svc.store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
				{Id: "one", Databases: []*agentv1.Database{{Engine: "mysql", Name: tc.schema}}},
				{Id: "two", Databases: []*agentv1.Database{{Engine: "mariadb", Name: tc.other}}},
			}}))
			svc.queryMariaDBStats = func(context.Context, string) (*agentv1.ExecuteSQLResponse, error) {
				t.Fatal("unverified schema reached privileged client")
				return nil, nil
			}
			_, err := svc.ListSlowQueries(t.Context(), &agentv1.ListSlowQueriesRequest{TenantId: "one", Database: tc.schema})
			require.Error(t, err)
		})
	}
}

func TestMariaDBStatsHoldOwnershipUntilReadFinishes(t *testing.T) {
	svc := newDatabaseTestService(t)
	svc.queryMariaDBStats = func(ctx context.Context, _ string) (*agentv1.ExecuteSQLResponse, error) {
		wait, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
		defer cancel()
		unlock, err := svc.store.TenantLocks().Lock(wait, "tenant-1")
		if err == nil {
			unlock()
		}
		assert.ErrorIs(t, err, context.DeadlineExceeded)
		return &agentv1.ExecuteSQLResponse{}, nil
	}
	_, err := svc.ListSlowQueries(t.Context(), &agentv1.ListSlowQueriesRequest{TenantId: "tenant-1", Database: "app_db"})
	require.NoError(t, err)
}

func TestMariaDBClientDiagnostics(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	t.Setenv("PATH", bin)
	for _, cmd := range []string{"mariadb", "mariadb-dump"} {
		writeDatabaseTimeoutExecutable(t, filepath.Join(bin, cmd), `#!/bin/sh
echo "private statement" >&2
echo "ERROR 1064 (42000) at line 1: private message" >&2
exit 1
`)
	}
	db := &agentv1.Database{Name: "app_db", Engine: "mysql", Username: "alice"}
	ctx := t.Context()
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"stats", func() error { _, err := queryMariaDBAsAgent(ctx, "SELECT 1"); return err }},
		{"query", func() error { _, err := executeMySQL(ctx, cred, db, "SELECT 1"); return err }},
		{"dump", func() error { _, err := dumpMySQL(ctx, cred, db); return err }},
		{"import", func() error { return importMySQLDump(ctx, cred, db, nil) }},
		{"cpanel", func() error {
			return NewService(nil).ImportCpanelDump(ctx, cred, "alice", "mysql", db.Name, db.Username, "", strings.NewReader(""))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			require.ErrorContains(t, err, "ERROR 1064 (42000)")
			assert.NotContains(t, err.Error(), "private")
		})
	}
}
