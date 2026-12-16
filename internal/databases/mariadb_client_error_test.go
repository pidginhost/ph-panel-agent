package databases

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// The tenant wrote the SQL and reads the error in the database manager, as
// with PostgreSQL, so the server message stays. A statement the client
// echoes between separators is dropped.
func TestMariaDBTenantClientErrorsKeepServerMessage(t *testing.T) {
	bin, cred := databaseClientTestAccount(t)
	for _, command := range []string{"mariadb", "mariadb-dump"} {
		writeDatabaseTimeoutExecutable(t, filepath.Join(bin, command), `#!/bin/sh
cat >/dev/null
cat >&2 <<'OUT'
--------------
SELECT 'echoed-statement'
--------------

ERROR 1054 (42S22) at line 1: Unknown column 'missing_column' in 'SELECT'
OUT
exit 1
`)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	db := &agentv1.Database{Name: "app_db", Username: "alice", Password: "tenant-password", Engine: "mariadb"}
	for _, tc := range []struct {
		name string
		run  func() error
	}{
		{"execute", func() error {
			_, err := executeSQLForDatabase(context.Background(), cred, db, "SELECT missing_column FROM t")
			return err
		}},
		{"dump", func() error { _, err := dumpDatabase(context.Background(), cred, db); return err }},
		{"import", func() error {
			return importDatabaseDump(context.Background(), cred, db, []byte("SELECT missing_column FROM t;"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "ERROR 1054 (42S22) at line 1: Unknown column 'missing_column' in 'SELECT'")
			assert.NotContains(t, err.Error(), "echoed-statement")
		})
	}
}
