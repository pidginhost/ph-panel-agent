package db_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
)

func TestPostgresRefreshKeepsStandaloneConnect(t *testing.T) {
	for _, tc := range []struct{ privilege, want string }{
		{"SELECT", "CONNECT"}, {"CREATE", "CONNECT, CREATE"}, {"ALL", "ALL PRIVILEGES"}, {"", ""},
	} {
		t.Run(tc.privilege, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.Register("runuser", platform.CmdResult{}, nil)
			user := provisioner.DatabaseUserInfo{Username: "reader", Engine: "postgresql", Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "app_db", Privileges: []string{tc.privilege}}}}
			_, err := db.NewPostgreSQLEngine(mock).SyncDatabaseUser(t.Context(), user, &user)
			require.NoError(t, err)
			// A separate -c commits the loss of CONNECT even if a later call fails.
			var changes []string
			for _, sql := range psqlStatements(mock.History()) {
				if strings.Contains(sql, " ON DATABASE ") {
					changes = append(changes, sql)
				}
			}
			want := `REVOKE ALL PRIVILEGES ON DATABASE "app_db" FROM "reader";`
			if tc.want != "" {
				want += " GRANT " + tc.want + ` ON DATABASE "app_db" TO "reader";`
			}
			assert.Equal(t, []string{want}, changes)
		})
	}
}

func TestMariaDBProbeDiagnostics(t *testing.T) {
	for _, probe := range []string{"SCHEMATA", "mysql.user", "mysql.db"} {
		t.Run(probe, func(t *testing.T) {
			m := platform.NewMockExecutor()
			m.RegisterFunc("mariadb", func(args []string) (platform.CmdResult, error) {
				if strings.Contains(strings.Join(args, " "), probe) {
					return platform.CmdResult{ExitCode: 1, Stderr: "private statement\nERROR 1142 (42000) at line 1: private message"}, nil
				}
				return platform.CmdResult{}, nil
			})
			_, err := db.NewMariaDBEngine(m).SyncDatabase(t.Context(), provisioner.DatabaseInfo{Name: "app_db", Username: "alice"}, nil)
			require.ErrorContains(t, err, "ERROR 1142 (42000)")
			assert.NotContains(t, err.Error(), "private")
			assert.Empty(t, ddlHistory(m.History()))
		})
	}
}

func TestMariaDBGrantProbeUsesStoredPattern(t *testing.T) {
	mock := grantRowsMock(map[string][]string{"old_user": {`app\_db`}})
	info := provisioner.DatabaseInfo{Name: "app_db", Username: "new_user"}
	_, err := db.NewMariaDBEngine(mock).SyncDatabase(t.Context(), info, &provisioner.DatabaseInfo{Username: "old_user"})
	require.NoError(t, err)
	var probe []string
	for _, rec := range mock.History() {
		if strings.Contains(strings.Join(rec.Args, " "), "User = 'old_user'") {
			probe = rec.Args
		}
	}
	require.Contains(t, probe, "-r")
	assert.Contains(t, probe[len(probe)-1], `Db IN ('performance_schema', 'app_db', 'app\\_db')`)
	ddl := ddlHistory(mock.History())
	require.Len(t, ddl, 1)
	assert.Contains(t, ddl[0].Stdin, "CREATE DATABASE IF NOT EXISTS `app_db`")
	assert.Contains(t, ddl[0].Stdin, "REVOKE ALL PRIVILEGES ON `app\\_db`.*")
}

func TestStdinDDLRejectsNUL(t *testing.T) {
	for _, engine := range []string{"mariadb", "postgresql"} {
		t.Run(engine, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.Register("mariadb", platform.CmdResult{}, nil)
			mock.Register("runuser", platform.CmdResult{}, nil)
			p := db.NewProvisioner(map[string]platform.Executor{engine: mock})
			for _, tenant := range []*provisioner.TenantInfo{
				{Databases: []provisioner.DatabaseInfo{{Name: "app_db", Engine: engine, Username: "owner", Password: "a\x00b"}}},
				{DatabaseUsers: []provisioner.DatabaseUserInfo{{Engine: engine, Username: "reader", Password: "a\x00b"}}},
			} {
				_, err := p.Provision(t.Context(), tenant)
				require.Error(t, err)
				assert.Empty(t, ddlHistory(mock.History()))
			}
		})
	}
}

func TestRoleStdinRefusesConflictingBlockDelimiter(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{}, nil)
	engine := db.NewPostgreSQLEngine(mock)
	_, err := engine.SyncDatabase(t.Context(), provisioner.DatabaseInfo{Name: "app_db", Username: "owner", Password: "a$_phpanel_$b"}, nil)
	require.Error(t, err)
	assert.Empty(t, ddlHistory(mock.History()))
}
