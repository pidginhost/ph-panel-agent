package db_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
)

// A removal is retried on every pass until it works, so one that keeps
// failing must not keep the tenant's other objects from converging.
func TestFailedDropDoesNotBlockOtherObjects(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("mariadb", platform.CmdResult{}, nil)
	mock.RegisterInputFunc("mariadb", func(stdin string, _ []string) (platform.CmdResult, error) {
		if strings.Contains(stdin, "DROP DATABASE IF EXISTS `stuck_db`") || strings.Contains(stdin, "DROP USER IF EXISTS 'stuck_ro'") {
			return platform.CmdResult{ExitCode: 1, Stderr: "ERROR 1010 (HY000) at line 1: Error dropping database"}, nil
		}
		return platform.CmdResult{}, nil
	})
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": mock})
	databases := []provisioner.DatabaseInfo{{Name: "stuck_db", Engine: "mariadb", Username: "stuck_u"}, {Name: "gone_db", Engine: "mariadb", Username: "gone_u"}}
	users := []provisioner.DatabaseUserInfo{{Username: "stuck_ro", Engine: "mariadb"}, {Username: "gone_ro", Engine: "mariadb"}}
	seen := 0
	sent := func() string {
		var all []string
		for _, rec := range mock.History()[seen:] {
			all = append(all, rec.Stdin)
		}
		return strings.Join(all, "\n")
	}

	_, err := p.Provision(t.Context(), &provisioner.TenantInfo{
		RemovedDatabases: databases, RemovedDatabaseUsers: users,
		Databases: []provisioner.DatabaseInfo{{Name: "live_db", Engine: "mariadb", Username: "live_u", Password: "fake-pw"}},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "stuck_db")
	assert.Contains(t, err.Error(), "stuck_ro")
	assert.Contains(t, sent(), "DROP DATABASE IF EXISTS `gone_db`")
	assert.Contains(t, sent(), "DROP USER IF EXISTS 'gone_ro'")
	assert.Contains(t, sent(), "CREATE DATABASE IF NOT EXISTS `live_db`")

	seen = len(mock.History())
	_, err = p.Deprovision(t.Context(), &provisioner.TenantInfo{Databases: databases, DatabaseUsers: users})
	require.Error(t, err)
	assert.Contains(t, sent(), "DROP DATABASE IF EXISTS `gone_db`", "account deletion drops what it can")
}

// One login can own several databases of an account, and a removed login can
// come back as an owner. It goes only when nothing kept needs it.
func TestDropKeepsLoginsStillInUse(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("mariadb", platform.CmdResult{}, nil)
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": mock, "mysql": mock})
	_, err := p.Suspend(t.Context(), &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{{Name: "kept_db", Engine: "mariadb", Username: "shared_u"}},
		RemovedDatabases: []provisioner.DatabaseInfo{
			{Name: "old_a", Engine: "mysql", Username: "shared_u"},
			{Name: "old_b", Engine: "mariadb", Username: "last_u"},
			{Name: "old_c", Engine: "mariadb", Username: "last_u"},
		},
		RemovedDatabaseUsers: []provisioner.DatabaseUserInfo{{Username: "shared_u", Engine: "mariadb"}},
	})
	require.NoError(t, err)

	history := mock.History()
	require.Len(t, history, 3, "one statement batch per database, none for the login in use")
	assert.NotContains(t, history[0].Stdin, "DROP USER")
	assert.Contains(t, history[0].Stdin, `DELETE FROM mysql.db WHERE Host = 'localhost' AND Db IN ('old\\_a', 'old_a');`,
		"MariaDB keeps grants on a dropped database, and the name can be used again")
	assert.NotContains(t, history[1].Stdin, "DROP USER")
	assert.Contains(t, history[2].Stdin, "DROP USER IF EXISTS 'last_u'@'localhost'")
}

// onMaintenanceDB runs query outside the fixture's own database.
func (f defaultPrivilegesFixture) onMaintenanceDB(t *testing.T, query string) string {
	t.Helper()
	res, err := postgresTestExecutor{env: f.env}.Run(f.ctx, "runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-tA", "-c", query)
	require.NoError(t, err)
	require.Zero(t, res.ExitCode, res.Stderr)
	return strings.TrimSpace(res.Stdout)
}

// The owner of a database may set options on it that would lock out the
// superuser's own work there.
func TestPostgresOwnerCannotBlockTheAgentWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	info := provisioner.DatabaseInfo{Name: f.database, Engine: "postgresql", Username: f.owner}
	hostile := "SET ROLE " + f.owner + "; " +
		"ALTER DATABASE " + f.database + " SET default_transaction_read_only = on; " +
		"ALTER DATABASE " + f.database + " SET role = '" + f.reader + "'; " +
		"ALTER DATABASE " + f.database + " SET timezone = 'Europe/Bucharest'; " +
		"ALTER DATABASE " + f.database + " WITH ALLOW_CONNECTIONS false IS_TEMPLATE true;"
	user := f.user([]string{"SELECT"})
	_, err := f.engine.SyncDatabaseUser(f.ctx, user, nil)
	require.NoError(t, err)

	f.onMaintenanceDB(t, hostile)
	_, err = f.engine.SyncDatabase(f.ctx, info, &info)
	require.NoError(t, err)
	_, err = f.engine.SyncDatabaseUser(f.ctx, user, &user)
	require.NoError(t, err, "grants still apply")
	assert.Contains(t, f.onMaintenanceDB(t, "SELECT setconfig FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase WHERE datname = '"+f.database+"';"),
		"Europe/Bucharest", "the tenant's own settings stay")
	require.NoError(t, f.engine.DropDatabaseUser(f.ctx, user))

	f.onMaintenanceDB(t, hostile)
	require.NoError(t, f.engine.DropDatabase(f.ctx, info))
	assert.Empty(t, f.onMaintenanceDB(t, "SELECT datname FROM pg_database WHERE datname = '"+f.database+"';"))
	assert.Empty(t, f.onMaintenanceDB(t, "SELECT rolname FROM pg_roles WHERE rolname = '"+f.owner+"';"))
	require.NoError(t, f.engine.DropDatabase(f.ctx, info), "a repeated drop is a no-op")
}

func TestPostgresDropDatabaseWithOpenConnectionWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	go func() {
		_, _ = postgresTestExecutor{env: f.env}.Run(f.ctx, "runuser", "-u", "postgres", "--", "psql", "-d", f.database, "-c", "SELECT pg_sleep(120);")
	}()
	require.Eventually(t, func() bool {
		return f.onMaintenanceDB(t, "SELECT count(*) FROM pg_stat_activity WHERE datname = '"+f.database+"' AND query LIKE '%pg_sleep%';") == "1"
	}, 20*time.Second, 100*time.Millisecond)
	require.NoError(t, f.engine.DropDatabase(f.ctx, provisioner.DatabaseInfo{Name: f.database, Engine: "postgresql", Username: f.owner}))
}

// Deleting a database also deletes its grants from the users that stay.
func TestPostgresRemovedDatabasesWithLiveServer(t *testing.T) {
	f := newDefaultPrivilegesFixture(t)
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": postgresTestExecutor{env: f.env}})
	kept := provisioner.DatabaseInfo{Name: f.database, Engine: "postgresql", Username: f.owner, Password: "fake-pw"}
	gone := provisioner.DatabaseInfo{Name: f.database + "_b", Engine: "postgresql", Username: f.owner, Password: "fake-pw"}
	before := f.user([]string{"SELECT"})
	before.Grants = append(before.Grants, provisioner.DatabaseGrantInfo{DatabaseName: gone.Name, Privileges: []string{"ALL"}})
	after := f.user([]string{"SELECT"})
	_, err := p.Provision(f.ctx, &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{kept, gone}, DatabaseUsers: []provisioner.DatabaseUserInfo{before},
	})
	require.NoError(t, err)

	_, err = p.Provision(f.ctx, &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{kept}, RemovedDatabases: []provisioner.DatabaseInfo{gone},
		DatabaseUsers:         []provisioner.DatabaseUserInfo{after},
		PreviousDatabases:     []provisioner.DatabaseInfo{kept, gone},
		PreviousDatabaseUsers: []provisioner.DatabaseUserInfo{before},
	})
	require.NoError(t, err)
	assert.Empty(t, f.onMaintenanceDB(t, "SELECT datname FROM pg_database WHERE datname = '"+gone.Name+"';"))
	assert.Equal(t, f.owner, f.onMaintenanceDB(t, "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = '"+kept.Name+"';"))
}

func TestSharedOwnerSurvivesFailedDrop(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.RegisterInputFunc("mariadb", func(stdin string, _ []string) (platform.CmdResult, error) {
		if strings.Contains(stdin, "stuck_db") {
			return platform.CmdResult{ExitCode: 1}, nil
		}
		return platform.CmdResult{}, nil
	})
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": mock})
	_, err := p.Deprovision(t.Context(), &provisioner.TenantInfo{Databases: []provisioner.DatabaseInfo{
		{Name: "stuck_db", Engine: "mysql", Username: "shared_u"},
		{Name: "second_db", Engine: "mariadb", Username: "shared_u"},
	}})
	require.Error(t, err)
	require.Len(t, mock.History(), 2)
	assert.NotContains(t, mock.History()[1].Stdin, "DROP USER")
}

// A partially successful removal may already have dropped the former role
// when the database is requested again under another owner.
func TestPendingPostgresFormerOwnerAlreadyGone(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{}, nil)
	engine := db.NewPostgreSQLEngine(mock)
	old := provisioner.DatabaseInfo{Name: "shop", Engine: "postgresql", Username: "old_owner"}
	next := old
	next.Username = "new_owner"
	_, err := engine.SyncDatabase(t.Context(), next, &old)
	require.NoError(t, err)
	sql := commandInput(mock.History())
	assert.Contains(t, sql, "IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $$old_owner$$)")
	assert.Contains(t, sql, `REVOKE ALL PRIVILEGES ON DATABASE "shop" FROM "old_owner"`)
}
