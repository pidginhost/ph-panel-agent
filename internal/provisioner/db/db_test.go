package db_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
)

func TestDBProvisionerName(t *testing.T) {
	p := db.NewProvisioner(map[string]platform.Executor{})
	assert.Equal(t, "db", p.Name())
}

func TestProvisionCreatesMariaDBDatabases(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{
		"mariadb": mock,
	})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "shop_db", Engine: "mariadb", Username: "shop_user", Password: "s3cr3t"},
			{Name: "blog_db", Engine: "mariadb", Username: "blog_user", Password: "bl0g"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	history := ddlHistory(mock.History())
	assert.Len(t, history, 2)
	assert.Equal(t, "mariadb", history[0].Command)
	assert.Equal(t, "mariadb", history[1].Command)
}

func TestMariaDBExistenceProbeInputsAreValidated(t *testing.T) {
	tests := []struct {
		name string
		run  func(context.Context, *db.MariaDBEngine) error
	}{
		{
			name: "database name",
			run: func(ctx context.Context, engine *db.MariaDBEngine) error {
				_, err := engine.SyncDatabase(ctx, provisioner.DatabaseInfo{
					Name: "safe_name' OR 1=1 --", Engine: "mariadb", Username: "safe_user",
				}, nil)
				return err
			},
		},
		{
			name: "database owner",
			run: func(ctx context.Context, engine *db.MariaDBEngine) error {
				_, err := engine.SyncDatabase(ctx, provisioner.DatabaseInfo{
					Name: "safe_name", Engine: "mariadb", Username: "safe_user' OR 1=1 --",
				}, nil)
				return err
			},
		},
		{
			name: "standalone username",
			run: func(ctx context.Context, engine *db.MariaDBEngine) error {
				_, err := engine.SyncDatabaseUser(ctx, provisioner.DatabaseUserInfo{
					Username: "safe_user' OR 1=1 --", Engine: "mariadb",
				}, nil)
				return err
			},
		},
		{
			name: "grant database",
			run: func(ctx context.Context, engine *db.MariaDBEngine) error {
				_, err := engine.SyncDatabaseUser(ctx, provisioner.DatabaseUserInfo{
					Username: "safe_user", Engine: "mariadb",
					Grants: []provisioner.DatabaseGrantInfo{{
						DatabaseName: "safe_name' OR 1=1 --", Privileges: []string{"SELECT"},
					}},
				}, nil)
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("mariadb", platform.CmdResult{ExitCode: 0, Stdout: "1\n"}, nil)
			engine := db.NewMariaDBEngine(exec)

			err := tt.run(context.Background(), engine)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid SQL identifier")
			assert.Empty(t, exec.History(), "unsafe identifiers must be rejected before building an existence probe")
		})
	}
}

func TestProvisionCreatesPostgreSQLDatabases(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{
		"postgresql": mock,
	})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "analytics_user", Password: "pgpass"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	// PostgreSQL CreateDatabase syncs the role, checks database existence,
	// creates the database when absent, then reconciles owner/grants.
	history := ddlHistory(mock.History())
	require.Len(t, history, 4)
	assert.Equal(t, "runuser", history[0].Command)
	assert.Equal(t, "runuser", history[1].Command)
	assert.Equal(t, "runuser", history[2].Command)
	assert.Equal(t, "runuser", history[3].Command)
	assert.Equal(t, []string{"-u", "postgres", "--", "psql"}, history[0].Args[:4])
	assert.Contains(t, history[1].Args, "-t")
	assert.Contains(t, history[1].Args, "-A")
	assert.NotContains(t, history[1].Args[len(history[1].Args)-1], `\gexec`)
	assert.Contains(t, history[2].Args[len(history[2].Args)-1], `CREATE DATABASE "analytics_db" OWNER "analytics_user"`)
}

func TestProvisionSkipsPostgreSQLCreateWhenDatabaseExists(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
		for _, arg := range args {
			if arg == "-t" {
				return platform.CmdResult{Stdout: "1\n"}, nil
			}
		}
		return platform.CmdResult{}, nil
	})

	p := db.NewProvisioner(map[string]platform.Executor{
		"postgresql": mock,
	})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "analytics_user", Password: "pgpass"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	history := ddlHistory(mock.History())
	require.Len(t, history, 3)
	commands := strings.Join([]string{
		strings.Join(history[0].Args, " "),
		strings.Join(history[1].Args, " "),
		strings.Join(history[2].Args, " "),
	}, "\n")
	assert.NotContains(t, commands, "CREATE DATABASE")
}

func TestProvisionMixedEngines(t *testing.T) {
	mysqlMock := platform.NewMockExecutor()
	mysqlMock.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)

	psqlMock := platform.NewMockExecutor()
	psqlMock.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{
		"mariadb":    mysqlMock,
		"postgresql": psqlMock,
	})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "maria_db", Engine: "mariadb", Username: "maria_user", Password: "pass1"},
			{Name: "pg_db", Engine: "postgresql", Username: "app_pg_user", Password: "pass2"},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	assert.Len(t, ddlHistory(mysqlMock.History()), 1, "mariadb mock should have received 1 call")
	// PostgreSQL sync issues 4 psql calls (role sync + exists check + create + owner/grants).
	assert.Len(t, ddlHistory(psqlMock.History()), 4, "postgresql mock should have received 4 calls")
}

func TestProvisionUnsupportedEngine(t *testing.T) {
	p := db.NewProvisioner(map[string]platform.Executor{})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "local_db", Engine: "sqlite", Username: "user", Password: "pass"},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported database engine")
	assert.Contains(t, err.Error(), "sqlite")
}

func TestDeprovisionDropsDatabases(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{
		"mariadb": mock,
	})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "old_db", Engine: "mariadb", Username: "old_user", Password: ""},
		},
	}

	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.Contains(t, result.Messages, "database dropped: old_db")

	history := ddlHistory(mock.History())
	require.Len(t, history, 1)
	assert.Equal(t, "mariadb", history[0].Command)
	assert.Contains(t, history[0].Stdin, "DROP USER IF EXISTS 'old_user'@'localhost'")
}

func TestDeprovisionDropsPostgreSQLDatabaseOutsideTransaction(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{
		"postgresql": mock,
	})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "old_pg", Engine: "postgresql", Username: "old_owner"},
		},
	}

	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	history := ddlHistory(mock.History())
	require.Len(t, history, 2)
	assert.Contains(t, history[0].Args[len(history[0].Args)-1], `DROP DATABASE IF EXISTS "old_pg"`)
	assert.Contains(t, history[1].Args[len(history[1].Args)-1], `DROP ROLE IF EXISTS "old_owner"`)
}

func TestProvisionUpdatesMariaDBPasswordAndRevokesOldUser(t *testing.T) {
	// The old owner holds a grant from before names were escaped and one
	// from after; both must go.
	mock := grantRowsMock(map[string][]string{"old_user": {"shop_db", `shop\_db`}})

	p := db.NewProvisioner(map[string]platform.Executor{
		"mariadb": mock,
	})

	tenant := &provisioner.TenantInfo{
		PreviousDatabases: []provisioner.DatabaseInfo{
			{Name: "shop_db", Engine: "mariadb", Username: "old_user"},
		},
		Databases: []provisioner.DatabaseInfo{
			{Name: "shop_db", Engine: "mariadb", Username: "new_user", Password: "rotated"},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	history := ddlHistory(mock.History())
	require.Len(t, history, 1)
	sql := history[0].Stdin
	assert.Contains(t, sql, "ALTER USER 'new_user'@'localhost' IDENTIFIED BY 'rotated'")
	// MariaDB has no database-level "ALL PRIVILEGES, GRANT OPTION" form.
	assert.Contains(t, sql, "REVOKE ALL PRIVILEGES ON `shop_db`.* FROM 'old_user'@'localhost';")
	assert.Contains(t, sql, "REVOKE ALL PRIVILEGES ON `shop\\_db`.* FROM 'old_user'@'localhost';")
	assert.NotContains(t, sql, "GRANT OPTION ON")
}

func TestProvisionRejectsDatabaseEngineChange(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("postgresql", platform.CmdResult{ExitCode: 0}, nil)
	mock.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{
		"mariadb": mock,
	})

	tenant := &provisioner.TenantInfo{
		PreviousDatabases: []provisioner.DatabaseInfo{
			{Name: "app_db", Engine: "postgresql", Username: "app_user"},
		},
		Databases: []provisioner.DatabaseInfo{
			{Name: "app_db", Engine: "mariadb", Username: "app_user", Password: "secret"},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "engine change")
}

func TestProvisionUpdatesPostgreSQLPasswordAndRevokesOldUser(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{
		"postgresql": mock,
	})

	tenant := &provisioner.TenantInfo{
		PreviousDatabases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "old_role"},
		},
		Databases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "new_role", Password: "pgpass"},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	history := ddlHistory(mock.History())
	require.Len(t, history, 4)
	assert.True(t, strings.Contains(history[0].Stdin, "ALTER ROLE \"new_role\" WITH LOGIN PASSWORD"))
	assert.True(t, strings.Contains(history[3].Args[len(history[3].Args)-1], "ALTER DATABASE \"analytics_db\" OWNER TO \"new_role\""))
	assert.True(t, strings.Contains(history[3].Args[len(history[3].Args)-1], "REVOKE ALL PRIVILEGES ON DATABASE \"analytics_db\" FROM \"old_role\""))
}

func TestPostgreSQLLiteralPasswordModePreservesDigestLikePassword(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)

	engine := db.NewPostgreSQLEngine(mock).WithLiteralPasswords()
	_, err := engine.SyncDatabase(context.Background(), provisioner.DatabaseInfo{
		Name:     "analytics_db",
		Engine:   "postgresql",
		Username: "analytics_user",
		Password: "sha256:literal-secret",
	}, nil)
	require.NoError(t, err)

	history := ddlHistory(mock.History())
	require.Len(t, history, 4)
	assert.Contains(t, history[0].Stdin, "LOGIN PASSWORD $$sha256:literal-secret$$")
}

func TestProvisionSyncsMariaDBDatabaseUsersAndGrants(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": mock})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "shop_db", Engine: "mariadb", Username: "owner", Password: "ownerpass"},
		},
		DatabaseUsers: []provisioner.DatabaseUserInfo{
			{
				Username: "report_user",
				Engine:   "mariadb",
				Password: "secret",
				Grants: []provisioner.DatabaseGrantInfo{
					{DatabaseName: "shop_db", Privileges: []string{"select", "update"}},
				},
			},
		},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	history := ddlHistory(mock.History())
	require.Len(t, history, 2)
	sql := history[1].Stdin
	assert.Contains(t, sql, "CREATE USER IF NOT EXISTS 'report_user'@'localhost' IDENTIFIED BY 'secret'")
	assert.Contains(t, sql, "REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'report_user'@'localhost'")
	assert.Contains(t, sql, "GRANT SELECT, UPDATE ON `shop\\_db`.* TO 'report_user'@'localhost'")
}

func TestProvisionDropsRemovedDatabaseUserBeforeDatabase(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": mock})

	tenant := &provisioner.TenantInfo{
		RemovedDatabaseUsers: []provisioner.DatabaseUserInfo{{Username: "old_user", Engine: "mariadb"}},
		RemovedDatabases:     []provisioner.DatabaseInfo{{Name: "old_db", Engine: "mariadb", Username: "owner"}},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	history := ddlHistory(mock.History())
	require.Len(t, history, 2)
	assert.Contains(t, history[0].Stdin, "DROP USER IF EXISTS 'old_user'@'localhost'")
	assert.Contains(t, history[1].Stdin, "DROP DATABASE IF EXISTS `old_db`")
}

// A suspended tenant's database deletes reach db only as a suspend pass.
// They must drop like Provision's, or a removed user keeps its password and
// grants and a released name can never be created again. Live objects stay
// as suspension left them.
func TestSuspendDropsRemovedDatabaseObjectsOnly(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": mock})

	tenant := &provisioner.TenantInfo{
		Databases:            []provisioner.DatabaseInfo{{Name: "kept_db", Engine: "mariadb", Username: "kept_user", Password: "fake-pw"}},
		DatabaseUsers:        []provisioner.DatabaseUserInfo{{Username: "kept_ro", Engine: "mariadb", Password: "fake-pw"}},
		RemovedDatabaseUsers: []provisioner.DatabaseUserInfo{{Username: "old_user", Engine: "mariadb"}},
		RemovedDatabases:     []provisioner.DatabaseInfo{{Name: "old_db", Engine: "mariadb", Username: "owner"}},
	}

	result, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	history := ddlHistory(mock.History())
	require.Len(t, history, 2)
	assert.Contains(t, history[0].Stdin, "DROP USER IF EXISTS 'old_user'@'localhost'")
	assert.Contains(t, history[1].Stdin, "DROP DATABASE IF EXISTS `old_db`")
	assert.Len(t, mock.History(), 2, "suspend must not probe or change the tenant's live objects")
}

// pgRecoveryMock returns a mock executor whose pg_is_in_recovery() probe
// answers `recoveryReply` (e.g. "t\n" for a replica, "f\n" for a primary)
// and returns empty stdout for every other psql command so the
// database-exists check reports "absent".
func pgRecoveryMock(recoveryReply string) *platform.MockExecutor {
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
		for _, a := range args {
			if strings.Contains(a, "pg_is_in_recovery") {
				return platform.CmdResult{Stdout: recoveryReply}, nil
			}
		}
		return platform.CmdResult{}, nil
	})
	return mock
}

func TestPostgreSQLLeaderGuardSkipsDDLOnReplica(t *testing.T) {
	mock := pgRecoveryMock("t\n")
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock}, db.WithPostgreSQLLeaderGuard())

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "analytics_user", Password: "pgpass"},
		},
	}
	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed, "replica must not count DDL as changed")

	history := ddlHistory(mock.History())
	require.Len(t, history, 1, "replica should run only the leadership probe, no DDL")
	assert.Contains(t, history[0].Args[len(history[0].Args)-1], "pg_is_in_recovery")
	for _, h := range history {
		last := h.Args[len(h.Args)-1]
		assert.NotContains(t, last, "CREATE DATABASE")
		assert.NotContains(t, last, "CREATE ROLE")
		assert.NotContains(t, last, "ALTER")
	}
}

func TestPostgreSQLLeaderGuardSkipsUserProbeOnReplica(t *testing.T) {
	mock := pgRecoveryMock("t\n")
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock}, db.WithPostgreSQLLeaderGuard())

	result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		DatabaseUsers: []provisioner.DatabaseUserInfo{{
			Username: "analytics_reader", Engine: "postgresql",
			Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "analytics_db", Privileges: []string{"SELECT"}}},
		}},
	})
	require.NoError(t, err)
	assert.Zero(t, result.Changed)

	history := mock.History()
	require.Len(t, history, 1, "replica must run only the leadership probe")
	sql := history[0].Args[len(history[0].Args)-1]
	assert.Contains(t, sql, "pg_is_in_recovery")
	assert.NotContains(t, sql, "pg_roles")
}

func TestPostgreSQLLeaderGuardRunsDDLOnPrimary(t *testing.T) {
	mock := pgRecoveryMock("f\n")
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock}, db.WithPostgreSQLLeaderGuard())

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "analytics_user", Password: "pgpass"},
		},
	}
	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	history := ddlHistory(mock.History())
	// probe + role sync + exists check + create + owner/grants = 5
	require.Len(t, history, 5)
	assert.Contains(t, history[0].Args[len(history[0].Args)-1], "pg_is_in_recovery")
	assert.Contains(t, history[3].Args[len(history[3].Args)-1], `CREATE DATABASE "analytics_db"`)
}

func TestPostgreSQLLeaderGuardSkipsDropOnReplica(t *testing.T) {
	mock := pgRecoveryMock("t\n")
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock}, db.WithPostgreSQLLeaderGuard())

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "old_pg", Engine: "postgresql", Username: "old_owner"},
		},
	}
	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed)

	history := ddlHistory(mock.History())
	require.Len(t, history, 1, "replica should not issue DROP")
	for _, h := range history {
		last := h.Args[len(h.Args)-1]
		assert.NotContains(t, last, "DROP DATABASE")
		assert.NotContains(t, last, "DROP ROLE")
	}
}

func TestPostgreSQLLeaderGuardProbeErrorFailsLoud(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("runuser", func(args []string) (platform.CmdResult, error) {
		for _, a := range args {
			if strings.Contains(a, "pg_is_in_recovery") {
				return platform.CmdResult{ExitCode: 1, Stderr: "could not connect"}, nil
			}
		}
		return platform.CmdResult{}, nil
	})
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock}, db.WithPostgreSQLLeaderGuard())

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "analytics_user", Password: "pgpass"},
		},
	}
	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err, "probe failure must surface so the sync is retried, not silently skipped")
}

func TestPostgreSQLLeaderGuardRejectsMalformedProbeOutput(t *testing.T) {
	mock := pgRecoveryMock("\n")
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock}, db.WithPostgreSQLLeaderGuard())

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "analytics_user", Password: "pgpass"},
		},
	}
	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err, "unexpected probe output must fail closed before DDL")
	assert.Contains(t, err.Error(), "unexpected output")

	history := ddlHistory(mock.History())
	require.Len(t, history, 1)
	assert.Contains(t, history[0].Args[len(history[0].Args)-1], "pg_is_in_recovery")
}

func TestPostgreSQLLeaderGuardValidatesInputsBeforeReplicaSkip(t *testing.T) {
	for _, tt := range []struct {
		name   string
		tenant *provisioner.TenantInfo
		run    func(context.Context, *db.Provisioner, *provisioner.TenantInfo) (*provisioner.Result, error)
	}{
		{
			name: "sync database",
			tenant: &provisioner.TenantInfo{
				Databases: []provisioner.DatabaseInfo{
					{Name: "bad-name", Engine: "postgresql", Username: "analytics_user", Password: "pgpass"},
				},
			},
			run: func(ctx context.Context, p *db.Provisioner, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
				return p.Provision(ctx, tenant)
			},
		},
		{
			name: "drop removed database",
			tenant: &provisioner.TenantInfo{
				RemovedDatabases: []provisioner.DatabaseInfo{
					{Name: "bad-name", Engine: "postgresql", Username: "analytics_user"},
				},
			},
			run: func(ctx context.Context, p *db.Provisioner, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
				return p.Provision(ctx, tenant)
			},
		},
		{
			name: "sync database user",
			tenant: &provisioner.TenantInfo{
				DatabaseUsers: []provisioner.DatabaseUserInfo{
					{
						Username: "analytics_user",
						Engine:   "postgresql",
						Password: "pgpass",
						Grants: []provisioner.DatabaseGrantInfo{
							{DatabaseName: "bad-name", Privileges: []string{"SELECT"}},
						},
					},
				},
			},
			run: func(ctx context.Context, p *db.Provisioner, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
				return p.Provision(ctx, tenant)
			},
		},
		{
			name: "drop database user",
			tenant: &provisioner.TenantInfo{
				DatabaseUsers: []provisioner.DatabaseUserInfo{
					{Username: "bad-name", Engine: "postgresql"},
				},
			},
			run: func(ctx context.Context, p *db.Provisioner, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
				return p.Deprovision(ctx, tenant)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mock := pgRecoveryMock("t\n")
			p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock}, db.WithPostgreSQLLeaderGuard())

			_, err := tt.run(context.Background(), p, tt.tenant)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid SQL identifier")
			assert.Empty(t, mock.History(), "invalid input must be rejected before running the leader probe")
		})
	}
}

func TestPostgreSQLLeaderGuardOffByDefaultRunsDDL(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock})

	tenant := &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{
			{Name: "analytics_db", Engine: "postgresql", Username: "analytics_user", Password: "pgpass"},
		},
	}
	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	history := ddlHistory(mock.History())
	require.Len(t, history, 4, "guard off: no leadership probe, original 4-call sequence")
	for _, h := range history {
		assert.NotContains(t, h.Args[len(h.Args)-1], "pg_is_in_recovery")
	}
}

func TestProvisionSyncsPostgreSQLDatabaseUsersAndGrants(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)

	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock})

	tenant := &provisioner.TenantInfo{
		DatabaseUsers: []provisioner.DatabaseUserInfo{
			{
				Username: "report_role",
				Engine:   "postgresql",
				Password: "secret",
				Grants: []provisioner.DatabaseGrantInfo{
					{DatabaseName: "analytics_db", Privileges: []string{"select", "insert"}},
				},
			},
		},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	history := ddlHistory(mock.History())
	require.GreaterOrEqual(t, len(history), 4)
	assert.Contains(t, history[0].Stdin, "CREATE ROLE \"report_role\" LOGIN PASSWORD")
	assert.Contains(t, history[1].Args[len(history[1].Args)-1], "REVOKE ALL PRIVILEGES ON DATABASE \"analytics_db\" FROM \"report_role\"")
	assert.Equal(t, "-d", history[2].Args[4])
	assert.Equal(t, "analytics_db", history[2].Args[5])
	assert.Contains(t, history[len(history)-1].Args[len(history[len(history)-1].Args)-1], "GRANT INSERT, SELECT ON ALL TABLES IN SCHEMA public TO \"report_role\"")
}

// ddlHistory drops the engines' read-only existence probes. The engines
// ask whether a schema, role or user is already there so the provisioner
// can tell a real change from an idempotent re-apply; the assertions in
// this file are about the DDL that follows, not those probes.
func ddlHistory(history []platform.CmdRecord) []platform.CmdRecord {
	out := make([]platform.CmdRecord, 0, len(history))
	for _, rec := range history {
		if isExistenceProbe(rec) {
			continue
		}
		out = append(out, rec)
	}
	return out
}

func isExistenceProbe(rec platform.CmdRecord) bool {
	if len(rec.Args) == 0 {
		return false
	}
	last := rec.Args[len(rec.Args)-1]
	switch rec.Command {
	case "mariadb":
		return slices.Contains(rec.Args, "-N") && slices.Contains(rec.Args, "-B")
	case "runuser":
		return strings.HasPrefix(last, "SELECT 1 FROM pg_roles WHERE rolname=")
	}
	return false
}

// Every local user can read another process's argv through /proc, and the
// reconciler re-applies database passwords on every pass. Password-bearing
// SQL must reach the client on standard input only, and a failure must not
// echo the statement back into the error.
func TestDatabasePasswordsReachTheClientOnStdinOnly(t *testing.T) {
	const secret = "fake-stdin-only-pw"
	for _, tc := range []struct {
		name, engine, command string
		tenant                *provisioner.TenantInfo
	}{
		{"mariadb database", "mariadb", "mariadb", &provisioner.TenantInfo{
			Databases: []provisioner.DatabaseInfo{{Name: "shop_db", Engine: "mariadb", Username: "shop_user", Password: secret}},
		}},
		{"mariadb user", "mariadb", "mariadb", &provisioner.TenantInfo{
			DatabaseUsers: []provisioner.DatabaseUserInfo{{Username: "shop_ro", Engine: "mariadb", Password: secret,
				Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "shop_db", Privileges: []string{"SELECT"}}}}},
		}},
		{"postgresql database", "postgresql", "runuser", &provisioner.TenantInfo{
			Databases: []provisioner.DatabaseInfo{{Name: "shop_db", Engine: "postgresql", Username: "shop_user", Password: secret}},
		}},
		{"postgresql user", "postgresql", "runuser", &provisioner.TenantInfo{
			DatabaseUsers: []provisioner.DatabaseUserInfo{{Username: "shop_ro", Engine: "postgresql", Password: secret,
				Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "shop_db", Privileges: []string{"SELECT"}}}}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := platform.NewMockExecutor()
			mock.Register(tc.command, platform.CmdResult{}, nil)
			p := db.NewProvisioner(map[string]platform.Executor{tc.engine: mock})

			_, err := p.Provision(context.Background(), tc.tenant)
			require.NoError(t, err)

			onStdin := 0
			for _, rec := range mock.History() {
				for _, arg := range rec.Args {
					assert.NotContains(t, arg, secret, "a password on argv is readable through /proc")
				}
				if strings.Contains(rec.Stdin, secret) {
					onStdin++
				}
			}
			assert.Positive(t, onStdin, "the password must still reach the server")

			mock = platform.NewMockExecutor()
			mock.Register(tc.command, platform.CmdResult{}, nil)
			mock.RegisterInputFunc(tc.command, func(string, []string) (platform.CmdResult, error) {
				// MariaDB 11 echoes the failing statement; older psql
				// releases quote it in a LINE context.
				return platform.CmdResult{ExitCode: 1, Stderr: "--------------\nALTER USER 'shop_user'@'localhost' IDENTIFIED BY '" + secret + "'\n--------------\n\n" +
					"ERROR 1064 (42000) at line 1: near 'IDENTIFIED BY '" + secret + "''\n" +
					"psql:<stdin>:1: ERROR:  42601\nLINE 1: ... PASSWORD $$" + secret + "$$\n"}, nil
			})
			p = db.NewProvisioner(map[string]platform.Executor{tc.engine: mock})
			_, err = p.Provision(context.Background(), tc.tenant)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), secret, "client diagnostics can quote the statement")
			assert.Regexp(t, `exit 1: (ERROR 1064 \(42000\)|SQLSTATE 42601)$`, err.Error(), "the error code still reaches the operator")
		})
	}
}

// grantRowsMock is a MariaDB whose schemas and users exist and whose
// mysql.db holds the given grant rows per user. DDL arrives on stdin.
func grantRowsMock(rows map[string][]string) *platform.MockExecutor {
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("mariadb", func(args []string) (platform.CmdResult, error) {
		if len(args) == 0 {
			return platform.CmdResult{}, nil
		}
		sql := args[len(args)-1]
		if !strings.Contains(sql, "FROM mysql.db") {
			return platform.CmdResult{Stdout: "1\n"}, nil
		}
		for user, dbs := range rows {
			if strings.Contains(sql, "User = '"+user+"'") {
				return platform.CmdResult{Stdout: strings.Join(dbs, "\n") + "\n"}, nil
			}
		}
		return platform.CmdResult{}, nil
	})
	return mock
}

// MariaDB reads _ and % in a database-level grant as wildcards, even inside
// backticks: a grant on `john__wp` also opened another tenant's `john2_wp`.
func TestMariaDBGrantsMatchOnlyTheirOwnDatabase(t *testing.T) {
	mock := grantRowsMock(nil)
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": mock})

	_, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		Databases: []provisioner.DatabaseInfo{{Name: "john__wp", Engine: "mariadb", Username: "john_u", Password: "fake-pw"}},
		DatabaseUsers: []provisioner.DatabaseUserInfo{{Username: "john_ro", Engine: "mariadb", Password: "fake-pw",
			Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "john__wp", Privileges: []string{"SELECT"}}}}},
	})
	require.NoError(t, err)

	history := ddlHistory(mock.History())
	require.Len(t, history, 2)
	assert.Contains(t, history[0].Stdin, "GRANT ALL PRIVILEGES ON `john\\_\\_wp`.* TO 'john_u'@'localhost';")
	assert.Contains(t, history[1].Stdin, "GRANT SELECT ON `john\\_\\_wp`.* TO 'john_ro'@'localhost';")
	for _, rec := range history {
		assert.NotContains(t, rec.Stdin, "GRANT ALL PRIVILEGES ON `john__wp`")
		assert.NotContains(t, rec.Stdin, "GRANT SELECT ON `john__wp`")
	}
}

// Nodes provisioned before grants were escaped still hold the wildcard
// pattern. Every reconcile pass replaces it, and a converged node is quiet.
func TestMariaDBReconcileReplacesWildcardGrant(t *testing.T) {
	rows := map[string][]string{"john_u": {"john__wp"}}
	mock := grantRowsMock(rows)
	engine := db.NewMariaDBEngine(mock)
	info := provisioner.DatabaseInfo{Name: "john__wp", Engine: "mariadb", Username: "john_u", Password: "fake-pw"}

	changed, err := engine.SyncDatabase(context.Background(), info, &info)
	require.NoError(t, err)
	assert.True(t, changed, "replacing the wildcard grant is drift the pass corrected")
	history := ddlHistory(mock.History())
	require.Len(t, history, 1)
	sql := history[0].Stdin
	grant := strings.Index(sql, "GRANT ALL PRIVILEGES ON `john\\_\\_wp`.* TO 'john_u'@'localhost';")
	revoke := strings.Index(sql, "REVOKE ALL PRIVILEGES ON `john__wp`.* FROM 'john_u'@'localhost';")
	require.GreaterOrEqual(t, grant, 0, sql)
	assert.Greater(t, revoke, grant, "the escaped grant lands first, so the owner never loses access")

	delete(rows, "john_u")
	before := len(mock.History())
	changed, err = engine.SyncDatabase(context.Background(), info, &info)
	require.NoError(t, err)
	assert.False(t, changed, "a converged node reports no drift")
	history = ddlHistory(mock.History()[before:])
	require.Len(t, history, 1)
	assert.NotContains(t, history[0].Stdin, "REVOKE")
}

// performance_schema exposes every session's statement text, so tenant
// logins get no grant there, and reconcile removes the one older agents gave.
func TestMariaDBTenantLoginsLoseStatementStatistics(t *testing.T) {
	rows := map[string][]string{"shop_user": {"performance_schema"}}
	mock := grantRowsMock(rows)
	engine := db.NewMariaDBEngine(mock)
	info := provisioner.DatabaseInfo{Name: "shop", Engine: "mariadb", Username: "shop_user", Password: "fake-pw"}

	changed, err := engine.SyncDatabase(context.Background(), info, &info)
	require.NoError(t, err)
	assert.True(t, changed, "removing the grant is drift the pass corrected")
	history := ddlHistory(mock.History())
	require.Len(t, history, 1)
	sql := history[0].Stdin
	assert.NotContains(t, sql, "GRANT SELECT ON performance_schema")
	// Root may not revoke ALL there (ERROR 1044), only what it granted.
	assert.Contains(t, sql, "REVOKE SELECT ON `performance_schema`.* FROM 'shop_user'@'localhost';")

	delete(rows, "shop_user")
	before := len(mock.History())
	changed, err = engine.SyncDatabase(context.Background(), info, &info)
	require.NoError(t, err)
	assert.False(t, changed)
	history = ddlHistory(mock.History()[before:])
	require.Len(t, history, 1)
	assert.NotContains(t, history[0].Stdin, "performance_schema")

	// A login that stops owning the database loses it too.
	rows["old_user"] = []string{"performance_schema"}
	before = len(mock.History())
	previous := info
	previous.Username = "old_user"
	_, err = engine.SyncDatabase(context.Background(), info, &previous)
	require.NoError(t, err)
	history = ddlHistory(mock.History()[before:])
	require.Len(t, history, 1)
	assert.Contains(t, history[0].Stdin, "REVOKE SELECT ON `performance_schema`.* FROM 'old_user'@'localhost';")
}

// PostgreSQL lets PUBLIC connect to and make temporary tables in a new
// database. A tenant database keeps those rights for its own logins only,
// on creation and on every pass, so older databases lose them too.
func TestPostgreSQLDatabasesRefusePublicConnections(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)
	engine := db.NewPostgreSQLEngine(mock)
	info := provisioner.DatabaseInfo{Name: "shop", Engine: "postgresql", Username: "shop_role", Password: "fake-pw"}

	for _, previous := range []*provisioner.DatabaseInfo{nil, &info} {
		before := len(mock.History())
		_, err := engine.SyncDatabase(context.Background(), info, previous)
		require.NoError(t, err)
		history := ddlHistory(mock.History()[before:])
		last := history[len(history)-1].Args
		assert.Contains(t, last[len(last)-1], `REVOKE ALL ON DATABASE "shop" FROM PUBLIC;`)
	}
}

// A bare CREATE USER makes a login every local account can use.
func TestMariaDBLoginWithoutAPasswordIsUnusable(t *testing.T) {
	for _, password := range []string{"", "sha256:chosen-by-the-tenant"} {
		mock := platform.NewMockExecutor()
		mock.Register("mariadb", platform.CmdResult{}, nil)
		p := db.NewProvisioner(map[string]platform.Executor{"mariadb": mock})
		_, err := p.Provision(t.Context(), &provisioner.TenantInfo{
			Databases:     []provisioner.DatabaseInfo{{Name: "app_db", Engine: "mariadb", Username: "app_u", Password: password}},
			DatabaseUsers: []provisioner.DatabaseUserInfo{{Username: "app_ro", Engine: "mariadb", Password: password}},
		})
		require.NoError(t, err)
		history := ddlHistory(mock.History())
		require.Len(t, history, 2)
		for i, user := range []string{"app_u", "app_ro"} {
			assert.Contains(t, history[i].Stdin, "CREATE USER IF NOT EXISTS '"+user+"'@'localhost' IDENTIFIED VIA mysql_native_password USING 'invalid';")
		}
	}
}
