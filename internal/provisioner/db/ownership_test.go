package db_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
)

// commandSQL joins every recorded command so a test can assert which SQL
// verbs ran at all.
func commandSQL(history []platform.CmdRecord) string {
	var b strings.Builder
	for _, rec := range history {
		b.WriteString(strings.Join(rec.Args, " "))
		b.WriteString("\n")
	}
	return b.String()
}

func TestReservedIdentifiersPerEngine(t *testing.T) {
	for _, name := range []string{"mysql", "information_schema", "performance_schema", "sys", "root", "mariadb.sys", "mysql.sys", "mysql.session", "mysql.infoschema", "MySQL", "ROOT"} {
		assert.True(t, db.IsReserved("mariadb", name), "mariadb %q", name)
		assert.True(t, db.IsReserved("mysql", name), "mysql alias %q", name)
	}
	for _, name := range []string{"postgres", "template0", "template1", "public", "replicator", "patroni", "pgbouncer", "Postgres"} {
		assert.True(t, db.IsReserved("postgresql", name), "postgresql %q", name)
	}
	// Names that mean nothing to the other engine stay usable there, so a
	// legacy MariaDB database called "postgres" keeps reconciling.
	assert.False(t, db.IsReserved("mariadb", "postgres"))
	assert.False(t, db.IsReserved("postgresql", "mysql"))
	assert.False(t, db.IsReserved("mariadb", "alice_db"))
}

func TestEnginesRefuseReservedNamesBeforeRunningAnything(t *testing.T) {
	type call func(context.Context, platform.Executor) error
	mariadb := func(fn func(context.Context, *db.MariaDBEngine) error) call {
		return func(ctx context.Context, exec platform.Executor) error { return fn(ctx, db.NewMariaDBEngine(exec)) }
	}
	postgres := func(fn func(context.Context, *db.PostgreSQLEngine) error) call {
		return func(ctx context.Context, exec platform.Executor) error { return fn(ctx, db.NewPostgreSQLEngine(exec)) }
	}
	cases := []struct {
		name string
		run  call
	}{
		{"mariadb database mysql", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			_, err := e.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: "mysql", Engine: "mariadb", Username: "alice_u", Password: "pw"}, nil)
			return err
		})},
		{"mariadb database in other case", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			_, err := e.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: "Performance_Schema", Engine: "mariadb", Username: "alice_u", Password: "pw"}, nil)
			return err
		})},
		{"mariadb owner root", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			_, err := e.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: "alice_db", Engine: "mariadb", Username: "root", Password: "pw"}, nil)
			return err
		})},
		{"mariadb owner mysql socket account", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			_, err := e.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: "alice_db", Engine: "mariadb", Username: "mysql", Password: "pw"}, nil)
			return err
		})},
		{"mariadb user root", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			_, err := e.SyncDatabaseUser(ctx, provisioner.DatabaseUserInfo{Username: "root", Engine: "mariadb", Password: "pw"}, nil)
			return err
		})},
		{"mariadb grant on mysql", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			_, err := e.SyncDatabaseUser(ctx, provisioner.DatabaseUserInfo{Username: "alice_ro", Engine: "mariadb",
				Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "mysql", Privileges: []string{"SELECT"}}}}, nil)
			return err
		})},
		{"mariadb drop mysql", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			return e.DropDatabase(ctx, provisioner.DatabaseInfo{Name: "mysql", Engine: "mariadb"})
		})},
		{"mariadb drop owner root", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			return e.DropDatabase(ctx, provisioner.DatabaseInfo{Name: "alice_db", Engine: "mariadb", Username: "root"})
		})},
		{"mariadb drop user root", mariadb(func(ctx context.Context, e *db.MariaDBEngine) error {
			return e.DropDatabaseUser(ctx, provisioner.DatabaseUserInfo{Username: "root", Engine: "mariadb"})
		})},
		{"postgresql database postgres", postgres(func(ctx context.Context, e *db.PostgreSQLEngine) error {
			_, err := e.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: "postgres", Engine: "postgresql", Username: "alice_u", Password: "pw"}, nil)
			return err
		})},
		{"postgresql database template1", postgres(func(ctx context.Context, e *db.PostgreSQLEngine) error {
			_, err := e.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: "template1", Engine: "postgresql", Username: "alice_u", Password: "pw"}, nil)
			return err
		})},
		{"postgresql owner postgres", postgres(func(ctx context.Context, e *db.PostgreSQLEngine) error {
			_, err := e.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: "alice_db", Engine: "postgresql", Username: "postgres", Password: "pw"}, nil)
			return err
		})},
		{"postgresql owner replicator", postgres(func(ctx context.Context, e *db.PostgreSQLEngine) error {
			_, err := e.SyncDatabase(ctx, provisioner.DatabaseInfo{Name: "alice_db", Engine: "postgresql", Username: "replicator", Password: "pw"}, nil)
			return err
		})},
		{"postgresql user postgres", postgres(func(ctx context.Context, e *db.PostgreSQLEngine) error {
			_, err := e.SyncDatabaseUser(ctx, provisioner.DatabaseUserInfo{Username: "postgres", Engine: "postgresql", Password: "pw"}, nil)
			return err
		})},
		{"postgresql drop postgres", postgres(func(ctx context.Context, e *db.PostgreSQLEngine) error {
			return e.DropDatabase(ctx, provisioner.DatabaseInfo{Name: "postgres", Engine: "postgresql"})
		})},
		{"postgresql drop role pgbouncer", postgres(func(ctx context.Context, e *db.PostgreSQLEngine) error {
			return e.DropDatabaseUser(ctx, provisioner.DatabaseUserInfo{Username: "pgbouncer", Engine: "postgresql"})
		})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)
			exec.Register("runuser", platform.CmdResult{ExitCode: 0}, nil)

			err := tc.run(context.Background(), exec)
			require.Error(t, err)
			assert.True(t, errors.Is(err, db.ErrReservedName), "got %v", err)
			assert.Empty(t, exec.History(), "a reserved name must be refused before any command runs")
		})
	}
}

func TestEngineKeepsLegacyNamesThatAreHarmlessOnIt(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)
	_, err := db.NewMariaDBEngine(exec).SyncDatabase(context.Background(),
		provisioner.DatabaseInfo{Name: "postgres", Engine: "mariadb", Username: "public", Password: "pw"},
		&provisioner.DatabaseInfo{Name: "postgres", Engine: "mariadb", Username: "public", Password: "pw"})
	require.NoError(t, err)
	assert.NotEmpty(t, exec.History())
}

func TestCheckUnrecordedRefusesObjectsThatAlreadyExist(t *testing.T) {
	for _, tc := range []struct {
		engine  string
		command string
		obj     db.Object
	}{
		{engine: "mariadb", command: "mariadb", obj: db.Object{Engine: "mariadb", Kind: db.KindDatabase, Name: "phpmyadmin"}},
		{engine: "mariadb", command: "mariadb", obj: db.Object{Engine: "mysql", Kind: db.KindUser, Name: "exporter"}},
		{engine: "postgresql", command: "runuser", obj: db.Object{Engine: "postgresql", Kind: db.KindDatabase, Name: "grafana"}},
		{engine: "postgresql", command: "runuser", obj: db.Object{Engine: "postgresql", Kind: db.KindUser, Name: "grafana_ro"}},
	} {
		t.Run(tc.obj.Engine+"/"+tc.obj.Kind, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register(tc.command, platform.CmdResult{ExitCode: 0, Stdout: "1\n"}, nil)
			p := db.NewProvisioner(map[string]platform.Executor{tc.engine: exec})

			err := p.CheckUnrecorded(context.Background(), []db.Object{tc.obj})
			require.Error(t, err)
			assert.True(t, errors.Is(err, db.ErrUnrecordedObject), "got %v", err)
			assert.Contains(t, err.Error(), tc.obj.Name)

			history := commandSQL(exec.History())
			for _, verb := range []string{"CREATE", "GRANT", "ALTER", "DROP", "REVOKE"} {
				assert.NotContains(t, history, verb, "only read-only probes may run")
			}
		})
	}
}

func TestCheckUnrecordedAcceptsNewObjects(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("mariadb", platform.CmdResult{ExitCode: 0}, nil)
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": exec})

	err := p.CheckUnrecorded(context.Background(), []db.Object{
		{Engine: "mariadb", Kind: db.KindDatabase, Name: "alice_blog"},
		{Engine: "mariadb", Kind: db.KindUser, Name: "alice_blog_u"},
	})
	require.NoError(t, err)
	assert.Len(t, exec.History(), 2, "one probe per object")
}

func TestCheckUnrecordedDefersToThePrimaryOnAReplica(t *testing.T) {
	mock := pgRecoveryMock("t\n")
	p := db.NewProvisioner(map[string]platform.Executor{"postgresql": mock}, db.WithPostgreSQLLeaderGuard())

	err := p.CheckUnrecorded(context.Background(), []db.Object{{Engine: "postgresql", Kind: db.KindDatabase, Name: "alice_db"}})
	require.NoError(t, err, "a replica cannot tell the primary's new objects from foreign ones")
	for _, rec := range mock.History() {
		last := rec.Args[len(rec.Args)-1]
		assert.Contains(t, last, "pg_is_in_recovery", "a replica runs only the leadership probe")
	}
}

func TestCheckUnrecordedRejectsUnknownEngine(t *testing.T) {
	p := db.NewProvisioner(map[string]platform.Executor{"mariadb": platform.NewMockExecutor()})
	err := p.CheckUnrecorded(context.Background(), []db.Object{{Engine: "oracle", Kind: db.KindDatabase, Name: "x"}})
	require.Error(t, err)
}

func tenantWith(id string, dbs []provisioner.DatabaseInfo, users []provisioner.DatabaseUserInfo) *provisioner.TenantInfo {
	return &provisioner.TenantInfo{ID: id, Databases: dbs, DatabaseUsers: users}
}

func TestCheckTenantChange(t *testing.T) {
	alice := tenantWith("t-alice",
		[]provisioner.DatabaseInfo{{Name: "shop", Engine: "mariadb", Username: "shop_owner"}},
		[]provisioner.DatabaseUserInfo{{Username: "shop_reader", Engine: "mariadb"}})
	bobBefore := tenantWith("t-bob", []provisioner.DatabaseInfo{{Name: "bob_db", Engine: "mariadb", Username: "bob_u"}}, nil)

	holdings := func(tenants ...*provisioner.TenantInfo) *db.Holdings { return db.NewHoldings(tenants) }

	withBobDB := func(d provisioner.DatabaseInfo) *provisioner.TenantInfo {
		after := tenantWith("t-bob", append(append([]provisioner.DatabaseInfo(nil), bobBefore.Databases...), d), nil)
		return after
	}
	withBobUser := func(u provisioner.DatabaseUserInfo) *provisioner.TenantInfo {
		return tenantWith("t-bob", bobBefore.Databases, []provisioner.DatabaseUserInfo{u})
	}

	refused := []struct {
		name  string
		after *provisioner.TenantInfo
		want  string
	}{
		{"database another tenant records", withBobDB(provisioner.DatabaseInfo{Name: "shop", Engine: "mariadb", Username: "bob_x"}), "another tenant"},
		{"database another tenant records, other case", withBobDB(provisioner.DatabaseInfo{Name: "SHOP", Engine: "mysql", Username: "bob_x"}), "another tenant"},
		{"owner that is another tenant's owner", withBobDB(provisioner.DatabaseInfo{Name: "bob_two", Engine: "mariadb", Username: "shop_owner"}), "another tenant"},
		{"owner that is another tenant's user", withBobDB(provisioner.DatabaseInfo{Name: "bob_two", Engine: "mariadb", Username: "shop_reader"}), "another tenant"},
		{"user that is another tenant's owner", withBobUser(provisioner.DatabaseUserInfo{Username: "shop_owner", Engine: "mariadb"}), "another tenant"},
		{"reserved database", withBobDB(provisioner.DatabaseInfo{Name: "mysql", Engine: "mariadb", Username: "bob_x"}), "reserved"},
		{"reserved owner", withBobDB(provisioner.DatabaseInfo{Name: "bob_two", Engine: "mariadb", Username: "root"}), "reserved"},
		{"reserved user", withBobUser(provisioner.DatabaseUserInfo{Username: "mysql", Engine: "mariadb"}), "reserved"},
		{"grant on another tenant's database", withBobUser(provisioner.DatabaseUserInfo{Username: "bob_ro", Engine: "mariadb",
			Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "shop", Privileges: []string{"SELECT"}}}}), "not one of this tenant's databases"},
		{"grant on an unmanaged database", withBobUser(provisioner.DatabaseUserInfo{Username: "bob_ro", Engine: "mariadb",
			Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "roundcube", Privileges: []string{"SELECT"}}}}), "not one of this tenant's databases"},
		{"grant on a database of another engine", withBobUser(provisioner.DatabaseUserInfo{Username: "bob_ro", Engine: "postgresql",
			Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "bob_db", Privileges: []string{"SELECT"}}}}), "not one of this tenant's databases"},
		{"another tenant's shared database", withBobDB(provisioner.DatabaseInfo{Name: db.SharedDatabaseName("t-alice"), Engine: "mariadb", Username: "bob_x"}), "shared database"},
	}
	for _, tc := range refused {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			_, err := db.CheckTenantChange("t-bob", bobBefore, tc.after, holdings(alice, tc.after))
			require.Error(t, err)
			assert.True(t, errors.Is(err, db.ErrOwnership), "got %v", err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("reports new objects for a probe", func(t *testing.T) {
		after := withBobDB(provisioner.DatabaseInfo{Name: "bob_two", Engine: "mariadb", Username: "bob_two_u"})
		after.DatabaseUsers = []provisioner.DatabaseUserInfo{
			{Username: "bob_u", Engine: "mariadb"}, // owner of bob_db: recorded
			{Username: "bob_ro", Engine: "mariadb", Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "bob_two", Privileges: []string{"SELECT"}}}},
		}
		objs, err := db.CheckTenantChange("t-bob", bobBefore, after, holdings(alice, after))
		require.NoError(t, err)
		assert.ElementsMatch(t, []db.Object{
			{Engine: "mariadb", Kind: db.KindDatabase, Name: "bob_two"},
			{Engine: "mariadb", Kind: db.KindUser, Name: "bob_two_u"},
			{Engine: "mariadb", Kind: db.KindUser, Name: "bob_ro"},
		}, objs)
	})

	t.Run("own shared database may be granted", func(t *testing.T) {
		after := withBobUser(provisioner.DatabaseUserInfo{Username: "bob_ro", Engine: "mariadb",
			Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: db.SharedDatabaseName("t-bob"), Privileges: []string{"SELECT"}}}})
		_, err := db.CheckTenantChange("t-bob", bobBefore, after, holdings(alice, after))
		require.NoError(t, err)
	})

	t.Run("a recorded database changing its password needs no probe", func(t *testing.T) {
		after := tenantWith("t-bob", []provisioner.DatabaseInfo{{Name: "bob_db", Engine: "mariadb", Username: "bob_u", Password: "rotated"}}, nil)
		objs, err := db.CheckTenantChange("t-bob", bobBefore, after, holdings(alice, after))
		require.NoError(t, err)
		assert.Empty(t, objs)
	})

	t.Run("an unchanged legacy conflict must not be reprovisioned", func(t *testing.T) {
		// Both tenants recorded "shop" before names were checked. Bob adding
		// an unrelated database still reapplies shop's grants, so it must fail.
		legacyBob := tenantWith("t-bob", []provisioner.DatabaseInfo{{Name: "shop", Engine: "mariadb", Username: "bob_shop"}}, nil)
		after := tenantWith("t-bob", []provisioner.DatabaseInfo{
			{Name: "shop", Engine: "mariadb", Username: "bob_shop"},
			{Name: "bob_new", Engine: "mariadb", Username: "bob_new_u"},
		}, nil)
		_, err := db.CheckTenantChange("t-bob", legacyBob, after, holdings(alice, after))
		require.ErrorIs(t, err, db.ErrOwnership)

		rotated := tenantWith("t-bob", []provisioner.DatabaseInfo{{Name: "shop", Engine: "mariadb", Username: "bob_shop", Password: "new"}}, nil)
		_, err = db.CheckTenantChange("t-bob", legacyBob, rotated, holdings(alice, rotated))
		require.Error(t, err, "changing a database another tenant also records would alter its user")
	})

	t.Run("refuses to drop what another tenant records", func(t *testing.T) {
		legacyBob := tenantWith("t-bob", []provisioner.DatabaseInfo{{Name: "shop", Engine: "mariadb", Username: "bob_shop"}},
			[]provisioner.DatabaseUserInfo{{Username: "shop_reader", Engine: "mariadb"}})
		afterDBDrop := tenantWith("t-bob", nil, legacyBob.DatabaseUsers)
		_, err := db.CheckTenantChange("t-bob", legacyBob, afterDBDrop, holdings(alice, afterDBDrop))
		require.Error(t, err)
		assert.ErrorIs(t, err, db.ErrOwnership)

		afterUserDrop := tenantWith("t-bob", legacyBob.Databases, nil)
		_, err = db.CheckTenantChange("t-bob", legacyBob, afterUserDrop, holdings(alice, afterUserDrop))
		require.Error(t, err)

		_, err = db.CheckTenantChange("t-bob", legacyBob, nil, holdings(alice))
		require.Error(t, err, "deleting the tenant drops its databases too")
	})

	t.Run("dropping an owner another tenant records is refused", func(t *testing.T) {
		legacyBob := tenantWith("t-bob", []provisioner.DatabaseInfo{{Name: "bob_x", Engine: "mariadb", Username: "shop_owner"}}, nil)
		after := tenantWith("t-bob", nil, nil)
		_, err := db.CheckTenantChange("t-bob", legacyBob, after, holdings(alice, after))
		require.Error(t, err, "DropDatabase also drops the owner user")
	})
}
