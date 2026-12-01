package db_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/db"
)

func TestOwnershipChecksExactRoles(t *testing.T) {
	for _, engine := range []string{"postgresql", "mariadb"} {
		t.Run(engine, func(t *testing.T) {
			before := tenantWith("alice", nil, []provisioner.DatabaseUserInfo{{Engine: engine, Username: "Reader"}})
			after := tenantWith("alice", nil, []provisioner.DatabaseUserInfo{{Engine: engine, Username: "Reader"}, {Engine: engine, Username: "reader"}})
			fresh, err := db.CheckTenantChange("alice", before, after, db.NewHoldings([]*provisioner.TenantInfo{after}))
			require.NoError(t, err)
			assert.Contains(t, fresh, db.Object{Engine: engine, Kind: db.KindUser, Name: "reader"}, "a differently cased role is a different object and must be probed")
		})
	}
}

func TestOwnershipRejectsEngineChangeBeforePersistence(t *testing.T) {
	before := tenantWith("alice", []provisioner.DatabaseInfo{{Name: "app", Engine: "mariadb", Username: "owner"}}, nil)
	after := tenantWith("alice", []provisioner.DatabaseInfo{{Name: "app", Engine: "postgresql", Username: "owner"}}, nil)
	_, err := db.CheckTenantChange("alice", before, after, db.NewHoldings([]*provisioner.TenantInfo{after}))
	require.Error(t, err, "an engine change must not become recorded authority on a different server")
}

func TestPostgresIdentifierCannotBeTruncatedOrUseSystemPrefix(t *testing.T) {
	for _, name := range []string{strings.Repeat("a", 64), "pg_read_all_data", "pg_database_owner"} {
		t.Run(name, func(t *testing.T) {
			require.Error(t, db.ValidateUserIdentifier("postgresql", name))
		})
	}
	require.NoError(t, db.ValidateIdentifier("postgresql", strings.Repeat("a", 63)))
	require.NoError(t, db.ValidateIdentifier("mariadb", strings.Repeat("a", 64)))
}

func TestOwnershipRefusesSharedRolesAsWellAsDatabases(t *testing.T) {
	for _, owner := range []bool{false, true} {
		shared := db.SharedDatabaseName("01234567-89ab-4cde-8000-000000000001")
		after := tenantWith("alice", nil, nil)
		if owner {
			after.Databases = []provisioner.DatabaseInfo{{Name: "app", Engine: "mariadb", Username: shared}}
		} else {
			after.DatabaseUsers = []provisioner.DatabaseUserInfo{{Engine: "mariadb", Username: shared}}
		}
		_, err := db.CheckTenantChange("alice", nil, after, db.NewHoldings([]*provisioner.TenantInfo{after}))
		require.Error(t, err, "shared owner=%v", owner)
	}
}

func TestOwnershipChecksUnchangedGrantsWhenDatabaseIsRemoved(t *testing.T) {
	before := tenantWith("alice", []provisioner.DatabaseInfo{{Name: "app", Engine: "mariadb", Username: "owner"}}, []provisioner.DatabaseUserInfo{{Engine: "mariadb", Username: "reader", Grants: []provisioner.DatabaseGrantInfo{{DatabaseName: "app", Privileges: []string{"SELECT"}}}}})
	after := tenantWith("alice", nil, before.DatabaseUsers)
	_, err := db.CheckTenantChange("alice", before, after, db.NewHoldings([]*provisioner.TenantInfo{after}))
	require.Error(t, err, "MariaDB would recreate a grant on a database no longer owned by the tenant")
}

func TestPostgresLegacyDatabaseMayUsePGPrefix(t *testing.T) {
	require.NoError(t, db.ValidateIdentifier("postgresql", "pg_app"))
}

func TestOwnershipProbesEveryCaseDistinctMariaDBDatabase(t *testing.T) {
	after := tenantWith("alice", []provisioner.DatabaseInfo{
		{Name: "App", Engine: "mariadb", Username: "owner"},
		{Name: "app", Engine: "mariadb", Username: "owner"},
	}, nil)
	fresh, err := db.CheckTenantChange("alice", nil, after, db.NewHoldings([]*provisioner.TenantInfo{after}))
	require.NoError(t, err)
	for _, name := range []string{"App", "app"} {
		assert.Contains(t, fresh, db.Object{Engine: "mariadb", Kind: db.KindDatabase, Name: name})
	}
}

func TestPostgresLegacyNamesDoNotCollideWithMariaDBSharedNames(t *testing.T) {
	name := db.SharedDatabaseName("01234567-89ab-4cde-8000-000000000001")
	before := tenantWith("alice", []provisioner.DatabaseInfo{{Name: name, Engine: "postgresql", Username: name}}, []provisioner.DatabaseUserInfo{{Engine: "postgresql", Username: name}})
	_, err := db.CheckTenantChange("alice", before, before, db.NewHoldings([]*provisioner.TenantInfo{before}))
	require.NoError(t, err, "the app installer only reserves names on the MariaDB server")
}
