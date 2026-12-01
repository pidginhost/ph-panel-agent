package db

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrReservedName marks a database or user name that belongs to the database
// server itself or to the PostgreSQL HA stack. The agent runs its DDL as the
// server superuser, so a tenant object with one of these names would hand the
// tenant GRANT ALL on a system schema or a password reset on a system account.
var ErrReservedName = errors.New("reserved database identifier")

// Engine families. "mysql" is an alias for MariaDB: both names reach the same
// server, so names collide across them.
const (
	FamilyMariaDB    = "mariadb"
	FamilyPostgreSQL = "postgresql"
)

// Family maps an engine name to the server it provisions on.
func Family(engine string) string {
	switch e := strings.ToLower(strings.TrimSpace(engine)); e {
	case "mariadb", "mysql":
		return FamilyMariaDB
	default:
		return e
	}
}

// reservedNames are compared lowercased and kept per engine: a name only the
// other engine cares about stays usable, so a legacy MariaDB database called
// "postgres" keeps reconciling. The panel refuses the union of both lists for
// new names. PostgreSQL's pg_* namespace is reserved separately below.
var reservedNames = map[string]map[string]struct{}{
	FamilyMariaDB: {
		"mysql":              {}, // system schema, and the unix_socket superuser of MariaDB 10.4+
		"information_schema": {},
		"performance_schema": {},
		"sys":                {},
		"root":               {},
		"mariadb.sys":        {},
		"mysql.sys":          {},
		"mysql.session":      {},
		"mysql.infoschema":   {},
	},
	FamilyPostgreSQL: {
		"postgres":   {},
		"template0":  {},
		"template1":  {},
		"public":     {},
		"replicator": {}, // Patroni replication role
		"patroni":    {}, // Patroni REST user
		"pgbouncer":  {}, // connection pooler auth user
	},
}

// IsReserved reports whether name belongs to the server engine runs on. An
// unknown engine is checked against every list.
func IsReserved(engine, name string) bool {
	lower := strings.ToLower(name)
	if names, ok := reservedNames[Family(engine)]; ok {
		_, reserved := names[lower]
		return reserved
	}
	for _, names := range reservedNames {
		if _, reserved := names[lower]; reserved {
			return true
		}
	}
	return false
}

// ValidateIdentifier checks a tenant database or user name: the identifier
// shape ValidateName enforces, and not reserved on the engine's server.
func ValidateIdentifier(engine, name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if Family(engine) == FamilyPostgreSQL && len(name) > 63 {
		return fmt.Errorf("invalid SQL identifier %q: PostgreSQL identifiers must not exceed 63 bytes", name)
	}
	if IsReserved(engine, name) {
		return fmt.Errorf("%w: %q belongs to the %s server", ErrReservedName, name, Family(engine))
	}
	return nil
}

// ValidateUserIdentifier also rejects PostgreSQL's reserved role namespace.
// Databases named pg_* are ordinary databases and remain usable by legacy tenants.
func ValidateUserIdentifier(engine, name string) error {
	if err := ValidateIdentifier(engine, name); err != nil {
		return err
	}
	if Family(engine) == FamilyPostgreSQL && strings.HasPrefix(strings.ToLower(name), "pg_") {
		return fmt.Errorf("%w: PostgreSQL role namespace", ErrReservedName)
	}
	return nil
}

// sharedNameRe is the shape SharedDatabaseName produces for a UUID tenant id.
var sharedNameRe = regexp.MustCompile(`^shared_[0-9a-f]{12}$`)

// SharedDatabaseName returns the per-tenant shared database name and user the
// app installer's SharedDBManager creates. The panel derives the same name
// for its database row and must stay byte-identical with this function.
func SharedDatabaseName(tenantID string) string {
	hex := strings.ReplaceAll(tenantID, "-", "") // UUID "2b17..-..-.." -> 32 hex chars
	if len(hex) > 12 {
		hex = hex[:12]
	}
	return "shared_" + hex // e.g. "shared_2b17e0e55411" (19 chars)
}
