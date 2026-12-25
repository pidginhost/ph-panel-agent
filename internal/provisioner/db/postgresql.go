package db

import (
	"context"
	"fmt"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// PostgreSQLEngine provisions databases and roles on a PostgreSQL instance
// using the psql CLI binary with safe SQL escaping.
type PostgreSQLEngine struct {
	exec platform.Executor
	// leaderGuard, when true, makes every DDL entrypoint first probe
	// pg_is_in_recovery() and skip (ErrReplicaSkip) on a streaming
	// replica. Enabled only on Patroni cluster members; off for
	// single-node PostgreSQL so behaviour and the psql call sequence are
	// unchanged.
	leaderGuard bool
	// literalPasswords treats desired.Password as a cleartext value even when it
	// has the same prefix as an on-disk secret digest. It is used by migration
	// paths that preserve externally supplied credentials exactly.
	literalPasswords bool
}

// NewPostgreSQLEngine creates a PostgreSQLEngine backed by the given Executor.
func NewPostgreSQLEngine(exec platform.Executor) *PostgreSQLEngine {
	return &PostgreSQLEngine{exec: exec}
}

// WithLeaderGuard enables the Patroni leader-guard on this engine and
// returns it for chaining.
func (e *PostgreSQLEngine) WithLeaderGuard() *PostgreSQLEngine {
	e.leaderGuard = true
	return e
}

// WithLiteralPasswords makes SyncDatabase preserve desired.Password exactly,
// including values that look like state-store secret digests.
func (e *PostgreSQLEngine) WithLiteralPasswords() *PostgreSQLEngine {
	e.literalPasswords = true
	return e
}

// skipAsReplica reports whether DDL should be skipped because this node is
// a streaming replica. Returns (false, nil) when the guard is disabled or
// the node is the primary; (true, nil) on a replica; a non-nil error when
// the leadership probe itself fails (so the caller surfaces it and the
// sync is retried rather than silently skipped). A standalone primary
// always reports pg_is_in_recovery()=false, so enabling the guard there
// would be a harmless no-op; it is left off by default to avoid the extra
// probe per DDL.
func (e *PostgreSQLEngine) skipAsReplica(ctx context.Context) (bool, error) {
	if !e.leaderGuard {
		return false, nil
	}
	args := []string{"-u", "postgres", "--", "psql", "-tAc", "SELECT pg_is_in_recovery();"}
	result, err := e.exec.Run(ctx, "runuser", args...)
	if err != nil {
		return false, fmt.Errorf("postgresql leader-guard probe: %w", err)
	}
	if result.ExitCode != 0 {
		return false, fmt.Errorf("postgresql leader-guard probe: exit %d: %s", result.ExitCode, result.Stderr)
	}
	switch out := strings.ToLower(strings.TrimSpace(result.Stdout)); out {
	case "t", "true":
		return true, nil
	case "f", "false":
		return false, nil
	default:
		return false, fmt.Errorf("postgresql leader-guard probe: unexpected output %q", out)
	}
}

// SyncDatabase reconciles the role, database owner, and password.
func (e *PostgreSQLEngine) SyncDatabase(ctx context.Context, desired provisioner.DatabaseInfo, previous *provisioner.DatabaseInfo) (bool, error) {
	if err := ValidateIdentifier(FamilyPostgreSQL, desired.Name); err != nil {
		return false, fmt.Errorf("postgresql SyncDatabase: %w", err)
	}
	if err := ValidateUserIdentifier(FamilyPostgreSQL, desired.Username); err != nil {
		return false, fmt.Errorf("postgresql SyncDatabase: %w", err)
	}
	if previous != nil && previous.Engine != "" && previous.Engine != desired.Engine {
		return false, fmt.Errorf("postgresql SyncDatabase %q: engine change from %q to %q is not supported in-place", desired.Name, previous.Engine, desired.Engine)
	}
	if previous != nil && previous.Username != "" && previous.Username != desired.Username {
		if err := ValidateUserIdentifier(FamilyPostgreSQL, previous.Username); err != nil {
			return false, fmt.Errorf("postgresql SyncDatabase: %w", err)
		}
	}
	if skip, err := e.skipAsReplica(ctx); err != nil {
		return false, err
	} else if skip {
		return false, ErrReplicaSkip
	}

	roleIdent := QuoteIdentPG(desired.Username)

	// "Empty" or "sha256:<hex>" passwords mean "do not rotate". See
	// mariadb.go SyncDatabase for the digest-on-disk explanation.
	renamedOwner := previous != nil && previous.Username != "" && previous.Username != desired.Username
	passwordSupplied := desired.Password != "" && (e.literalPasswords || !strings.HasPrefix(desired.Password, "sha256:"))
	rotatePassword := passwordSupplied && (passwordRotated(previous, desired.Password) || renamedOwner)
	var doSql string
	if passwordSupplied {
		passVal := QuoteValuePG(desired.Password)
		if rotatePassword {
			doSql = fmt.Sprintf(
				"DO $_phpanel_$ BEGIN "+
					"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
					"CREATE ROLE %s LOGIN PASSWORD %s; "+
					"ELSE "+
					"ALTER ROLE %s WITH LOGIN PASSWORD %s; "+
					"END IF; "+
					"END $_phpanel_$;",
				QuoteValuePG(desired.Username),
				roleIdent, passVal,
				roleIdent, passVal,
			)
		} else {
			doSql = fmt.Sprintf(
				"DO $_phpanel_$ BEGIN "+
					"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
					"CREATE ROLE %s LOGIN PASSWORD %s; "+
					"END IF; "+
					"END $_phpanel_$;",
				QuoteValuePG(desired.Username),
				roleIdent, passVal,
			)
		}
	} else {
		doSql = fmt.Sprintf(
			"DO $_phpanel_$ BEGIN "+
				"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
				"CREATE ROLE %s LOGIN; "+
				"END IF; "+
				"END $_phpanel_$;",
			QuoteValuePG(desired.Username),
			roleIdent,
		)
	}

	// PUBLIC may connect to and create temporary tables in a new database;
	// only the tenant's own logins may. Every pass reapplies it, so databases
	// created before the agent did so lose those rights too.
	// The owner can refuse all connections, which would stop the grants of
	// SyncDatabaseUser too.
	ownerSQL := fmt.Sprintf(
		"ALTER DATABASE %s OWNER TO %s; GRANT ALL PRIVILEGES ON DATABASE %s TO %s; REVOKE ALL ON DATABASE %s FROM PUBLIC; ALTER DATABASE %s WITH ALLOW_CONNECTIONS true;",
		QuoteIdentPG(desired.Name),
		roleIdent,
		QuoteIdentPG(desired.Name),
		roleIdent,
		QuoteIdentPG(desired.Name),
		QuoteIdentPG(desired.Name),
	)
	if previous != nil && previous.Username != "" && previous.Username != desired.Username {
		ownerSQL += fmt.Sprintf(
			" DO $_phpanel_$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s) THEN "+
				"REVOKE ALL PRIVILEGES ON DATABASE %s FROM %s; END IF; END $_phpanel_$;",
			QuoteValuePG(previous.Username),
			QuoteIdentPG(desired.Name),
			QuoteIdentPG(previous.Username),
		)
	}

	// The DO block is idempotent and reports nothing, so ask first
	// whether the role is already there. Without this the reconciler
	// counts every re-apply as drift it corrected.
	roleExisted, err := e.roleExists(ctx, desired.Username)
	if err != nil {
		return false, fmt.Errorf("postgresql SyncDatabase %q: %w", desired.Name, err)
	}
	if err := e.runRolePSQL(ctx, doSql); err != nil {
		return false, fmt.Errorf("postgresql SyncDatabase %q: %w", desired.Name, err)
	}

	exists, err := e.databaseExists(ctx, desired.Name)
	if err != nil {
		return false, fmt.Errorf("postgresql SyncDatabase %q: %w", desired.Name, err)
	}
	if !exists {
		createSQL := fmt.Sprintf("CREATE DATABASE %s OWNER %s;", QuoteIdentPG(desired.Name), roleIdent)
		if err := e.runPSQL(ctx, "", createSQL); err != nil {
			return false, fmt.Errorf("postgresql SyncDatabase %q: %w", desired.Name, err)
		}
	}

	if err := e.runPSQL(ctx, "", ownerSQL); err != nil {
		return false, fmt.Errorf("postgresql SyncDatabase %q: %w", desired.Name, err)
	}
	return !roleExisted || !exists || renamedOwner || rotatePassword, nil
}

// roleExists probes pg_roles so the caller can tell a created role from
// one the DO block left alone.
func (e *PostgreSQLEngine) roleExists(ctx context.Context, username string) (bool, error) {
	sql := fmt.Sprintf("SELECT 1 FROM pg_roles WHERE rolname=%s;", QuoteValuePG(username))
	args := []string{"-u", "postgres", "--", "psql", "-t", "-A", "-c", sql}
	res, err := e.exec.Run(ctx, "runuser", args...)
	if err != nil {
		return false, fmt.Errorf("probe role %q: %w", username, err)
	}
	if res.ExitCode != 0 {
		return false, fmt.Errorf("probe role %q: exit %d: %s", username, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return strings.TrimSpace(res.Stdout) == "1", nil
}

// DropDatabase drops the database and its associated role if present.
func (e *PostgreSQLEngine) DropDatabase(ctx context.Context, info provisioner.DatabaseInfo) error {
	if err := ValidateIdentifier(FamilyPostgreSQL, info.Name); err != nil {
		return fmt.Errorf("postgresql DropDatabase: %w", err)
	}
	if info.Username != "" {
		if err := ValidateUserIdentifier(FamilyPostgreSQL, info.Username); err != nil {
			return fmt.Errorf("postgresql DropDatabase: %w", err)
		}
	}
	if skip, err := e.skipAsReplica(ctx); err != nil {
		return err
	} else if skip {
		return ErrReplicaSkip
	}

	// The owner can mark the database as a template, which PostgreSQL refuses
	// to drop, or hold connections to it open.
	dbIdent := QuoteIdentPG(info.Name)
	unmark := fmt.Sprintf("DO $_phpanel_$ BEGIN IF EXISTS (SELECT 1 FROM pg_catalog.pg_database WHERE datname = %s AND datistemplate) THEN "+
		"ALTER DATABASE %s WITH IS_TEMPLATE false; END IF; END $_phpanel_$;", QuoteValuePG(info.Name), dbIdent)
	if err := e.runPSQL(ctx, "", unmark, fmt.Sprintf("DROP DATABASE IF EXISTS %s WITH (FORCE);", dbIdent)); err != nil {
		return fmt.Errorf("postgresql DropDatabase %q: %w", info.Name, err)
	}

	if info.Username != "" {
		if err := e.runPSQL(ctx, "", fmt.Sprintf("DROP ROLE IF EXISTS %s;", QuoteIdentPG(info.Username))); err != nil {
			return fmt.Errorf("postgresql DropDatabase %q: %w", info.Name, err)
		}
	}
	return nil
}

// SyncDatabaseUser reconciles a tenant-managed PostgreSQL role and
// database/table grants.
func (e *PostgreSQLEngine) SyncDatabaseUser(ctx context.Context, desired provisioner.DatabaseUserInfo, previous *provisioner.DatabaseUserInfo) (bool, error) {
	if err := validateDatabaseUser(FamilyPostgreSQL, desired); err != nil {
		return false, fmt.Errorf("postgresql SyncDatabaseUser: %w", err)
	}
	if previous != nil {
		if err := validateDatabaseUser(FamilyPostgreSQL, *previous); err != nil {
			return false, fmt.Errorf("postgresql SyncDatabaseUser previous state: %w", err)
		}
	}
	grantsChanged, err := grantsDiffer(previous, desired)
	if err != nil {
		return false, fmt.Errorf("postgresql SyncDatabaseUser %q: %w", desired.Username, err)
	}
	if skip, err := e.skipAsReplica(ctx); err != nil {
		return false, err
	} else if skip {
		return false, ErrReplicaSkip
	}

	roleExisted, err := e.roleExists(ctx, desired.Username)
	if err != nil {
		return false, fmt.Errorf("postgresql SyncDatabaseUser %q: %w", desired.Username, err)
	}

	roleIdent := QuoteIdentPG(desired.Username)
	passwordSupplied := desired.Password != "" && !strings.HasPrefix(desired.Password, "sha256:")
	rotatePassword := passwordSupplied && userPasswordRotated(previous, desired.Password)
	var doSQL string
	if passwordSupplied {
		passVal := QuoteValuePG(desired.Password)
		if rotatePassword {
			doSQL = fmt.Sprintf(
				"DO $_phpanel_$ BEGIN "+
					"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
					"CREATE ROLE %s LOGIN PASSWORD %s; "+
					"ELSE "+
					"ALTER ROLE %s WITH LOGIN PASSWORD %s; "+
					"END IF; "+
					"END $_phpanel_$;",
				QuoteValuePG(desired.Username),
				roleIdent, passVal,
				roleIdent, passVal,
			)
		} else {
			doSQL = fmt.Sprintf(
				"DO $_phpanel_$ BEGIN "+
					"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
					"CREATE ROLE %s LOGIN PASSWORD %s; "+
					"END IF; "+
					"END $_phpanel_$;",
				QuoteValuePG(desired.Username),
				roleIdent, passVal,
			)
		}
	} else {
		doSQL = fmt.Sprintf(
			"DO $_phpanel_$ BEGIN "+
				"IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN "+
				"CREATE ROLE %s LOGIN; "+
				"END IF; "+
				"END $_phpanel_$;",
			QuoteValuePG(desired.Username),
			roleIdent,
		)
	}
	if err := e.runRolePSQL(ctx, doSQL); err != nil {
		return false, fmt.Errorf("postgresql SyncDatabaseUser %q: %w", desired.Username, err)
	}

	// PUBLIC no longer supplies CONNECT. Send each database's revoke and
	// replacement grants in the same psql -c transaction so a refresh or a
	// failed table sweep never leaves a retained login disconnected.
	databaseGrants := make(map[string]string)
	for _, grant := range desired.Grants {
		privileges, err := normalizedPrivileges(grant.Privileges)
		if err != nil {
			return false, fmt.Errorf("postgresql SyncDatabaseUser: %w", err)
		}
		name := grant.DatabaseName
		rights := databaseGrants[name]
		switch {
		case containsPrivilege(privileges, "ALL PRIVILEGES"):
			rights = "ALL PRIVILEGES"
		case containsPrivilege(privileges, "CREATE") && rights != "ALL PRIVILEGES":
			rights = "CONNECT, CREATE"
		case len(privileges) > 0 && rights == "":
			rights = "CONNECT"
		}
		databaseGrants[name] = rights
	}
	if previous != nil {
		for _, grant := range previous.Grants {
			if _, ok := databaseGrants[grant.DatabaseName]; !ok {
				databaseGrants[grant.DatabaseName] = ""
			}
		}
	}
	for dbName, rights := range databaseGrants {
		if err := ValidateIdentifier(FamilyPostgreSQL, dbName); err != nil {
			return false, fmt.Errorf("postgresql SyncDatabaseUser: %w", err)
		}
		databaseSQL := fmt.Sprintf("REVOKE ALL PRIVILEGES ON DATABASE %s FROM %s;", QuoteIdentPG(dbName), roleIdent)
		if rights != "" {
			databaseSQL += fmt.Sprintf(" GRANT %s ON DATABASE %s TO %s;", rights, QuoteIdentPG(dbName), roleIdent)
		}
		if err := e.runPSQL(ctx, "", databaseSQL); err != nil {
			return false, fmt.Errorf("postgresql SyncDatabaseUser %q sync database %q: %w", desired.Username, dbName, err)
		}
		revokeTables := fmt.Sprintf("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM %s;", roleIdent)
		revokeSQL := tablePrivilegesSQL(revokeDefaultPrivilegesSQL(desired.Username), revokeTables)
		if err := e.runPSQL(ctx, dbName, revokeSQL); err != nil {
			return false, fmt.Errorf("postgresql SyncDatabaseUser %q revoke table privileges %q: %w", desired.Username, dbName, err)
		}
	}

	for _, grant := range desired.Grants {
		privileges, err := normalizedPrivileges(grant.Privileges)
		if err != nil {
			return false, fmt.Errorf("postgresql SyncDatabaseUser: %w", err)
		}
		if len(privileges) == 0 {
			continue
		}
		dbName := grant.DatabaseName
		if containsPrivilege(privileges, "ALL PRIVILEGES") {
			tableSQL := tablePrivilegesSQL(ownerDefaultPrivilegesSQL("GRANT ALL PRIVILEGES ON TABLES TO "+roleIdent),
				fmt.Sprintf("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO %s;", roleIdent))
			if err := e.runPSQL(ctx, dbName, tableSQL); err != nil {
				return false, fmt.Errorf("postgresql SyncDatabaseUser %q grant tables %q: %w", desired.Username, dbName, err)
			}
			continue
		}

		tablePrivs := postgresqlTablePrivileges(privileges)
		if len(tablePrivs) > 0 {
			tableSQL := tablePrivilegesSQL(ownerDefaultPrivilegesSQL(fmt.Sprintf("GRANT %s ON TABLES TO %s", strings.Join(tablePrivs, ", "), roleIdent)),
				fmt.Sprintf("GRANT %s ON ALL TABLES IN SCHEMA public TO %s;", strings.Join(tablePrivs, ", "), roleIdent))
			if err := e.runPSQL(ctx, dbName, tableSQL); err != nil {
				return false, fmt.Errorf("postgresql SyncDatabaseUser %q grant tables %q: %w", desired.Username, dbName, err)
			}
		}
	}
	return !roleExisted || grantsChanged || rotatePassword, nil
}

// ObjectExists probes pg_database or pg_roles. On a replica with the
// leader-guard on it returns ErrReplicaSkip: the primary decides.
func (e *PostgreSQLEngine) ObjectExists(ctx context.Context, kind, name string) (bool, error) {
	if err := ValidateName(name); err != nil {
		return false, fmt.Errorf("postgresql ObjectExists: %w", err)
	}
	if kind != KindDatabase && kind != KindUser {
		return false, fmt.Errorf("postgresql ObjectExists: unknown kind %q", kind)
	}
	if skip, err := e.skipAsReplica(ctx); err != nil {
		return false, err
	} else if skip {
		return false, ErrReplicaSkip
	}
	if kind == KindDatabase {
		exists, err := e.databaseExists(ctx, name)
		if err != nil {
			return false, fmt.Errorf("probe database %q: %w", name, err)
		}
		return exists, nil
	}
	return e.roleExists(ctx, name)
}

// DropDatabaseUser drops a tenant-managed PostgreSQL role. PostgreSQL
// refuses DROP ROLE while the role holds privileges, default privileges or
// objects in any database, and a user with a grant always holds some. So
// each database the role depends on is cleared first: whatever the role
// created passes to that database's owner (REASSIGN OWNED), and its
// privileges and default privileges are revoked (DROP OWNED, which then
// finds nothing left to drop). A role that owns a database is refused: it
// is a database's own login, not a standalone user.
func (e *PostgreSQLEngine) DropDatabaseUser(ctx context.Context, user provisioner.DatabaseUserInfo) error {
	if err := ValidateUserIdentifier(FamilyPostgreSQL, user.Username); err != nil {
		return fmt.Errorf("postgresql DropDatabaseUser: %w", err)
	}
	if skip, err := e.skipAsReplica(ctx); err != nil {
		return err
	} else if skip {
		return ErrReplicaSkip
	}
	role := QuoteValuePG(user.Username)
	roleOID := "(SELECT oid FROM pg_catalog.pg_roles WHERE rolname = " + role + ")"
	owned, err := e.queryPSQL(ctx, "SELECT datname FROM pg_catalog.pg_database WHERE datdba = "+roleOID+" ORDER BY 1;")
	if err != nil {
		return fmt.Errorf("postgresql DropDatabaseUser %q: %w", user.Username, err)
	}
	if len(owned) > 0 {
		return fmt.Errorf("postgresql DropDatabaseUser %q: role owns database %s", user.Username, strings.Join(owned, ", "))
	}
	// Shared ACLs (including database-only grants) have dbid = 0. Clear
	// them from the maintenance database even when there are no local ACLs.
	databases, err := e.queryPSQL(ctx, "SELECT DISTINCT d.datname FROM pg_catalog.pg_shdepend s "+
		"JOIN pg_catalog.pg_database d ON d.oid = s.dbid OR (s.dbid = 0 AND d.datname = pg_catalog.current_database()) "+
		"WHERE s.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass AND s.refobjid = "+roleOID+" ORDER BY 1;")
	if err != nil {
		return fmt.Errorf("postgresql DropDatabaseUser %q: %w", user.Username, err)
	}
	for _, database := range databases {
		// The name reaches psql as -d, where a connection string would be
		// read as one; tenant databases are plain identifiers.
		if err := ValidateName(database); err != nil {
			return fmt.Errorf("postgresql DropDatabaseUser %q: role depends on database %q: %w", user.Username, database, err)
		}
	}
	// Fail preflight before changing any database. Recheck inside each
	// cleanup transaction as catalog state may change between connections.
	for _, database := range databases {
		if _, err := e.rolePSQL(ctx, database, releaseRoleSQL(user, database, false)); err != nil {
			return fmt.Errorf("postgresql DropDatabaseUser %q preflight in %q: %w", user.Username, database, err)
		}
	}
	for _, database := range databases {
		if _, err := e.rolePSQL(ctx, database, releaseRoleSQL(user, database, true)); err != nil {
			return fmt.Errorf("postgresql DropDatabaseUser %q release in %q: %w", user.Username, database, err)
		}
	}
	_, err = e.rolePSQL(ctx, "", fmt.Sprintf("DROP ROLE IF EXISTS %s;", QuoteIdentPG(user.Username)))
	return err
}

// releaseRoleSQL clears the role from the database the statement runs in.
// Objects the role owns pass to the database's owner, never to a
// privileged role: a SECURITY DEFINER function would acquire its rights.
// Preflight uses the same checks without changing ownership or ACLs.
func releaseRoleSQL(user provisioner.DatabaseUserInfo, database string, apply bool) string {
	role := QuoteValuePG(user.Username)
	// An old public schema may allow any login to create objects in another
	// tenant's database. Such objects must never acquire that tenant's rights.
	// Recorded grants have already passed tenant ownership admission.
	transferGuard := "RAISE EXCEPTION 'phpanel: role owns objects outside its recorded database grants'; "
	for _, grant := range user.Grants {
		if grant.DatabaseName == database {
			transferGuard = ""
			break
		}
	}
	// Reject predefined server roles as well as privileged role attributes.
	// pg_database_owner is the sole exception: membership is implicit for
	// every database owner and confers only that database's ownership rights.
	reassign, drop := "", ""
	if apply {
		reassign = fmt.Sprintf("EXECUTE pg_catalog.format(%s, %s, owner); ", QuoteValuePG("REASSIGN OWNED BY %I TO %I"), role)
		drop = "DROP OWNED BY " + QuoteIdentPG(user.Username) + "; "
	}
	// Both operations scan pg_shdepend independently. Prevent a concurrent
	// CREATE from appearing only in DROP OWNED's snapshot and losing data.
	// Bound the cluster-wide catalog locks; conflicts fail for reconciliation
	// to retry. Stabilize role privileges and database ownership too, in the
	// same lock order as REASSIGN OWNED's catalog updates.
	// Catalog writers can release their relation lock before COMMIT, but
	// retain a shared-object lock on the referenced role until transaction
	// end. Refuse those pending dependencies, including prepared transactions
	// (pid NULL), before taking the snapshots used for cleanup.
	return "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL search_path = pg_catalog, pg_temp; " +
		"SET LOCAL lock_timeout = '5s'; SET LOCAL statement_timeout = '30s'; " +
		"LOCK TABLE pg_catalog.pg_shdepend IN SHARE ROW EXCLUSIVE MODE; " +
		"LOCK TABLE pg_catalog.pg_authid, pg_catalog.pg_auth_members, pg_catalog.pg_database IN SHARE MODE; " +
		fmt.Sprintf(
			"DO $_phpanel_$ DECLARE owner pg_catalog.name; BEGIN "+
				"IF EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE locktype = 'object' "+
				"AND classid = 'pg_catalog.pg_authid'::pg_catalog.regclass "+
				"AND objid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s) "+
				"AND pid IS DISTINCT FROM pg_catalog.pg_backend_pid()) THEN "+
				"RAISE EXCEPTION 'phpanel: concurrent role dependencies prevent cleanup; retry'; END IF; "+
				"IF EXISTS (SELECT 1 FROM pg_catalog.pg_shdepend WHERE dbid = 0 AND deptype = 'o' "+
				"AND refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass "+
				"AND refobjid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s)) THEN "+
				"RAISE EXCEPTION 'phpanel: role owns a shared object'; END IF; "+
				"IF EXISTS (SELECT 1 FROM pg_catalog.pg_shdepend s JOIN pg_catalog.pg_database d ON d.oid = s.dbid "+
				"WHERE d.datname = pg_catalog.current_database() AND s.deptype = 'o' "+
				"AND s.classid NOT IN ('pg_catalog.pg_default_acl'::pg_catalog.regclass, 'pg_catalog.pg_user_mapping'::pg_catalog.regclass) "+
				"AND s.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass "+
				"AND s.refobjid = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s)) THEN "+
				"%s"+
				"SELECT r.rolname INTO owner FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid = d.datdba "+
				"WHERE d.datname = pg_catalog.current_database() AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles privileged "+
				"WHERE (privileged.rolsuper OR privileged.rolcreaterole OR privileged.rolbypassrls OR privileged.rolreplication "+
				"OR (privileged.rolname ~ '^pg_' AND privileged.rolname <> 'pg_database_owner')) "+
				"AND pg_catalog.pg_has_role(r.oid, privileged.oid, 'MEMBER')); "+
				"IF owner IS NULL THEN RAISE EXCEPTION 'phpanel: objects of the dropped role would pass to a privileged role'; END IF; "+
				"%sEND IF; END $_phpanel_$; %sCOMMIT;",
			role, role, role, transferGuard, reassign, drop,
		)
}

// queryPSQL runs a catalog query as the superuser and returns its rows.
func (e *PostgreSQLEngine) queryPSQL(ctx context.Context, sql string) ([]string, error) {
	output, err := e.rolePSQL(ctx, "", sql)
	if err != nil || output == "" {
		return nil, err
	}
	// Catalog names may contain whitespace and newlines. Preserve them for
	// validation instead of silently trimming or splitting them into aliases.
	if !strings.HasSuffix(output, "\x00") {
		return nil, fmt.Errorf("invalid catalog row framing")
	}
	return strings.Split(strings.TrimSuffix(output, "\x00"), "\x00"), nil
}

// rolePSQL executes only agent-built role cleanup SQL. No startup file or
// tenant search path may change its parsing, framing, or error handling.
func (e *PostgreSQLEngine) rolePSQL(ctx context.Context, database, sql string) (string, error) {
	args := []string{"-u", "postgres", "--", "psql", "-X", "-q", "-t", "-A", "-0", "-v", "ON_ERROR_STOP=1"}
	if database != "" {
		args = append(args, "-d", database)
	}
	args = append(args, "-c", ownSessionSQL+" SET search_path = pg_catalog, pg_temp; SET lock_timeout = '5s'; SET statement_timeout = '30s';", "-c", sql)
	res, err := e.exec.Run(ctx, "runuser", args...)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		// Server diagnostics can include tenant SQL, object names and data.
		return "", fmt.Errorf("psql role cleanup failed (exit %d)", res.ExitCode)
	}
	return res.Stdout, nil
}

// ownerDefaultPrivilegesSQL runs ALTER DEFAULT PRIVILEGES ... action for the
// owner of the database the statement runs in. Default privileges apply only
// to objects created by the role they name, and a tenant's tables are created
// by its database owner; without FOR ROLE they would name the superuser this
// engine runs as and reach no table at all. action is built from validated
// identifiers and the fixed privilege list, so it holds no format verbs.
func ownerDefaultPrivilegesSQL(action string) string {
	return fmt.Sprintf(
		"DO $_phpanel_$ BEGIN SET LOCAL search_path = pg_catalog, pg_temp; EXECUTE pg_catalog.format(%s, "+
			"(SELECT pg_catalog.pg_get_userbyid(datdba) FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())); "+
			"END $_phpanel_$;",
		QuoteValuePG("ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public "+action),
	)
}

// revokeDefaultPrivilegesSQL clears public-table defaults for this grantee
// regardless of who owns them. An owner change leaves the former owner's
// defaults in place; clearing only today's owner would let a removed grant
// reappear on tables the former owner creates. This also clears the legacy
// postgres defaults without touching other grantees, schemas or object types.
// Both default-ACL blocks run as a superuser in a tenant-owned database, so
// their search path must exclude tenant functions, operators and types.
func revokeDefaultPrivilegesSQL(username string) string {
	return fmt.Sprintf(
		"DO $_phpanel_$ DECLARE defaults pg_catalog.record; BEGIN "+
			"SET LOCAL search_path = pg_catalog, pg_temp; "+
			"FOR defaults IN SELECT DISTINCT r.rolname FROM pg_catalog.pg_default_acl d "+
			"JOIN pg_catalog.pg_roles r ON r.oid = d.defaclrole "+
			"JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace "+
			"CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a "+
			"WHERE d.defaclobjtype = 'r' AND n.nspname = 'public' "+
			"AND a.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = %s) "+
			"LOOP EXECUTE pg_catalog.format(%s, defaults.rolname); END LOOP; "+
			"END $_phpanel_$;",
		QuoteValuePG(username),
		QuoteValuePG("ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public REVOKE ALL ON TABLES FROM "+QuoteIdentPG(username)),
	)
}

// tablePrivilegesSQL publishes defaults before sweeping existing tables. A
// CREATE may already have copied the old ACL into an uncommitted table, so
// wait for the transactions present after publication to finish first. New
// transactions see the new defaults and cannot prolong this bounded wait.
// READ COMMITTED gives the sweep a fresh snapshot after those commits. If a
// transaction stays open or becomes prepared (and loses its virtual xid),
// fail and let the next reconcile repeat both steps after it is resolved.
func tablePrivilegesSQL(defaults, tables string) string {
	return "BEGIN; " + defaults + " COMMIT; BEGIN ISOLATION LEVEL READ COMMITTED; " +
		"DO $_phpanel_$ DECLARE old_transactions pg_catalog.text[]; deadline pg_catalog.timestamptz; BEGIN " +
		"SET LOCAL search_path = pg_catalog, pg_temp; " +
		"old_transactions := ARRAY(SELECT l.virtualtransaction FROM pg_catalog.pg_locks l " +
		"JOIN pg_catalog.pg_stat_activity s ON s.pid = l.pid " +
		"WHERE l.locktype = 'virtualxid' AND l.pid <> pg_catalog.pg_backend_pid() " +
		"AND s.datid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())); " +
		"deadline := pg_catalog.clock_timestamp() + INTERVAL '5 seconds'; " +
		"WHILE EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE locktype = 'virtualxid' AND virtualtransaction = ANY(old_transactions)) LOOP " +
		"IF pg_catalog.clock_timestamp() >= deadline THEN RAISE EXCEPTION 'phpanel: concurrent database transactions prevent table privilege synchronization; retry'; END IF; " +
		"PERFORM pg_catalog.pg_sleep(0.05); END LOOP; " +
		"IF EXISTS (SELECT 1 FROM pg_catalog.pg_prepared_xacts WHERE database = pg_catalog.current_database()) THEN " +
		"RAISE EXCEPTION 'phpanel: prepared database transactions prevent table privilege synchronization; retry'; END IF; " +
		"END $_phpanel_$; " + tables + " COMMIT;"
}

// ownSessionSQL undoes settings the owner of a database can attach to it
// (ALTER DATABASE ... SET) that would make the superuser's session there act
// as the owner or refuse writes.
const ownSessionSQL = "SET ROLE NONE; SET default_transaction_read_only = off; SET statement_timeout = 0;"

// runPSQL sends each statement as its own request and stops at the first
// failure.
func (e *PostgreSQLEngine) runPSQL(ctx context.Context, databaseName string, statements ...string) error {
	args := []string{"-u", "postgres", "--", "psql"}
	if databaseName != "" {
		args = append(args, "-d", databaseName, "-c", ownSessionSQL)
	}
	args = append(args, "-v", "ON_ERROR_STOP=1")
	for _, sql := range statements {
		args = append(args, "-c", sql)
	}
	result, err := e.exec.Run(ctx, "runuser", args...)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("exit %d: %s", result.ExitCode, result.Stderr)
	}
	return nil
}

// runRolePSQL runs a role's DDL, which can carry its password, with the SQL
// on standard input (see errNoStdinExecutor). ON_ERROR_STOP keeps psql from
// running later statements after a failure, as -c would.
func (e *PostgreSQLEngine) runRolePSQL(ctx context.Context, sql string) error {
	// The client must see exactly one intact DO block on stdin.
	if strings.IndexByte(sql, 0) >= 0 || strings.Count(sql, "$_phpanel_$") != 2 {
		return fmt.Errorf("invalid PostgreSQL role statement delimiter")
	}
	in, ok := e.exec.(platform.InputExecutor)
	if !ok {
		return errNoStdinExecutor
	}
	res, err := in.RunInput(ctx, sql, "runuser", "-u", "postgres", "--", "psql", "-X", "-q",
		"-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=sqlstate")
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		if m := psqlErrorCodeRe.FindStringSubmatch(res.Stderr); m != nil {
			return fmt.Errorf("exit %d: SQLSTATE %s", res.ExitCode, m[1])
		}
		return fmt.Errorf("exit %d", res.ExitCode)
	}
	return nil
}

func (e *PostgreSQLEngine) databaseExists(ctx context.Context, name string) (bool, error) {
	sql := fmt.Sprintf("SELECT 1 FROM pg_database WHERE datname=%s;", QuoteValuePG(name))
	args := []string{"-u", "postgres", "--", "psql", "-t", "-A", "-c", sql}
	result, err := e.exec.Run(ctx, "runuser", args...)
	if err != nil {
		return false, err
	}
	if result.ExitCode != 0 {
		return false, fmt.Errorf("exit %d: %s", result.ExitCode, result.Stderr)
	}
	return strings.TrimSpace(result.Stdout) == "1", nil
}

func containsPrivilege(privileges []string, privilege string) bool {
	for _, p := range privileges {
		if p == privilege {
			return true
		}
	}
	return false
}

func postgresqlTablePrivileges(privileges []string) []string {
	var out []string
	for _, p := range privileges {
		switch p {
		case "SELECT", "INSERT", "UPDATE", "DELETE":
			out = append(out, p)
		}
	}
	return out
}
