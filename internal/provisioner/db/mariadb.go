package db

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// MariaDBEngine provisions databases and users on a MariaDB/MySQL instance
// using the canonical `mariadb` CLI binary with safe SQL escaping. The
// legacy `mysql` symlink is deprecated on MariaDB 11+ and slated for
// removal, so the client is invoked by its native name (present since
// MariaDB 10.5).
type MariaDBEngine struct {
	exec platform.Executor
}

// createUserLocked creates the login %s with a hash no password matches. A bare
// CREATE USER would leave a login every local account could use.
const createUserLocked = "CREATE USER IF NOT EXISTS %s@'localhost' IDENTIFIED VIA mysql_native_password USING 'invalid';"

// NewMariaDBEngine creates a MariaDBEngine backed by the given Executor.
func NewMariaDBEngine(exec platform.Executor) *MariaDBEngine {
	return &MariaDBEngine{exec: exec}
}

// SyncDatabase reconciles the database, password, and grants.
func (e *MariaDBEngine) SyncDatabase(ctx context.Context, desired provisioner.DatabaseInfo, previous *provisioner.DatabaseInfo) (bool, error) {
	if err := ValidateIdentifier(FamilyMariaDB, desired.Name); err != nil {
		return false, fmt.Errorf("mariadb SyncDatabase: %w", err)
	}
	if err := ValidateUserIdentifier(FamilyMariaDB, desired.Username); err != nil {
		return false, fmt.Errorf("mariadb SyncDatabase: %w", err)
	}
	if previous != nil && previous.Engine != "" && previous.Engine != desired.Engine {
		return false, fmt.Errorf("mariadb SyncDatabase %q: engine change from %q to %q is not supported in-place", desired.Name, previous.Engine, desired.Engine)
	}
	renamedOwner := previous != nil && previous.Username != "" && previous.Username != desired.Username
	if renamedOwner {
		if err := ValidateUserIdentifier(FamilyMariaDB, previous.Username); err != nil {
			return false, fmt.Errorf("mariadb SyncDatabase: %w", err)
		}
	}

	dbIdent := QuoteIdentMySQL(desired.Name)
	userVal := QuoteValueMySQL(desired.Username)
	// Older agents left grants that must go: one under the bare database
	// name, a wildcard pattern that can match another tenant's database,
	// and one on performance_schema, which shows every session's
	// statements. Every pass revokes them once the escaped grant is in
	// place.
	escaped := grantPatternEscaper.Replace(desired.Name)
	legacy := []string{performanceSchema}
	if escaped != desired.Name {
		legacy = append(legacy, desired.Name)
	}

	// CREATE ... IF NOT EXISTS reports nothing usable, so ask first
	// whether the objects are already there. Without this the reconciler
	// counts every idempotent re-apply as drift it corrected.
	dbExisted, err := e.objectExists(ctx, "SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = "+QuoteValueMySQL(desired.Name))
	if err != nil {
		return false, fmt.Errorf("mariadb SyncDatabase %q: %w", desired.Name, err)
	}
	userExisted, err := e.objectExists(ctx, "SELECT 1 FROM mysql.user WHERE User = "+userVal+" AND Host = 'localhost'")
	if err != nil {
		return false, fmt.Errorf("mariadb SyncDatabase %q: %w", desired.Name, err)
	}
	stale, err := e.heldGrants(ctx, desired.Username, legacy...)
	if err != nil {
		return false, fmt.Errorf("mariadb SyncDatabase %q: %w", desired.Name, err)
	}
	var oldGrants []string
	if renamedOwner {
		if oldGrants, err = e.heldGrants(ctx, previous.Username, append(legacy, escaped)...); err != nil {
			return false, fmt.Errorf("mariadb SyncDatabase %q: %w", desired.Name, err)
		}
	}

	// "Empty" or "digest" passwords mean "do not rotate":
	//   - Empty: legacy code paths that don't carry credentials.
	//   - "sha256:<hex>": the agent's own state store digests
	//     secrets at write time (orchestrator/state.go::stripSecrets)
	//     so a leaked state file doesn't leak passwords. When the
	//     orchestrator re-Provisions from disk on Resume / restart,
	//     desired.Password becomes that digest. ALTER USER with the
	//     digest as the password silently breaks consumers that hold
	//     the original (e.g. WordPress wp-config.php). Skip rotation
	//     entirely in both cases — the password the user already has
	//     stays valid.
	pwLooksLikeDigest := strings.HasPrefix(desired.Password, "sha256:")
	rotatePassword := desired.Password != "" && !pwLooksLikeDigest &&
		(passwordRotated(previous, desired.Password) || renamedOwner)
	parts := []string{
		fmt.Sprintf("CREATE DATABASE IF NOT EXISTS %s;", dbIdent),
	}
	if desired.Password != "" && !pwLooksLikeDigest {
		passVal := QuoteValueMySQL(desired.Password)
		parts = append(parts, fmt.Sprintf("CREATE USER IF NOT EXISTS %s@'localhost' IDENTIFIED BY %s;", userVal, passVal))
		if rotatePassword {
			parts = append(parts, fmt.Sprintf("ALTER USER %s@'localhost' IDENTIFIED BY %s;", userVal, passVal))
		}
	} else {
		parts = append(parts, fmt.Sprintf(createUserLocked, userVal))
	}
	parts = append(parts, ownerGrantSQL(desired.Name, userVal, stale)...)
	for _, pattern := range oldGrants {
		parts = append(parts, revokeGrantSQL(pattern, QuoteValueMySQL(previous.Username)))
	}
	parts = append(parts, "FLUSH PRIVILEGES;")

	if err := e.run(ctx, strings.Join(parts, " ")); err != nil {
		return false, fmt.Errorf("mariadb SyncDatabase %q: %w", desired.Name, err)
	}
	return !dbExisted || !userExisted || renamedOwner || rotatePassword || len(stale) > 0, nil
}

// ownerGrantSQL installs the literal grant before withdrawing any wildcard.
func ownerGrantSQL(name, userVal string, stale []string) []string {
	parts := []string{fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO %s@'localhost';", QuoteGrantDatabaseMySQL(name), userVal)}
	for _, pattern := range stale {
		parts = append(parts, revokeGrantSQL(pattern, userVal))
	}
	return parts
}

// ReconcileSharedGrants repairs legacy grants for an admitted shared app
// database. Cached app credentials need no rotation and a missing database
// or login must never be recreated by this pass.
func (p *Provisioner) ReconcileSharedGrants(ctx context.Context, tenantID string) (bool, error) {
	engine, ok := p.engines[FamilyMariaDB].(*MariaDBEngine)
	if !ok {
		return false, fmt.Errorf("shared database requires MariaDB")
	}
	name := SharedDatabaseName(tenantID)
	if err := ValidateIdentifier(FamilyMariaDB, name); err != nil {
		return false, err
	}
	stale, err := engine.heldGrants(ctx, name, performanceSchema, name)
	if err != nil {
		return false, fmt.Errorf("probe shared database grants: %w", err)
	}
	if len(stale) == 0 {
		return false, nil
	}
	user := QuoteValueMySQL(name)
	var parts []string
	if slices.Contains(stale, name) {
		parts = ownerGrantSQL(name, user, stale)
	} else {
		parts = []string{revokeGrantSQL(performanceSchema, user)}
	}
	parts = append(parts, "FLUSH PRIVILEGES;")
	if err := engine.run(ctx, strings.Join(parts, " ")); err != nil {
		return false, fmt.Errorf("replace shared database grants: %w", err)
	}
	return true, nil
}

// DropDatabase drops the database, every login's grants on it and its
// associated user. MariaDB keeps the grants of a dropped database, and they
// would apply to whoever creates the name next.
func (e *MariaDBEngine) DropDatabase(ctx context.Context, info provisioner.DatabaseInfo) error {
	if err := ValidateIdentifier(FamilyMariaDB, info.Name); err != nil {
		return fmt.Errorf("mariadb DropDatabase: %w", err)
	}

	dbIdent := QuoteIdentMySQL(info.Name)
	sql := fmt.Sprintf("DROP DATABASE IF EXISTS %s; DELETE FROM mysql.db WHERE Host = 'localhost' AND Db IN (%s, %s);",
		dbIdent, QuoteValueMySQL(grantPatternEscaper.Replace(info.Name)), QuoteValueMySQL(info.Name))
	if info.Username != "" {
		if err := ValidateUserIdentifier(FamilyMariaDB, info.Username); err != nil {
			return fmt.Errorf("mariadb DropDatabase: %w", err)
		}
		sql += fmt.Sprintf(" DROP USER IF EXISTS %s@'localhost';", QuoteValueMySQL(info.Username))
	}
	sql += " FLUSH PRIVILEGES;"

	if err := e.run(ctx, sql); err != nil {
		return fmt.Errorf("mariadb DropDatabase %q: %w", info.Name, err)
	}
	return nil
}

// SyncDatabaseUser reconciles a tenant-managed MariaDB/MySQL user and
// its database-scoped grants.
func (e *MariaDBEngine) SyncDatabaseUser(ctx context.Context, desired provisioner.DatabaseUserInfo, previous *provisioner.DatabaseUserInfo) (bool, error) {
	if err := validateDatabaseUser(FamilyMariaDB, desired); err != nil {
		return false, fmt.Errorf("mariadb SyncDatabaseUser: %w", err)
	}
	if previous != nil {
		if err := validateDatabaseUser(FamilyMariaDB, *previous); err != nil {
			return false, fmt.Errorf("mariadb SyncDatabaseUser previous state: %w", err)
		}
	}
	grantsChanged, err := grantsDiffer(previous, desired)
	if err != nil {
		return false, fmt.Errorf("mariadb SyncDatabaseUser %q: %w", desired.Username, err)
	}

	userVal := QuoteValueMySQL(desired.Username)
	userExisted, err := e.objectExists(ctx, "SELECT 1 FROM mysql.user WHERE User = "+userVal+" AND Host = 'localhost'")
	if err != nil {
		return false, fmt.Errorf("mariadb SyncDatabaseUser %q: %w", desired.Username, err)
	}
	pwLooksLikeDigest := strings.HasPrefix(desired.Password, "sha256:")
	rotatePassword := desired.Password != "" && !pwLooksLikeDigest && userPasswordRotated(previous, desired.Password)
	parts := []string{}
	if desired.Password != "" && !pwLooksLikeDigest {
		passVal := QuoteValueMySQL(desired.Password)
		parts = append(parts, fmt.Sprintf("CREATE USER IF NOT EXISTS %s@'localhost' IDENTIFIED BY %s;", userVal, passVal))
		if rotatePassword {
			parts = append(parts, fmt.Sprintf("ALTER USER %s@'localhost' IDENTIFIED BY %s;", userVal, passVal))
		}
	} else {
		parts = append(parts, fmt.Sprintf(createUserLocked, userVal))
	}
	parts = append(parts, fmt.Sprintf("REVOKE ALL PRIVILEGES, GRANT OPTION FROM %s@'localhost';", userVal))
	for _, grant := range desired.Grants {
		privileges, err := normalizedPrivileges(grant.Privileges)
		if err != nil {
			return false, fmt.Errorf("mariadb SyncDatabaseUser: %w", err)
		}
		if len(privileges) == 0 {
			continue
		}
		parts = append(parts, fmt.Sprintf(
			"GRANT %s ON %s.* TO %s@'localhost';",
			strings.Join(privileges, ", "),
			QuoteGrantDatabaseMySQL(grant.DatabaseName),
			userVal,
		))
	}
	parts = append(parts, "FLUSH PRIVILEGES;")

	if err := e.run(ctx, strings.Join(parts, " ")); err != nil {
		return false, fmt.Errorf("mariadb SyncDatabaseUser %q: %w", desired.Username, err)
	}
	return !userExisted || grantsChanged || rotatePassword, nil
}

// ObjectExists probes information_schema.SCHEMATA or mysql.user. Users are
// matched on Host 'localhost', the only host the agent creates them for.
func (e *MariaDBEngine) ObjectExists(ctx context.Context, kind, name string) (bool, error) {
	if err := ValidateName(name); err != nil {
		return false, fmt.Errorf("mariadb ObjectExists: %w", err)
	}
	switch kind {
	case KindDatabase:
		return e.objectExists(ctx, "SELECT 1 FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = "+QuoteValueMySQL(name))
	case KindUser:
		return e.objectExists(ctx, "SELECT 1 FROM mysql.user WHERE User = "+QuoteValueMySQL(name)+" AND Host = 'localhost'")
	default:
		return false, fmt.Errorf("mariadb ObjectExists: unknown kind %q", kind)
	}
}

// objectExists runs a single-row probe and reports whether it returned
// anything. -N -B keeps the output free of headers and box drawing so an
// empty result is an empty string.
func (e *MariaDBEngine) objectExists(ctx context.Context, query string) (bool, error) {
	res, err := e.exec.Run(ctx, "mariadb", "-N", "-B", "-e", query)
	if err != nil {
		return false, err
	}
	if res.ExitCode != 0 {
		return false, fmt.Errorf("probe: exit %d: %s", res.ExitCode, MariaDBErrorCode(res.Stderr))
	}
	return strings.TrimSpace(res.Stdout) != "", nil
}

// heldGrants returns the patterns among those given for which user@localhost
// holds a database-level grant row, compared exactly as mysql.db stores
// them.
func (e *MariaDBEngine) heldGrants(ctx context.Context, user string, patterns ...string) ([]string, error) {
	if len(patterns) == 0 {
		return nil, nil
	}
	quoted := make([]string, len(patterns))
	for i, pattern := range patterns {
		quoted[i] = QuoteValueMySQL(pattern)
	}
	// -r prints an escaped pattern's backslashes as stored.
	res, err := e.exec.Run(ctx, "mariadb", "-N", "-B", "-r", "-e",
		"SELECT Db FROM mysql.db WHERE User = "+QuoteValueMySQL(user)+" AND Host = 'localhost' AND Db IN ("+strings.Join(quoted, ", ")+")")
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("probe grants: exit %d: %s", res.ExitCode, MariaDBErrorCode(res.Stderr))
	}
	rows := strings.Split(res.Stdout, "\n")
	var held []string
	for _, pattern := range patterns {
		if slices.Contains(rows, pattern) {
			held = append(held, pattern)
		}
	}
	return held, nil
}

// performanceSchema is the schema older agents granted tenant logins SELECT
// on, for the slow-query view.
const performanceSchema = "performance_schema"

// revokeGrantSQL removes one database-level grant row, named by its stored
// pattern. MariaDB has no database-level "ALL PRIVILEGES, GRANT OPTION"
// form, and the agent never grants GRANT OPTION. On performance_schema root
// may revoke only SELECT, the one privilege it was granted with.
func revokeGrantSQL(pattern, userVal string) string {
	privileges := "ALL PRIVILEGES"
	if pattern == performanceSchema {
		privileges = "SELECT"
	}
	return fmt.Sprintf("REVOKE %s ON %s.* FROM %s@'localhost';", privileges, QuoteIdentMySQL(pattern), userVal)
}

// DropDatabaseUser drops a tenant-managed MariaDB/MySQL user.
func (e *MariaDBEngine) DropDatabaseUser(ctx context.Context, user provisioner.DatabaseUserInfo) error {
	if err := ValidateUserIdentifier(FamilyMariaDB, user.Username); err != nil {
		return fmt.Errorf("mariadb DropDatabaseUser: %w", err)
	}
	sql := fmt.Sprintf("DROP USER IF EXISTS %s@'localhost'; FLUSH PRIVILEGES;", QuoteValueMySQL(user.Username))
	if err := e.run(ctx, sql); err != nil {
		return fmt.Errorf("mariadb DropDatabaseUser %q: %w", user.Username, err)
	}
	return nil
}

// run executes agent-built DDL as the server superuser, with the SQL on
// standard input (see errNoStdinExecutor). The client stops at the first
// failing statement, as it does with -e.
func (e *MariaDBEngine) run(ctx context.Context, sql string) error {
	// stdin, unlike argv, can carry a NUL that a client may truncate.
	if strings.IndexByte(sql, 0) >= 0 {
		return fmt.Errorf("invalid MariaDB statement: embedded NUL")
	}
	in, ok := e.exec.(platform.InputExecutor)
	if !ok {
		return errNoStdinExecutor
	}
	res, err := in.RunInput(ctx, sql, "mariadb")
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("exit %d: %s", res.ExitCode, MariaDBErrorCode(res.Stderr))
	}
	return nil
}
