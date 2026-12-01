package db

import (
	"context"
	"fmt"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// MariaDBEngine provisions databases and users on a MariaDB/MySQL instance
// using the canonical `mariadb` CLI binary with safe SQL escaping. The
// legacy `mysql` symlink is deprecated on MariaDB 11+ and slated for
// removal, so the client is invoked by its native name (present since
// MariaDB 10.5).
type MariaDBEngine struct {
	exec platform.Executor
}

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

	dbIdent := QuoteIdentMySQL(desired.Name)
	userVal := QuoteValueMySQL(desired.Username)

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
	renamedOwner := previous != nil && previous.Username != "" && previous.Username != desired.Username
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
		parts = append(parts,
			fmt.Sprintf("CREATE USER IF NOT EXISTS %s@'localhost';", userVal),
		)
	}
	parts = append(parts,
		fmt.Sprintf("GRANT ALL PRIVILEGES ON %s.* TO %s@'localhost';", dbIdent, userVal),
		// The db-manager "slow queries" tab runs against
		// performance_schema.events_statements_summary_by_digest under
		// the tenant credentials. Without this read-only grant the
		// query fails with MariaDB 1142 and the panel surfaces it as
		// "agent_call_failed". The grant is read-only on the system
		// schema and only exposes statistics for the tenant's own
		// schema (the WHERE SCHEMA_NAME='<db>' filter in the agent
		// query keeps it that way).
		fmt.Sprintf("GRANT SELECT ON performance_schema.* TO %s@'localhost';", userVal),
		"FLUSH PRIVILEGES;",
	)
	sql := strings.Join(parts, " ")
	if previous != nil && previous.Username != "" && previous.Username != desired.Username {
		if err := ValidateUserIdentifier(FamilyMariaDB, previous.Username); err != nil {
			return false, fmt.Errorf("mariadb SyncDatabase: %w", err)
		}
		oldUserVal := QuoteValueMySQL(previous.Username)
		sql += fmt.Sprintf(
			"REVOKE ALL PRIVILEGES, GRANT OPTION ON %s.* FROM %s@'localhost'; FLUSH PRIVILEGES;",
			dbIdent,
			oldUserVal,
		)
	}

	result, err := e.exec.Run(ctx, "mariadb", "-e", sql)
	if err != nil {
		return false, fmt.Errorf("mariadb SyncDatabase %q: %w", desired.Name, err)
	}
	if result.ExitCode != 0 {
		return false, fmt.Errorf("mariadb SyncDatabase %q: exit %d: %s", desired.Name, result.ExitCode, result.Stderr)
	}
	return !dbExisted || !userExisted || renamedOwner || rotatePassword, nil
}

// DropDatabase drops the database and its associated user.
func (e *MariaDBEngine) DropDatabase(ctx context.Context, info provisioner.DatabaseInfo) error {
	if err := ValidateIdentifier(FamilyMariaDB, info.Name); err != nil {
		return fmt.Errorf("mariadb DropDatabase: %w", err)
	}

	dbIdent := QuoteIdentMySQL(info.Name)
	sql := fmt.Sprintf("DROP DATABASE IF EXISTS %s;", dbIdent)
	if info.Username != "" {
		if err := ValidateUserIdentifier(FamilyMariaDB, info.Username); err != nil {
			return fmt.Errorf("mariadb DropDatabase: %w", err)
		}
		sql += fmt.Sprintf("DROP USER IF EXISTS %s@'localhost'; FLUSH PRIVILEGES;", QuoteValueMySQL(info.Username))
	}

	result, err := e.exec.Run(ctx, "mariadb", "-e", sql)
	if err != nil {
		return fmt.Errorf("mariadb DropDatabase %q: %w", info.Name, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("mariadb DropDatabase %q: exit %d: %s", info.Name, result.ExitCode, result.Stderr)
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
		parts = append(parts, fmt.Sprintf("CREATE USER IF NOT EXISTS %s@'localhost';", userVal))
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
			QuoteIdentMySQL(grant.DatabaseName),
			userVal,
		))
	}
	parts = append(parts, "FLUSH PRIVILEGES;")

	result, err := e.exec.Run(ctx, "mariadb", "-e", strings.Join(parts, " "))
	if err != nil {
		return false, fmt.Errorf("mariadb SyncDatabaseUser %q: %w", desired.Username, err)
	}
	if result.ExitCode != 0 {
		return false, fmt.Errorf("mariadb SyncDatabaseUser %q: exit %d: %s", desired.Username, result.ExitCode, result.Stderr)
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
		return false, fmt.Errorf("probe: exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return strings.TrimSpace(res.Stdout) != "", nil
}

// DropDatabaseUser drops a tenant-managed MariaDB/MySQL user.
func (e *MariaDBEngine) DropDatabaseUser(ctx context.Context, user provisioner.DatabaseUserInfo) error {
	if err := ValidateUserIdentifier(FamilyMariaDB, user.Username); err != nil {
		return fmt.Errorf("mariadb DropDatabaseUser: %w", err)
	}
	sql := fmt.Sprintf("DROP USER IF EXISTS %s@'localhost'; FLUSH PRIVILEGES;", QuoteValueMySQL(user.Username))
	result, err := e.exec.Run(ctx, "mariadb", "-e", sql)
	if err != nil {
		return fmt.Errorf("mariadb DropDatabaseUser %q: %w", user.Username, err)
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("mariadb DropDatabaseUser %q: exit %d: %s", user.Username, result.ExitCode, result.Stderr)
	}
	return nil
}
