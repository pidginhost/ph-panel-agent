package db

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// errNoStdinExecutor refuses SQL that would otherwise have to go on argv.
var errNoStdinExecutor = errors.New("executor cannot pass SQL on standard input")

// SQL that can carry a password goes to the client on standard input,
// because every local user can read argv through /proc. Its failures keep
// only the error code the client prints: the message can quote the
// statement. MariaDB 11 echoes the failing statement before its
// "ERROR 1396 (HY000) at line 1: ..." line; psql with VERBOSITY=sqlstate
// prints "ERROR:  42710" alone.
var (
	mariadbErrorCodeRe = regexp.MustCompile(`(?m)^ERROR \d{4,5} \([0-9A-Z]{5}\)`)
	psqlErrorCodeRe    = regexp.MustCompile(`(?m)^(?:psql:\S+ )?(?:ERROR|FATAL|PANIC):\s+([0-9A-Z]{5})$`)
)

// MariaDBClientMessage drops any statement the client echoed between
// separators and keeps the diagnostics after it. Use it only where the
// tenant who wrote the SQL reads the error.
func MariaDBClientMessage(stderr string) string {
	const separator = "--------------\n"
	if i := strings.LastIndex(stderr, separator); i >= 0 {
		stderr = stderr[i+len(separator):]
	}
	return strings.TrimSpace(stderr)
}

// MariaDBErrorCode returns only a bounded server code. Ignore any statement
// echoed between separators, including lines that resemble diagnostics.
func MariaDBErrorCode(stderr string) string {
	if code := mariadbErrorCodeRe.FindString(MariaDBClientMessage(stderr)); code != "" {
		return code
	}
	return "client error"
}

// ErrReplicaSkip is returned by an engine method when the node is a
// streaming replica and the DDL must not run locally. The leader applies
// the DDL and replication carries it to the replica, so this is a normal,
// non-fatal outcome: the Provisioner treats it as a skip (no Changed
// increment, no failure) rather than an error.
var ErrReplicaSkip = errors.New("db: node is a replica, DDL deferred to replication")

type Engine interface {
	// SyncDatabase and SyncDatabaseUser report whether they changed
	// anything on the server. The reconciler re-applies desired state on
	// every tick and reads a non-zero Changed as drift it corrected, so
	// an engine that always answered true would make a converged node
	// emit a drift event forever. The DDL itself stays idempotent; only
	// the answer is narrower.
	SyncDatabase(ctx context.Context, desired provisioner.DatabaseInfo, previous *provisioner.DatabaseInfo) (bool, error)
	DropDatabase(ctx context.Context, db provisioner.DatabaseInfo) error
	SyncDatabaseUser(ctx context.Context, desired provisioner.DatabaseUserInfo, previous *provisioner.DatabaseUserInfo) (bool, error)
	DropDatabaseUser(ctx context.Context, user provisioner.DatabaseUserInfo) error
	// ObjectExists reports whether a database (KindDatabase) or a login
	// user/role (KindUser) with this name exists on the server. A
	// leader-guarded engine returns ErrReplicaSkip on a streaming replica.
	ObjectExists(ctx context.Context, kind, name string) (bool, error)
}
