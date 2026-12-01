package db

import (
	"context"
	"errors"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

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
