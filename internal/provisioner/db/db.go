package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// Provisioner dispatches database provisioning requests to engine-specific
// backends (MariaDB, PostgreSQL) keyed by the DatabaseInfo.Engine field.
type Provisioner struct {
	engines map[string]Engine
}

// options holds construction-time tuning for the Provisioner's engines.
type options struct {
	pgLeaderGuard bool
}

// Option configures NewProvisioner.
type Option func(*options)

// WithPostgreSQLLeaderGuard enables the Patroni leader-guard on the
// PostgreSQL engine: on a streaming replica the engine probes
// pg_is_in_recovery() and skips DDL (replication carries it from the
// leader). Off by default so single-node PostgreSQL behaviour is
// unchanged. Set on nodes that are members of a Patroni cluster.
func WithPostgreSQLLeaderGuard() Option {
	return func(o *options) { o.pgLeaderGuard = true }
}

// NewProvisioner constructs a Provisioner from a map of Executors keyed by
// engine name. Recognised keys: "mariadb", "mysql" (alias for mariadb),
// "postgresql".
func NewProvisioner(executors map[string]platform.Executor, opts ...Option) *Provisioner {
	var cfg options
	for _, opt := range opts {
		opt(&cfg)
	}
	engines := make(map[string]Engine, len(executors))
	for name, exec := range executors {
		switch name {
		case "mariadb", "mysql":
			engines["mariadb"] = NewMariaDBEngine(exec)
			engines["mysql"] = engines["mariadb"]
		case "postgresql":
			pg := NewPostgreSQLEngine(exec)
			if cfg.pgLeaderGuard {
				pg = pg.WithLeaderGuard()
			}
			engines["postgresql"] = pg
		}
	}
	return &Provisioner{engines: engines}
}

func (p *Provisioner) Name() string { return "db" }

// Provision creates databases listed in tenant.Databases and drops those in
// tenant.RemovedDatabases.
func (p *Provisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}
	previousByName := make(map[string]provisioner.DatabaseInfo, len(tenant.PreviousDatabases))
	for _, dbInfo := range tenant.PreviousDatabases {
		previousByName[dbInfo.Name] = dbInfo
	}
	previousUsersByKey := make(map[string]provisioner.DatabaseUserInfo, len(tenant.PreviousDatabaseUsers))
	for _, user := range tenant.PreviousDatabaseUsers {
		previousUsersByKey[databaseUserKey(user)] = user
	}

	if err := p.dropRemoved(ctx, tenant, result); err != nil {
		return nil, err
	}

	for _, dbInfo := range tenant.Databases {
		engine, err := p.engineFor(dbInfo.Engine)
		if err != nil {
			return nil, err
		}
		var previous *provisioner.DatabaseInfo
		if prev, ok := previousByName[dbInfo.Name]; ok {
			previous = &prev
		}
		changed, err := engine.SyncDatabase(ctx, dbInfo, previous)
		if err != nil {
			if errors.Is(err, ErrReplicaSkip) {
				result.Messages = append(result.Messages, "database sync skipped on replica: "+dbInfo.Name)
				continue
			}
			return nil, fmt.Errorf("sync database %q: %w", dbInfo.Name, err)
		}
		// The DDL is idempotent, so only a database, role, owner or
		// password that actually differed is drift. Counting the re-apply
		// made the reconciler emit a drift event on every tick.
		if changed {
			result.Changed++
			result.Messages = append(result.Messages, "database synced: "+dbInfo.Name)
		}
	}

	for _, user := range tenant.DatabaseUsers {
		engine, err := p.engineFor(user.Engine)
		if err != nil {
			return nil, err
		}
		var previous *provisioner.DatabaseUserInfo
		if prev, ok := previousUsersByKey[databaseUserKey(user)]; ok {
			previous = &prev
		}
		changed, err := engine.SyncDatabaseUser(ctx, user, previous)
		if err != nil {
			if errors.Is(err, ErrReplicaSkip) {
				result.Messages = append(result.Messages, "database user sync skipped on replica: "+user.Username)
				continue
			}
			return nil, fmt.Errorf("sync database user %q: %w", user.Username, err)
		}
		if changed {
			result.Changed++
			result.Messages = append(result.Messages, "database user synced: "+user.Username)
		}
	}

	return result, nil
}

// dropRemoved drops tenant.RemovedDatabaseUsers, then tenant.RemovedDatabases,
// so a user is gone before a database it was granted on.
func (p *Provisioner) dropRemoved(ctx context.Context, tenant *provisioner.TenantInfo, result *provisioner.Result) error {
	for _, removed := range tenant.RemovedDatabaseUsers {
		engine, err := p.engineFor(removed.Engine)
		if err != nil {
			return err
		}
		if err := engine.DropDatabaseUser(ctx, removed); err != nil {
			if errors.Is(err, ErrReplicaSkip) {
				result.Messages = append(result.Messages, "database user drop skipped on replica: "+removed.Username)
				continue
			}
			return fmt.Errorf("drop removed database user %q: %w", removed.Username, err)
		}
		result.Changed++
		result.Messages = append(result.Messages, "database user dropped: "+removed.Username)
	}

	for _, removed := range tenant.RemovedDatabases {
		engine, err := p.engineFor(removed.Engine)
		if err != nil {
			return err
		}
		if err := engine.DropDatabase(ctx, removed); err != nil {
			if errors.Is(err, ErrReplicaSkip) {
				result.Messages = append(result.Messages, "database drop skipped on replica: "+removed.Name)
				continue
			}
			return fmt.Errorf("drop removed database %q: %w", removed.Name, err)
		}
		result.Changed++
		result.Messages = append(result.Messages, "database dropped: "+removed.Name)
	}
	return nil
}

// Deprovision drops all databases listed in tenant.Databases.
func (p *Provisioner) Deprovision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}

	for _, user := range tenant.DatabaseUsers {
		engine, err := p.engineFor(user.Engine)
		if err != nil {
			return nil, err
		}
		if err := engine.DropDatabaseUser(ctx, user); err != nil {
			if errors.Is(err, ErrReplicaSkip) {
				result.Messages = append(result.Messages, "database user drop skipped on replica: "+user.Username)
				continue
			}
			return nil, fmt.Errorf("drop database user %q: %w", user.Username, err)
		}
		result.Changed++
		result.Messages = append(result.Messages, "database user dropped: "+user.Username)
	}

	for _, dbInfo := range tenant.Databases {
		engine, err := p.engineFor(dbInfo.Engine)
		if err != nil {
			return nil, err
		}
		if err := engine.DropDatabase(ctx, dbInfo); err != nil {
			if errors.Is(err, ErrReplicaSkip) {
				result.Messages = append(result.Messages, "database drop skipped on replica: "+dbInfo.Name)
				continue
			}
			return nil, fmt.Errorf("drop database %q: %w", dbInfo.Name, err)
		}
		result.Changed++
		result.Messages = append(result.Messages, "database dropped: "+dbInfo.Name)
	}

	return result, nil
}

// Suspend leaves the tenant's databases and users as they are, but drops the
// ones it removed: a successful pass releases their names, and a user left
// behind would keep its password and grants.
func (p *Provisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}
	if err := p.dropRemoved(ctx, tenant, result); err != nil {
		return nil, err
	}
	return result, nil
}

func (p *Provisioner) Resume(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.Provision(ctx, tenant)
}

func (p *Provisioner) Validate(_ context.Context) error {
	if len(p.engines) == 0 {
		return fmt.Errorf("no database engines configured")
	}
	return nil
}

func (p *Provisioner) engineFor(engineName string) (Engine, error) {
	e, ok := p.engines[engineName]
	if !ok {
		return nil, fmt.Errorf("unsupported database engine %q", engineName)
	}
	return e, nil
}
