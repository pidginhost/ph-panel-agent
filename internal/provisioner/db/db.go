package db

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// ConflictKey is the comparable form used by ObjectsConflict. Exact
// ownership still requires the original spelling of a database name.
func (obj Object) ConflictKey() Object {
	k := keyFor(obj.Engine, obj.Kind, obj.Name)
	return Object{Engine: k.family, Kind: k.kind, Name: k.name}
}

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

// Provision drops the tenant's removed users and databases and syncs the
// ones it has. A removal is retried on every pass until it works, so one that
// keeps failing must not stop the sync.
func (p *Provisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}
	dropErr := p.drop(ctx, tenant.RemovedDatabaseUsers, tenant.RemovedDatabases, tenant, result)
	if err := errors.Join(dropErr, p.sync(ctx, tenant, result)); err != nil {
		return nil, err
	}
	return result, nil
}

func (p *Provisioner) sync(ctx context.Context, tenant *provisioner.TenantInfo, result *provisioner.Result) error {
	previousByName := make(map[string]provisioner.DatabaseInfo, len(tenant.PreviousDatabases))
	for _, dbInfo := range tenant.PreviousDatabases {
		previousByName[dbInfo.Name] = dbInfo
	}
	previousUsersByKey := make(map[string]provisioner.DatabaseUserInfo, len(tenant.PreviousDatabaseUsers))
	for _, user := range tenant.PreviousDatabaseUsers {
		// Grants on a dropped database went with it: there is nothing left to
		// connect to and revoke them in.
		user.Grants = slices.DeleteFunc(slices.Clone(user.Grants), func(g provisioner.DatabaseGrantInfo) bool {
			return slices.ContainsFunc(tenant.RemovedDatabases, func(d provisioner.DatabaseInfo) bool {
				return d.Name == g.DatabaseName && Family(d.Engine) == Family(user.Engine)
			})
		})
		previousUsersByKey[databaseUserKey(user)] = user
	}

	for _, dbInfo := range tenant.Databases {
		engine, err := p.engineFor(dbInfo.Engine)
		if err != nil {
			return err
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
			return fmt.Errorf("sync database %q: %w", dbInfo.Name, err)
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
			return err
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
			return fmt.Errorf("sync database user %q: %w", user.Username, err)
		}
		if changed {
			result.Changed++
			result.Messages = append(result.Messages, "database user synced: "+user.Username)
		}
	}

	return nil
}

// drop drops users, then databases, so a user is gone before a database it
// was granted on. It attempts every drop and returns the failures together.
// A login that kept still needs, or that a later database in the list owns,
// is left alone: one login can own several databases of a tenant.
func (p *Provisioner) drop(ctx context.Context, users []provisioner.DatabaseUserInfo, databases []provisioner.DatabaseInfo, kept *provisioner.TenantInfo, result *provisioner.Result) error {
	needed := map[holdingKey]int{}
	for _, d := range slices.Concat(kept.Databases, databases) {
		needed[keyFor(d.Engine, KindUser, d.Username)]++
	}
	for _, u := range kept.DatabaseUsers {
		needed[keyFor(u.Engine, KindUser, u.Username)]++
	}

	var errs []error
	for _, user := range users {
		if needed[keyFor(user.Engine, KindUser, user.Username)] > 0 {
			continue
		}
		engine, err := p.engineFor(user.Engine)
		if err == nil {
			err = engine.DropDatabaseUser(ctx, user)
		}
		switch {
		case errors.Is(err, ErrReplicaSkip):
			result.Messages = append(result.Messages, "database user drop skipped on replica: "+user.Username)
		case err != nil:
			errs = append(errs, fmt.Errorf("drop database user %q: %w", user.Username, err))
		default:
			result.Changed++
			result.Messages = append(result.Messages, "database user dropped: "+user.Username)
		}
	}
	for _, d := range databases {
		owner := keyFor(d.Engine, KindUser, d.Username)
		if needed[owner]--; needed[owner] > 0 {
			d.Username = ""
		}
		engine, err := p.engineFor(d.Engine)
		if err == nil {
			err = engine.DropDatabase(ctx, d)
		}
		switch {
		case errors.Is(err, ErrReplicaSkip):
			result.Messages = append(result.Messages, "database drop skipped on replica: "+d.Name)
		case err != nil:
			// A later drop must not remove the owner of a database that
			// may still be serving connections.
			needed[owner]++
			errs = append(errs, fmt.Errorf("drop database %q: %w", d.Name, err))
		default:
			result.Changed++
			result.Messages = append(result.Messages, "database dropped: "+d.Name)
		}
	}
	return errors.Join(errs...)
}

// Deprovision drops all of the tenant's users and databases.
func (p *Provisioner) Deprovision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}
	if err := p.drop(ctx, tenant.DatabaseUsers, tenant.Databases, &provisioner.TenantInfo{}, result); err != nil {
		return nil, err
	}
	return result, nil
}

// Suspend leaves the tenant's databases and users as they are, but drops the
// ones it removed: a successful pass releases their names, and a user left
// behind would keep its password and grants.
func (p *Provisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	result := &provisioner.Result{}
	if err := p.drop(ctx, tenant.RemovedDatabaseUsers, tenant.RemovedDatabases, tenant, result); err != nil {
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
