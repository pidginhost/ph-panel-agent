// Package backup runs the per-tenant restic snapshot lifecycle on
// the agent: dump tenant databases, snapshot /home/<user> + dump
// dir into a per-node restic repo on S3, restore symmetrically,
// forget on retention sweep.
//
// The package shells out to the restic CLI through
// platform.Executor — same envelope as nginx/dovecot/postfix
// provisioning, identical mock-friendly interface, identical
// auditable command record.
package backup

import "time"

// TenantSpec describes the tenant to back up or restore. The
// caller (provisioning handler) builds it from DesiredState +
// the panel-pushed BackupTenantRequest.
type TenantSpec struct {
	// ID is the tenant uuid. Used as restic tag value
	// (`tenant=<id>`) and as the per-tenant stage subdirectory
	// name so a concurrent run for tenant B can't collide with
	// tenant A's stage even if both fire from the same parent
	// goroutine.
	ID string

	// Username is the posix account name. Drives the stage
	// directory layout (`<stage>/<username>/`) and identifies
	// /home/<username> as the path the snapshot covers.
	Username string

	// HomeDir is the absolute path to /home/<username>. Carried
	// explicitly so the runner does not assume the home base
	// (some operators run /srv/users/<username>); the panel
	// pushes whatever DesiredState carries.
	HomeDir string

	// Databases lists every tenant DB the runner must dump
	// before kicking restic. Each entry produces a single dump
	// file under the stage dir.
	Databases []DatabaseRef

	// RetentionClass is "daily" | "weekly" | "monthly". Lands
	// as a restic tag (`retention=<class>`) so the panel's
	// retention sweep can filter snapshots without a catalog
	// lookup.
	RetentionClass string

	// CatalogID is the panel-side row uuid the agent echoes
	// in the result so the panel marks the right row.
	CatalogID string
}

// DatabaseRef names one tenant database to dump or reload. Every
// client that reads or writes its data runs as the tenant's own
// system account and connects with the database's own login, never
// as root or a server superuser: the tenant controls every name,
// comment and row in the database, and the clients act on
// meta-commands read from a dump.
type DatabaseRef struct {
	// Name is the DB / schema name.
	Name string
	// Engine is "mariadb" | "mysql" | "postgresql".
	Engine string
	// Username and Password are the database's own login, cached
	// in desired state. A database without a cached password
	// cannot be dumped or reloaded.
	Username string
	Password string
}

// Result captures the outcome of a BackupTenant call. Echoed
// back into the proto reply by the handler.
type Result struct {
	SnapshotID string
	Bytes      int64
	SHA256     string
	StartedAt  time.Time
	FinishedAt time.Time
}
