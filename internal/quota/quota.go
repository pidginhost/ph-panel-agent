// Package quota enforces and reports per-tenant disk quotas on the
// tenant home base. The concrete mechanism depends on the filesystem
// backing that base: ext4/xfs use the Linux VFS quota subsystem
// (VFSQuota), ZFS uses dataset-per-tenant refquota (ZFSQuota). A
// Backend is selected at startup by DetectFilesystem so the system
// provisioner, host bootstrap, and usage reporter all converge quota
// state through one seam regardless of the underlying filesystem.
package quota

import "context"

// TenantRef is the minimal tenant identity a quota backend needs to
// enforce and report a per-tenant cap. It is a value type so backends
// cannot mutate caller state.
type TenantRef struct {
	// Username is the Linux account name; the VFS backend keys
	// repquota output by it and the ZFS backend derives the per-tenant
	// dataset name from it.
	Username string
	// UID is the resolved numeric user id. Required by the VFS backend
	// (setquota -u) and used by the ZFS backend for ownership.
	UID int
	// GID is the resolved primary group id. The ZFS backend uses it
	// with UID when repairing the dataset mountpoint owner.
	GID int
	// HomeDir is the absolute tenant home path (e.g. /home/alice). The
	// ZFS backend maps it to the dataset mountpoint.
	HomeDir string
}

// Backend enforces and reports per-tenant disk quotas. Every method
// must be idempotent: the agent is a desired-state reconciler and
// re-runs the full converge (including EnsureReady, EnsureTenant, and
// SetQuota) on each push and on drift repair.
type Backend interface {
	// Name is a short stable identifier for logs and bootstrap
	// validation ("vfsquota", "zfs").
	Name() string

	// EnsureReady prepares the quota subsystem on the home base. Called
	// once from host bootstrap. The VFS backend enables usrquota and
	// activates quotaon; the ZFS backend verifies the home base is a
	// dataset that can carry refquota.
	EnsureReady(ctx context.Context) error

	// EnsureTenant ensures the per-tenant quota container exists. It
	// runs before the tenant user and home directory are created, so
	// the ZFS backend can create and mount the dataset the home dir
	// lands on. The VFS backend has no per-tenant container and returns
	// nil.
	EnsureTenant(ctx context.Context, t TenantRef) error

	// SetQuota applies hardBytes as the tenant's hard disk (block) cap
	// and inodesSoft/inodesHard as the inode caps. A value of zero on
	// any of the three removes that particular cap (unlimited). The VFS
	// backend maps inodesSoft/inodesHard onto setquota's inode columns;
	// ZFS has no inode quota and ignores them.
	//
	// It reports whether the caps actually differed. The reconciler
	// re-applies the plan's caps on every tick, so a backend that always
	// answered true would make a converged node report drift forever.
	// A backend that cannot read the current caps answers true and
	// applies them, which is the safe direction.
	SetQuota(ctx context.Context, t TenantRef, hardBytes, inodesSoft, inodesHard uint64) (bool, error)

	// Usage returns used bytes keyed by tenant username for every
	// tenant under the home base. Callers convert to their reporting
	// unit; bytes keep precision across both backends.
	Usage(ctx context.Context) (map[string]uint64, error)

	// RemoveTenant tears down the per-tenant quota container on
	// deprovision. The ZFS backend destroys the dataset; the VFS
	// backend has nothing to remove (userdel -r drops the home dir) and
	// returns nil.
	RemoveTenant(ctx context.Context, t TenantRef) error
}
