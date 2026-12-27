package system

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// IdentityStore persists the host-resolved tenant identity so
// downstream subsystems (mail provisioner, Maildir migration,
// bootstrap reconciliation) can read uid/gid/home without rerunning
// LookupUserIDs and without falling back to a static identity like
// vmail. The interface lets tests inject an in-memory fake.
type IdentityStore interface {
	LoadTenantIdentity(tenantID, expectedUsername string) (state.TenantIdentity, error)
	SaveTenantIdentity(state.TenantIdentity) error
	DeleteTenantIdentity(tenantID string) error
	PutRedisQuota(username string, bytes uint64) error
	DeleteRedisQuota(username string) error
}

type tenantUserInspector interface {
	IsManagedTenantUser(context.Context, string, string) (bool, error)
	TenantUserHomeMatches(context.Context, string, string) (bool, error)
}

type tenantGroupRemover interface {
	DeleteTenantGroup(context.Context, string, int) error
}

type Provisioner struct {
	staticProfile bool
	platform      platform.Platform
	homeBase      string
	quota         quota.Backend
	releases      releaseStore
	identity      IdentityStore
	// checkIDs is the tenant id floor, platform.CheckTenantIDs outside
	// tests. Tests that must chown to the test process's own ids replace
	// it through export_test.go.
	checkIDs func(uid, gid int) error
	// cgroupBase is the agent's cgroup v2 root (/sys/fs/cgroup/phpanel on
	// a node). Empty disables tenant cgroup management, for hosts and
	// tests without cgroup v2.
	cgroupBase string
	// redisCleanup removes a deleted tenant's Redis login, keys and stored
	// credentials. Nil skips it.
	redisCleanup func(ctx context.Context, username string) error
}

func New(plat platform.Platform, homeBase string, q quota.Backend) *Provisioner {
	return &Provisioner{platform: plat, homeBase: homeBase, quota: q, checkIDs: platform.CheckTenantIDs}
}

// ref builds the quota.TenantRef for a tenant. UID is whatever has been
// resolved onto the TenantInfo so far (zero before LookupUserIDs runs);
// the ZFS backend keys on Username + HomeDir, the VFS backend on UID.
func (p *Provisioner) ref(t *provisioner.TenantInfo) quota.TenantRef {
	return quota.TenantRef{Username: t.Username, UID: t.UID, GID: t.GID, HomeDir: t.HomeDir}
}

// WithStaticProfile skips PHP's document root on dedicated static nodes.
// Existing home contents are always left in place.
func (p *Provisioner) WithStaticProfile(enabled bool) *Provisioner {
	p.staticProfile = enabled
	return p
}

// WithIdentityStore wires a persistence seam that records the host-resolved
// tenant identity after LookupUserIDs succeeds and proves ownership before an
// existing Unix account is adopted. Production main wires the bbolt-backed
// state.Store; the platform's account marker is the recovery proof if identity
// persistence was interrupted.
func (p *Provisioner) WithIdentityStore(store IdentityStore) *Provisioner {
	p.identity = store
	return p
}

// WithCgroupBase makes the system stage create every tenant's cgroup and
// write its limits. The runtime stage only runs for tenants with a runtime
// process, but phpanel-cgexec attaches every tenant's cron jobs to the same
// leaf and refuses to run a job when it is missing.
func (p *Provisioner) WithCgroupBase(base string) *Provisioner {
	p.cgroupBase = base
	return p
}

// WithRedisCleanup makes Deprovision remove what the tenant had in the shared
// app Redis. A failure is returned, so the removal is repeated.
func (p *Provisioner) WithRedisCleanup(cleanup func(ctx context.Context, username string) error) *Provisioner {
	p.redisCleanup = cleanup
	return p
}

func (p *Provisioner) Name() string { return "system" }

// ensureCgroup creates the tenant cgroup and writes its limits when cgroup
// management is enabled.
func (p *Provisioner) ensureCgroup(tenant *provisioner.TenantInfo) error {
	if p.cgroupBase == "" {
		return nil
	}
	if err := provisioner.EnsureTenantCgroup(p.cgroupBase, tenant); err != nil {
		return fmt.Errorf("tenant %s cgroup: %w", tenant.Username, err)
	}
	return nil
}

func (p *Provisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return nil, fmt.Errorf("provision tenant account: %w", err)
	}
	result := &provisioner.Result{}
	var uid, gid int

	exists, err := p.accountExists(ctx, tenant.Username)
	if err != nil {
		return nil, fmt.Errorf("resolve tenant account before provisioning: %w", err)
	}
	if exists {
		var err error
		uid, gid, err = p.verifiedAccountIDs(ctx, tenant)
		if err != nil {
			return nil, err
		}
		result.Messages = append(result.Messages, "user exists: "+tenant.Username)
	} else {
		// On ZFS the tenant home is its own dataset; it must exist and be
		// mounted at HomeDir before useradd so the account's files land on
		// the quota-bearing dataset. Fail closed: a missing dataset would
		// silently put tenant data on the parent filesystem with no cap.
		// No-op on VFS.
		ref := p.ref(tenant)
		ref.UID = 0
		ref.GID = 0
		if err := p.quota.EnsureTenant(ctx, ref); err != nil {
			return nil, fmt.Errorf("ensure tenant quota container: %w", err)
		}
		if err := p.platform.CreateUser(ctx, tenant.Username, tenant.HomeDir, tenant.UID, tenant.GID); err != nil {
			return nil, fmt.Errorf("create user: %w", err)
		}
		result.Changed++
		result.Messages = append(result.Messages, "user created: "+tenant.Username)

		// Resolve the actual UID/GID from the system. The panel does not
		// currently ship per-tenant UIDs in the proto, so tenant.UID is
		// almost always 0 here — useradd auto-allocated, and we need to
		// look up the result for nftables and any downstream subsystem
		// (file worker setuid, cgroup paths) that needs the numeric id.
		var err error
		uid, gid, err = p.platform.LookupUserIDs(ctx, tenant.Username)
		if err != nil {
			return nil, fmt.Errorf("resolve tenant identity for %s: %w", tenant.Username, err)
		}
		if err := p.checkIDs(uid, gid); err != nil {
			return nil, fmt.Errorf("tenant account %s: %w", tenant.Username, err)
		}
	}

	// Mutating the caller's TenantInfo is intentional: the cron and
	// runtime provisioners run after `system` and read tenant.UID/GID
	// (the runtime maps them into the per-tenant nsjail uid_map /
	// gid_map). Both ids have cleared the tenant floor by now.
	tenant.UID = uid
	tenant.GID = gid
	p.persistIdentity(tenant)
	if err := p.quota.EnsureTenant(ctx, p.ref(tenant)); err != nil {
		return nil, fmt.Errorf("ensure tenant quota container after uid resolution: %w", err)
	}

	// Seed the standard tenant subdirs. The runtime provisioner
	// chdirs to public_html when it spawns php-fpm; without this
	// dir the FPM master refuses to start with exit 78. logs holds
	// the php-fpm error log the tenant's own runtime writes; nginx
	// logs live in the root-owned domlogs tree (internal/domlogs).
	// Idempotent: an existing directory is only chowned again.
	//
	// A failure here is logged, not returned. The tenant controls
	// both entries and can make them unusable at will (a symbolic
	// link is refused below); failing the provision would let it
	// block the nftables rule and quota steps that follow.
	if !p.staticProfile {
		if err := ensureTenantSubdir(tenant.HomeDir, "public_html", tenant.UID, tenant.GID); err != nil {
			slog.Warn("public_html seed failed; runtime spawn will likely fail",
				"tenant", tenant.Username, "error", err)
		}
	}
	if err := ensureTenantSubdir(tenant.HomeDir, "logs", tenant.UID, tenant.GID); err != nil {
		slog.Warn("logs seed failed", "tenant", tenant.Username, "error", err)
	}

	// Fail closed: without its cgroup a tenant's cron jobs would have no
	// CPU, memory, pids, or IO limits (phpanel-cgexec refuses to run them).
	if err := p.ensureCgroup(tenant); err != nil {
		return nil, err
	}

	// Only a rule that was actually installed counts as drift. The rule
	// survives across reconcile ticks, so counting the idempotent re-apply
	// would emit a drift event on every pass forever.
	ruleAdded, err := p.platform.AddNftablesRule(ctx, tenant.UID)
	if err != nil {
		slog.Warn("nftables rules failed (non-fatal on dev)", "error", err)
	} else if ruleAdded {
		result.Changed++
		result.Messages = append(result.Messages, fmt.Sprintf("nftables rule added: uid %d", tenant.UID))
	}

	p.applyQuota(ctx, tenant, result)
	if err := p.ensureReleases(ctx, tenant, result); err != nil {
		return nil, err
	}
	return result, nil
}

// releaseStore is the quota.ReleaseStore of the node.
type releaseStore interface {
	Exists(ctx context.Context, id string, t quota.TenantRef) (bool, error)
	Ensure(ctx context.Context, id string, t quota.TenantRef, disk, files uint64) (bool, error)
	Remove(ctx context.Context, id string, t quota.TenantRef, accountExists bool) error
}

// WithReleaseQuotas opts a dedicated static node into automatic caps.
func (p *Provisioner) WithReleaseQuotas(root string) *Provisioner {
	p.releases = quota.NewReleaseStore(root)
	return p
}

func (p *Provisioner) ensureReleases(ctx context.Context, t *provisioner.TenantInfo, r *provisioner.Result) error {
	if p.releases == nil {
		return nil
	}
	if t.Revisions != nil {
		// Such an account keeps nothing on the volume. One with a folder
		// there still has sites to move into its home.
		exists, err := p.releases.Exists(ctx, t.ID, p.ref(t))
		if err != nil {
			return fmt.Errorf("look for static release storage: %w", err)
		}
		if !exists {
			return nil
		}
	}
	changed, err := p.releases.Ensure(ctx, t.ID, p.ref(t), t.Limits.DiskQuotaBytes, t.Limits.InodesHard)
	if err != nil {
		return fmt.Errorf("ensure static release storage: %w", err)
	}
	if changed {
		r.Changed++
		r.Messages = append(r.Messages, "static release quota applied")
	}
	return nil
}

// A quota error is retried by reconciliation. Never stop a suspension
// before the web provisioner has taken the tenant offline.
func (p *Provisioner) applyQuota(ctx context.Context, tenant *provisioner.TenantInfo, result *provisioner.Result) {
	// Apply block and/or inode caps when the plan sets any of them.
	// A plan may cap inodes without capping bytes (or vice versa), so
	// the guard fires if any of the three is set; the backend leaves an
	// unset (zero) value unlimited.
	if tenant.Limits.DiskQuotaBytes > 0 || tenant.Limits.InodesSoft > 0 || tenant.Limits.InodesHard > 0 {
		quotaChanged, err := p.quota.SetQuota(ctx, p.ref(tenant), tenant.Limits.DiskQuotaBytes, tenant.Limits.InodesSoft, tenant.Limits.InodesHard)
		if err != nil {
			// Non-fatal: the dataset/account already exists, so the tenant
			// is usable; the drift reconciler re-applies the cap on the
			// next converge.
			slog.Warn("disk quota set failed (non-fatal; reconciler retries)",
				"tenant", tenant.Username, "backend", p.quota.Name(), "error", err)
		} else if quotaChanged {
			result.Changed++
			result.Messages = append(result.Messages, fmt.Sprintf("disk quota set: %d bytes, inodes soft=%d hard=%d",
				tenant.Limits.DiskQuotaBytes, tenant.Limits.InodesSoft, tenant.Limits.InodesHard))
		}
	}
}

// loadExistingIdentity proves that an existing Unix account was previously
// provisioned for this exact tenant before applying tenant policy to it. A
// username match alone is insufficient: root-wide repquota output and useradd
// both share the host namespace with unrelated system and operator accounts.
func (p *Provisioner) loadExistingIdentity(ctx context.Context, tenant *provisioner.TenantInfo) (state.TenantIdentity, error) {
	checker, canInspect := p.platform.(tenantUserInspector)
	if p.identity != nil {
		id, err := p.identity.LoadTenantIdentity(tenant.ID, tenant.Username)
		if err == nil {
			if filepath.Clean(id.HomeDir) != filepath.Clean(tenant.HomeDir) {
				return state.TenantIdentity{}, fmt.Errorf("existing user %s home mismatch: state=%q desired=%q",
					tenant.Username, id.HomeDir, tenant.HomeDir)
			}
			if !canInspect {
				return state.TenantIdentity{}, fmt.Errorf("existing user %s cannot be verified on this platform", tenant.Username)
			}
			homeMatches, err := checker.TenantUserHomeMatches(ctx, tenant.Username, tenant.HomeDir)
			if err != nil {
				return state.TenantIdentity{}, fmt.Errorf("verify existing user %s home: %w", tenant.Username, err)
			}
			if !homeMatches {
				return state.TenantIdentity{}, fmt.Errorf("existing user %s host home does not match desired home %q",
					tenant.Username, tenant.HomeDir)
			}
			return id, nil
		}
		if !errors.Is(err, state.ErrTenantIdentityNotFound) {
			return state.TenantIdentity{}, fmt.Errorf("verify existing user %s: %w", tenant.Username, err)
		}
	}
	if !canInspect {
		return state.TenantIdentity{}, fmt.Errorf("existing user %s is not a managed tenant account", tenant.Username)
	}
	managed, err := checker.IsManagedTenantUser(ctx, tenant.Username, tenant.HomeDir)
	if err != nil {
		return state.TenantIdentity{}, fmt.Errorf("verify managed tenant user %s: %w", tenant.Username, err)
	}
	if !managed {
		return state.TenantIdentity{}, fmt.Errorf("existing user %s is not a managed tenant account", tenant.Username)
	}
	return state.TenantIdentity{}, nil
}

// verifiedAccountIDs proves that the existing Unix account named by
// tenant.Username is the one this provisioner created for this tenant, then
// returns its ids once they clear the tenant floor. Every operation on an
// existing account goes through it: the agent runs as root, and a tenant name
// chosen by a panel admin or reseller can collide with a host service account
// or an operator login.
func (p *Provisioner) verifiedAccountIDs(ctx context.Context, tenant *provisioner.TenantInfo) (int, int, error) {
	persisted, err := p.loadExistingIdentity(ctx, tenant)
	if err != nil {
		return 0, 0, err
	}
	uid, gid, err := p.platform.LookupUserIDs(ctx, tenant.Username)
	if err != nil {
		return 0, 0, fmt.Errorf("resolve tenant identity for %s: %w", tenant.Username, err)
	}
	if err := p.checkIDs(uid, gid); err != nil {
		return 0, 0, fmt.Errorf("tenant account %s: %w", tenant.Username, err)
	}
	if persisted.TenantID != "" && (persisted.UID != uid || persisted.GID != gid) {
		return 0, 0, fmt.Errorf("existing user %s identity mismatch: state uid=%d gid=%d, host uid=%d gid=%d",
			tenant.Username, persisted.UID, persisted.GID, uid, gid)
	}
	return uid, gid, nil
}

// existingAccountIDs is verifiedAccountIDs for operations that need the
// account to exist already (suspend and resume).
func (p *Provisioner) existingAccountIDs(ctx context.Context, tenant *provisioner.TenantInfo) (int, int, error) {
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return 0, 0, fmt.Errorf("tenant account: %w", err)
	}
	if !p.platform.UserExists(ctx, tenant.Username) {
		return 0, 0, fmt.Errorf("tenant account %s does not exist", tenant.Username)
	}
	return p.verifiedAccountIDs(ctx, tenant)
}

func (p *Provisioner) Deprovision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return nil, fmt.Errorf("deprovision tenant account: %w", err)
	}
	result := &provisioner.Result{}

	uid, exists, err := p.deprovisionAccount(ctx, tenant)
	if err != nil {
		return nil, err
	}

	// Remove the cgroup before releasing any resources. RemoveCgroup kills a
	// running cron job first; a process that does not exit makes it fail, and
	// the job keeps its firewall isolation, quota container and account.
	if p.cgroupBase != "" {
		if err := provisioner.RemoveCgroup(p.cgroupBase, provisioner.TenantCgroupName(tenant.Username)); err != nil {
			return nil, fmt.Errorf("remove tenant cgroup: %w", err)
		}
	}

	if uid > 0 {
		if p.releases != nil {
			if err := p.releases.Remove(ctx, tenant.ID, p.ref(tenant), exists); err != nil {
				return nil, fmt.Errorf("remove static release storage: %w", err)
			}
		}
		// Remove the per-UID nftables rule before deleting the user. Deleting
		// the user frees the UID for reuse, so a stale skuid rule left behind
		// here would be inherited by whoever next gets that UID. If removal
		// fails, abort without deleting the user and let an idempotent re-push
		// retry (RemoveNftablesRule is a no-op once the rule or chain is gone).
		// An already absent account may have had its UID reassigned.
		if exists {
			if err := p.platform.RemoveNftablesRule(ctx, uid); err != nil {
				return nil, fmt.Errorf("remove nftables rule for uid %d: %w", uid, err)
			}
		}

		// Destroy the per-tenant quota container before deleting the user. On
		// ZFS this unmounts and destroys the tenant dataset (reclaiming pool
		// space), and removes the empty mountpoint it leaves. It is
		// idempotent, so a retried deprovision converges. Fail closed: a
		// surviving dataset would silently waste pool capacity. No-op on VFS.
		if err := p.quota.RemoveTenant(ctx, quota.TenantRef{Username: tenant.Username, UID: uid, GID: tenant.GID, HomeDir: tenant.HomeDir}); err != nil {
			return nil, fmt.Errorf("remove tenant quota container: %w", err)
		}
	}

	if exists {
		if err := p.platform.DeleteUser(ctx, tenant.Username); err != nil {
			return nil, fmt.Errorf("delete user: %w", err)
		}
		result.Changed++
		result.Messages = append(result.Messages, "user deleted: "+tenant.Username)
	}
	if uid > 0 {
		// userdel may have succeeded before groupdel failed or the agent
		// stopped, or the account may have disappeared during deletion.
		// Retain the identity until the private group is gone too.
		if cleaner, ok := p.platform.(tenantGroupRemover); ok {
			if err := cleaner.DeleteTenantGroup(ctx, tenant.Username, tenant.GID); err != nil {
				return nil, fmt.Errorf("delete tenant group: %w", err)
			}
		}
	}

	// After the account is gone nothing of the tenant's can write to Redis.
	if p.redisCleanup != nil {
		if err := p.redisCleanup(ctx, tenant.Username); err != nil {
			return nil, fmt.Errorf("remove tenant redis access: %w", err)
		}
	}

	if p.identity != nil && tenant.ID != "" {
		if err := p.identity.DeleteTenantIdentity(tenant.ID); err != nil {
			slog.Warn("tenant identity delete failed",
				"tenant", tenant.Username, "tenant_id", tenant.ID, "error", err)
		}
	}
	// Best-effort: remove the Redis quota row keyed by username. The
	// username is always populated in Deprovision (either supplied by the
	// verified account or persisted identity).
	if p.identity != nil && tenant.Username != "" {
		if err := p.identity.DeleteRedisQuota(tenant.Username); err != nil {
			slog.Warn("redis quota delete failed (non-fatal)",
				"tenant", tenant.Username, "error", err)
		}
	}

	return result, nil
}

// VerifyDeprovision proves ownership before an earlier teardown stage removes
// files from the tenant home. It has no destructive side effects. The system
// stage rechecks the account before deleting it at the end of the chain.
func (p *Provisioner) VerifyDeprovision(ctx context.Context, tenant *provisioner.TenantInfo) error {
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return err
	}
	uid, _, err := p.deprovisionAccount(ctx, tenant)
	if err != nil {
		return err
	}
	if uid == 0 {
		// Once both the account and its home are gone, repeated teardown may
		// still remove agent-owned mail fragments. Never traverse an unproven home.
		if _, err := os.Lstat(tenant.HomeDir); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("inspect deleted tenant home: %w", err)
		}
		return fmt.Errorf("tenant %s has no managed identity for home cleanup", tenant.Username)
	}
	return nil
}

// accountExists uses a typed missing-user error, rather than the boolean
// UserExists probe which cannot distinguish absence from a command failure.
func (p *Provisioner) accountExists(ctx context.Context, username string) (bool, error) {
	_, _, err := p.platform.LookupUserIDs(ctx, username)
	var absent user.UnknownUserError
	if errors.As(err, &absent) {
		return false, nil
	}
	return err == nil, err
}

// deprovisionAccount distinguishes an absent account from a failed lookup.
// UserExists cannot do that: an `id` execution error also returns false.
// Never use supplied IDs to bypass ownership verification or run userdel for
// an absent account. A persisted identity permits interrupted cleanup to
// converge after userdel succeeded; without one there is no UID to reclaim.
func (p *Provisioner) deprovisionAccount(ctx context.Context, tenant *provisioner.TenantInfo) (int, bool, error) {
	exists, err := p.accountExists(ctx, tenant.Username)
	if err != nil {
		return 0, false, fmt.Errorf("resolve uid before nftables cleanup for %s: %w", tenant.Username, err)
	}
	if exists {
		uid, gid, err := p.verifiedAccountIDs(ctx, tenant)
		if err != nil {
			return 0, false, fmt.Errorf("deprovision %s: %w", tenant.Username, err)
		}
		tenant.UID, tenant.GID = uid, gid
		return uid, true, nil
	}
	tenant.UID, tenant.GID = 0, 0
	if p.identity == nil {
		return 0, false, nil
	}
	id, err := p.identity.LoadTenantIdentity(tenant.ID, tenant.Username)
	if errors.Is(err, state.ErrTenantIdentityNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("load deleted tenant identity: %w", err)
	}
	if filepath.Clean(id.HomeDir) != filepath.Clean(tenant.HomeDir) {
		return 0, false, fmt.Errorf("deleted tenant %s home does not match persisted identity", tenant.Username)
	}
	if err := p.checkIDs(id.UID, id.GID); err != nil {
		return 0, false, err
	}
	tenant.UID, tenant.GID = id.UID, id.GID
	return id.UID, false, nil
}

// persistIdentity saves the host-resolved tenant identity to the
// configured store when one is wired. Persistence failure is logged
// but does not fail the provisioner — downstream subsystems still
// see the in-memory TenantInfo and the next reconcile will retry the
// save.
func (p *Provisioner) persistIdentity(tenant *provisioner.TenantInfo) {
	if p.identity == nil || tenant == nil || tenant.ID == "" {
		return
	}
	if tenant.UID == 0 || tenant.GID == 0 || tenant.Username == "" || tenant.HomeDir == "" {
		return
	}
	id := state.TenantIdentity{
		TenantID:   tenant.ID,
		Username:   tenant.Username,
		HomeDir:    tenant.HomeDir,
		UID:        tenant.UID,
		GID:        tenant.GID,
		ResolvedAt: time.Now().UTC(),
	}
	if err := p.identity.SaveTenantIdentity(id); err != nil {
		slog.Warn("tenant identity save failed",
			"tenant", tenant.Username, "tenant_id", tenant.ID, "error", err)
	}
	// Persist the Redis memory ceiling alongside the identity. Best-effort:
	// a failure here does not roll back the identity save or fail provisioning.
	if err := p.identity.PutRedisQuota(tenant.Username, tenant.Limits.RedisMaxMemoryBytes); err != nil {
		slog.Warn("redis quota persist failed (non-fatal; reconciler retries)",
			"tenant", tenant.Username, "error", err)
	}
}

// Suspend locks the tenant's account after proving the agent manages it, so a
// tenant named after an operator login or a service account cannot lock it.
func (p *Provisioner) Suspend(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	tenant.UID, tenant.GID = 0, 0
	uid, gid, err := p.existingAccountIDs(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("suspend: %w", err)
	}
	if err := p.platform.LockUser(ctx, tenant.Username); err != nil {
		return nil, err
	}
	tenant.UID, tenant.GID = uid, gid
	result := &provisioner.Result{Changed: 1, Messages: []string{"user locked: " + tenant.Username}}
	if tenant.Runtime.Runtime == "static" {
		p.applyQuota(ctx, tenant, result)
		if err := p.ensureReleases(ctx, tenant, result); err != nil {
			slog.Warn("release quota update deferred during suspension", "tenant", tenant.Username, "error", err)
		}
	}
	return result, nil
}

// Resume unlocks the verified account and, like Provision, hands its ids to
// the later stages of the chain (cron and runtime act as the account).
func (p *Provisioner) Resume(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	uid, gid, err := p.existingAccountIDs(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("resume: %w", err)
	}
	// cgroupfs is empty after a reboot; recreate the leaf before the
	// resumed tenant's cron jobs need it. Failing keeps the account locked.
	if err := p.ensureCgroup(tenant); err != nil {
		return nil, fmt.Errorf("resume: %w", err)
	}
	result := &provisioner.Result{Changed: 1, Messages: []string{"user unlocked: " + tenant.Username}}
	if p.releases != nil {
		resolved := *tenant
		resolved.UID, resolved.GID = uid, gid
		if err := p.ensureReleases(ctx, &resolved, result); err != nil {
			return nil, err
		}
		p.applyQuota(ctx, &resolved, result)
	}
	if err := p.platform.UnlockUser(ctx, tenant.Username); err != nil {
		return nil, err
	}
	tenant.UID, tenant.GID = uid, gid
	return result, nil
}

func (p *Provisioner) Validate(_ context.Context) error {
	if p.platform == nil {
		return fmt.Errorf("system provisioner: platform not detected")
	}
	info, err := os.Stat(p.homeBase)
	if err != nil {
		return fmt.Errorf("system provisioner: home base %q: %w", p.homeBase, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("system provisioner: home base %q is not a directory", p.homeBase)
	}
	return nil
}

// ensureTenantSubdir creates the directory name directly inside the tenant
// home with 0755 perms and hands both directories to uid/gid. A missing home
// is recreated with 0750 perms. Modes are subject to the umask. uid/gid <= 0
// means "leave whatever useradd left there", typical for a fresh tenant
// whose home was just created for the new uid.
//
// The home itself sits in a root-owned parent, so its path is trusted; name
// is not, because the tenant owns the home and can replace name with a
// symbolic link at any time. The entry is created with mkdirat if missing
// and opened with O_NOFOLLOW|O_DIRECTORY relative to the home, so a link or
// anything but a directory is refused, and it is chowned through the
// descriptor that was opened.
func ensureTenantSubdir(homeDir, name string, uid, gid int) (retErr error) {
	home, err := tenantfs.OpenRoot(homeDir)
	if errors.Is(err, os.ErrNotExist) {
		// An existing account may have lost its home. The home's parent is
		// trusted, but still create/open its entry without following links.
		// Do not recreate a missing parent: it belongs to host configuration.
		parent, parentErr := tenantfs.OpenRoot(filepath.Dir(homeDir))
		if parentErr != nil {
			return fmt.Errorf("open tenant home parent: %w", parentErr)
		}
		defer func() { retErr = errors.Join(retErr, parent.Close()) }()
		home, err = parent.EnsureDir(filepath.Base(homeDir), 0o750)
	}
	if err != nil {
		return fmt.Errorf("open tenant home %s: %w", homeDir, err)
	}
	defer func() { retErr = errors.Join(retErr, home.Close()) }()
	if uid > 0 && gid > 0 {
		// Repeat on every reconcile so an interrupted home creation also
		// converges. Existing directory permissions and contents stay intact.
		if err := home.EnsureOwner(uid, gid); err != nil {
			return fmt.Errorf("chown tenant home %s: %w", homeDir, err)
		}
	}

	// 0755: nginx needs the traverse bit on both directories.
	dir, err := home.EnsureDir(name, 0o755)
	if err != nil {
		return fmt.Errorf("open %s in %s: %w", name, homeDir, err)
	}
	defer func() { retErr = errors.Join(retErr, dir.Close()) }()

	if uid > 0 && gid > 0 {
		if err := dir.EnsureOwner(uid, gid); err != nil {
			return fmt.Errorf("chown %s in %s: %w", name, homeDir, err)
		}
	}
	return nil
}
