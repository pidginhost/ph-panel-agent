package quota

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// ZFSQuota is the Backend for ZFS home bases. Each tenant gets its own
// child dataset under a parent dataset (e.g. tank/home/alice under
// tank/home), carrying a refquota hard cap and snapdir=hidden. ZFS does
// not implement the Linux VFS quota subsystem, so the VFS backend's
// setquota/quotaon/repquota path cannot be used here; refquota enforces
// synchronously at write time and `zfs list` reports exact usage.
type ZFSQuota struct {
	exec   platform.Executor
	parent string // parent dataset, e.g. "tank/home"
	chown  func(string, int, int) error
}

// NewZFSQuota builds a ZFS quota backend whose per-tenant datasets are
// created under parentDataset (the mountinfo source of the home base).
func NewZFSQuota(exec platform.Executor, parentDataset string) *ZFSQuota {
	return &ZFSQuota{exec: exec, parent: parentDataset, chown: os.Chown}
}

// Name identifies the backend.
func (z *ZFSQuota) Name() string { return "zfs" }

// EnsureReady verifies the parent dataset exists and is a ZFS
// filesystem that can carry child datasets. It does not create the
// parent: that is an operator provisioning decision (pool layout,
// mountpoint, recordsize), not something the agent should guess.
func (z *ZFSQuota) EnsureReady(ctx context.Context) error {
	if err := validateParentDataset(z.parent); err != nil {
		return err
	}
	res, err := z.zfs(ctx, "list", "-H", "-o", "type,name", z.parent)
	if err != nil {
		return fmt.Errorf("zfs: parent dataset %q not ready: %w", z.parent, err)
	}
	fields := strings.Fields(res.Stdout)
	if len(fields) < 2 {
		return fmt.Errorf("zfs: parent dataset %q returned malformed zfs list output", z.parent)
	}
	if fields[0] != "filesystem" {
		return fmt.Errorf("zfs: parent dataset %q is %s, not a filesystem", z.parent, fields[0])
	}
	if fields[1] != z.parent {
		return fmt.Errorf("zfs: parent dataset %q resolved as %q", z.parent, fields[1])
	}
	return nil
}

// EnsureTenant ensures the tenant's child dataset exists, mounted at
// the tenant home, with snapshots hidden so a recursive home bind into
// the nsjail cannot expose .zfs/snapshot. Idempotent: a missing dataset
// is created; an existing one has snapdir re-asserted.
func (z *ZFSQuota) EnsureTenant(ctx context.Context, t TenantRef) error {
	ds, err := z.dataset(t.Username)
	if err != nil {
		return err
	}
	homeDir, err := cleanTenantHomeDir(t.HomeDir)
	if err != nil {
		return err
	}
	exists, err := z.datasetExists(ctx, ds)
	if err != nil {
		return err
	}
	if !exists {
		if err := ensureEmptyMountpoint(homeDir); err != nil {
			return err
		}
		if _, err := z.zfs(ctx, "create",
			"-o", "mountpoint="+homeDir,
			"-o", "snapdir=hidden",
			ds,
		); err != nil {
			return fmt.Errorf("zfs: create dataset for %s: %w", t.Username, err)
		}
	} else {
		current, err := z.properties(ctx, ds, "mountpoint", "snapdir", "mounted")
		if err != nil {
			return fmt.Errorf("zfs: read properties for %s: %w", t.Username, err)
		}
		if current["mounted"] != "yes" && current["mounted"] != "no" {
			return fmt.Errorf("zfs: invalid mounted property for %s", t.Username)
		}
		// zfs remounts on every mountpoint set, an unchanged one included,
		// and the remount fails while the tenant runtime holds files open in
		// the home. Set it only to repair a moved dataset.
		if current["mountpoint"] != homeDir {
			if _, err := z.zfs(ctx, "set", "mountpoint="+homeDir, ds); err != nil {
				return fmt.Errorf("zfs: set mountpoint for %s: %w", t.Username, err)
			}
			// Setting mountpoint may mount the filesystem itself. Refresh
			// before deciding whether an explicit mount is still needed.
			mounted, err := z.properties(ctx, ds, "mounted")
			if err != nil {
				return fmt.Errorf("zfs: read mount state for %s: %w", t.Username, err)
			}
			current["mounted"] = mounted["mounted"]
		}
		// Self-heal the snapshot-visibility guard on a pre-existing dataset.
		if current["snapdir"] != "hidden" {
			if _, err := z.zfs(ctx, "set", "snapdir=hidden", ds); err != nil {
				return fmt.Errorf("zfs: set snapdir for %s: %w", t.Username, err)
			}
		}
		if err := z.ensureMounted(ctx, ds, homeDir, current["mounted"]); err != nil {
			return fmt.Errorf("zfs: mount dataset for %s: %w", t.Username, err)
		}
	}
	if err := z.ensureOwnership(homeDir, t.UID, t.GID); err != nil {
		return fmt.Errorf("zfs: repair home ownership for %s: %w", t.Username, err)
	}
	return nil
}

// ensureMounted keeps ownership repair and later provisioning off the parent
// filesystem when a correctly configured tenant dataset is unmounted.
func (z *ZFSQuota) ensureMounted(ctx context.Context, ds, homeDir, mounted string) error {
	if mounted == "yes" {
		return nil
	}
	if mounted != "no" {
		return fmt.Errorf("invalid mounted property for %s", ds)
	}
	if err := ensureEmptyMountpoint(homeDir); err != nil {
		return err
	}
	if _, err := z.zfs(ctx, "mount", ds); err != nil {
		return err
	}
	current, err := z.properties(ctx, ds, "mounted")
	if err != nil {
		return err
	}
	if current["mounted"] != "yes" {
		return fmt.Errorf("dataset %s is still unmounted", ds)
	}
	return nil
}

// SetQuota applies hardBytes as the dataset's refquota. refquota bounds
// only live referenced data, so per-tenant backup snapshots do not
// count against the tenant's visible cap. A hardBytes of zero clears
// the cap (refquota=none).
//
// inodesSoft/inodesHard are accepted to satisfy the Backend interface
// but ignored: ZFS has no per-dataset inode quota (inodes are a
// property of the on-disk allocation, not a settable dataset limit),
// so there is nothing to apply. Inode enforcement is a VFS-only cap.
func (z *ZFSQuota) SetQuota(ctx context.Context, t TenantRef, hardBytes, _, _ uint64) (bool, error) {
	ds, err := z.dataset(t.Username)
	if err != nil {
		return false, err
	}
	value := "none"
	if hardBytes > 0 {
		value = strconv.FormatUint(hardBytes, 10)
	}
	if current, ok := z.currentRefquota(ctx, ds); ok && current == value {
		return false, nil
	}
	if _, err := z.zfs(ctx, "set", "refquota="+value, ds); err != nil {
		return false, fmt.Errorf("zfs: set refquota for %s: %w", t.Username, err)
	}
	return true, nil
}

// currentRefquota reads the dataset's refquota in the same textual form
// SetQuota writes ("none" or a byte count). ok=false when it cannot be
// read, which makes the caller apply the cap rather than guess.
func (z *ZFSQuota) currentRefquota(ctx context.Context, ds string) (string, bool) {
	res, err := z.zfs(ctx, "get", "-Hp", "-o", "value", "refquota", ds)
	if err != nil {
		return "", false
	}
	value := strings.TrimSpace(res.Stdout)
	if value == "" || value == "-" {
		return "", false
	}
	// zfs get -p reports an unset refquota as 0; SetQuota writes "none"
	// for the same state.
	if value == "0" {
		value = "none"
	}
	return value, true
}

// Usage lists every child dataset under the parent and returns the
// referenced bytes keyed by tenant username. referenced (live data,
// excluding snapshots) matches what refquota caps and what the tenant
// perceives as their usage.
func (z *ZFSQuota) Usage(ctx context.Context) (map[string]uint64, error) {
	if err := validateParentDataset(z.parent); err != nil {
		return nil, err
	}
	res, err := z.zfs(ctx, "list", "-Hp", "-r", "-o", "name,referenced", z.parent)
	if err != nil {
		return nil, err
	}
	out := make(map[string]uint64)
	prefix := z.parent + "/"
	scanner := bufio.NewScanner(strings.NewReader(res.Stdout))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		if !strings.HasPrefix(name, prefix) {
			continue // the parent row itself, or unrelated
		}
		user := strings.TrimPrefix(name, prefix)
		if user == "" || strings.Contains(user, "/") {
			continue // grandchildren are not tenant roots
		}
		referenced, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		out[user] = referenced
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan zfs list: %w", err)
	}
	return out, nil
}

// RemoveTenant destroys the tenant's dataset and any snapshots under
// it. Idempotent: an already-absent dataset is success so a retried
// deprovision converges.
func (z *ZFSQuota) RemoveTenant(ctx context.Context, t TenantRef) error {
	ds, err := z.dataset(t.Username)
	if err != nil {
		return err
	}
	homeDir, err := cleanTenantHomeDir(t.HomeDir)
	if err != nil {
		return err
	}
	res, runErr := z.exec.Run(ctx, "zfs", "destroy", "-r", ds)
	if runErr != nil {
		return fmt.Errorf("zfs: destroy dataset for %s: %w", t.Username, runErr)
	}
	if res.ExitCode != 0 && !isDatasetAbsent(res.Stderr) {
		return fmt.Errorf("zfs: destroy dataset for %s: exit %d: %s", t.Username, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return removeEmptyMountpoint(homeDir)
}

// removeEmptyMountpoint removes the root-owned directory a destroyed
// dataset leaves at the tenant home. userdel -r refuses a home the user
// does not own and fails the teardown, and the directory would otherwise
// outlive the account. Anything written into it after the unmount is kept.
func removeEmptyMountpoint(homeDir string) (err error) {
	home, err := cleanTenantHomeDir(homeDir)
	if err != nil {
		return err
	}
	parent, err := tenantfs.OpenRoot(filepath.Dir(home))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("zfs: open mountpoint parent %s: %w", home, err)
	}
	defer func() { err = errors.Join(err, parent.Close()) }()
	// rmdir never unlinks a file or symlink swapped in after an inspection.
	if err := parent.RemoveEmptyDir(filepath.Base(home)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("zfs: remove mountpoint %s: %w", home, err)
	}
	return nil
}

// properties reads ZFS properties of ds by name, values as zfs prints them.
func (z *ZFSQuota) properties(ctx context.Context, ds string, names ...string) (map[string]string, error) {
	res, err := z.zfs(ctx, "get", "-H", "-p", "-o", "property,value", strings.Join(names, ","), ds)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(names))
	for _, line := range strings.Split(strings.TrimSuffix(res.Stdout, "\n"), "\n") {
		name, value, ok := strings.Cut(line, "\t")
		if !ok || value == "" {
			return nil, fmt.Errorf("zfs: malformed properties for %s", ds)
		}
		if _, duplicate := out[name]; duplicate {
			return nil, fmt.Errorf("zfs: duplicate property %s for %s", name, ds)
		}
		out[name] = value
	}
	for _, name := range names {
		if _, ok := out[name]; !ok {
			return nil, fmt.Errorf("zfs: missing property %s for %s", name, ds)
		}
	}
	return out, nil
}

// dataset returns the validated child dataset name for username.
func (z *ZFSQuota) dataset(username string) (string, error) {
	if err := validateParentDataset(z.parent); err != nil {
		return "", err
	}
	if !validDatasetComponent(username) {
		return "", fmt.Errorf("zfs: unsafe dataset component %q", username)
	}
	return z.parent + "/" + username, nil
}

func validateParentDataset(parent string) error {
	if parent == "" {
		return fmt.Errorf("zfs: empty parent dataset")
	}
	if strings.TrimSpace(parent) != parent ||
		strings.HasPrefix(parent, "/") ||
		strings.HasSuffix(parent, "/") ||
		strings.Contains(parent, "//") ||
		strings.ContainsAny(parent, "@#") {
		return fmt.Errorf("zfs: unsafe parent dataset %q", parent)
	}
	return nil
}

func cleanTenantHomeDir(homeDir string) (string, error) {
	if homeDir == "" {
		return "", fmt.Errorf("zfs: empty home dir")
	}
	clean := filepath.Clean(homeDir)
	if clean != homeDir {
		return "", fmt.Errorf("zfs: unsafe home dir %q", homeDir)
	}
	if !filepath.IsAbs(clean) || clean == string(os.PathSeparator) {
		return "", fmt.Errorf("zfs: unsafe home dir %q", homeDir)
	}
	return clean, nil
}

func ensureEmptyMountpoint(homeDir string) error {
	entries, err := os.ReadDir(homeDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("zfs: inspect home dir %s before dataset create: %w", homeDir, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("zfs: refusing to create dataset over non-empty home dir %s", homeDir)
	}
	return nil
}

func (z *ZFSQuota) ensureOwnership(homeDir string, uid, gid int) error {
	if uid <= 0 || gid <= 0 {
		return nil
	}
	if z.chown == nil {
		z.chown = os.Chown
	}
	if err := z.chown(homeDir, uid, gid); err != nil {
		return fmt.Errorf("chown %s to %d:%d: %w", homeDir, uid, gid, err)
	}
	return nil
}

// datasetExists reports whether the named dataset is present.
func (z *ZFSQuota) datasetExists(ctx context.Context, ds string) (bool, error) {
	res, err := z.exec.Run(ctx, "zfs", "list", "-H", "-o", "name", ds)
	if err != nil {
		return false, fmt.Errorf("zfs: list %s: %w", ds, err)
	}
	if res.ExitCode == 0 {
		return true, nil
	}
	if isDatasetAbsent(res.Stderr) {
		return false, nil
	}
	return false, fmt.Errorf("zfs: list %s: exit %d: %s", ds, res.ExitCode, strings.TrimSpace(res.Stderr))
}

// zfs runs a zfs subcommand and folds a non-zero exit into an error.
func (z *ZFSQuota) zfs(ctx context.Context, args ...string) (platform.CmdResult, error) {
	res, err := z.exec.Run(ctx, "zfs", args...)
	if err != nil {
		return res, err
	}
	if res.ExitCode != 0 {
		sub := ""
		if len(args) > 0 {
			sub = args[0]
		}
		return res, fmt.Errorf("zfs %s: exit %d: %s", sub, res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	return res, nil
}

// isDatasetAbsent recognises the "dataset does not exist" family of zfs
// errors so existence probes and idempotent destroys can treat them as
// a benign absent state.
func isDatasetAbsent(stderr string) bool {
	s := strings.ToLower(stderr)
	return strings.Contains(s, "does not exist") ||
		strings.Contains(s, "could not find any dataset")
}

// validDatasetComponent reports whether name is safe to use as a single
// ZFS dataset path component. Linux tenant usernames fit this; the
// guard rejects empties, path separators, snapshot/bookmark markers
// (@, #), and anything that could escape the parent (e.g. ".."), so a
// hostile username cannot be turned into a sibling-dataset or snapshot
// reference.
//
// It is a syntax check only (platform.ValidateAccountName): the system
// provisioner refuses reserved tenant names before any quota call, and
// teardown must still reach a dataset created before a name became reserved.
func validDatasetComponent(name string) bool {
	return platform.ValidateAccountName(name) == nil
}

// DiskLimitMB reads the applied live-data cap in MiB.
func (z *ZFSQuota) DiskLimitMB(ctx context.Context, username string) (uint64, error) {
	ds, err := z.dataset(username)
	if err != nil {
		return 0, err
	}
	value, ok := z.currentRefquota(ctx, ds)
	if !ok {
		return 0, fmt.Errorf("read applied ZFS disk limit for %s", username)
	}
	if value == "none" {
		return 0, nil
	}
	bytes, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse ZFS disk limit: %w", err)
	}
	return bytes / (1 << 20), nil
}
