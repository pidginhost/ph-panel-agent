package quota

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/google/uuid"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
	"github.com/pidginhost/ph-panel-agent/internal/staging"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// ReleaseStore manages the existing quota mount only. It never mounts,
// formats, remounts or expands a filesystem. Calls hold the tenant lock.
type ReleaseStore struct{ vfs *VFSQuota }

func NewReleaseStore(root string) *ReleaseStore {
	return &ReleaseStore{vfs: NewVFSQuota(platform.NewRealExecutor(), root)}
}

// Allow one old tree, a candidate, the live copy during a switch and
// headroom for filesystem allocation. This is a cap, not a reservation.
func releaseLimits(disk, files uint64) (quotaLimits, error) {
	if disk < 1024 || disk > math.MaxInt64/4 || files > math.MaxInt64/4 {
		return quotaLimits{}, errors.New("invalid or unlimited static disk budget")
	}
	return quotaLimits{blockHardKB: 4 * disk / 1024, inodeHard: 4 * max(files, 50000)}, nil
}

func checkReleaseIdentity(id string, t TenantRef) error {
	u, err := uuid.Parse(id)
	if err != nil || u == uuid.Nil || u.String() != id {
		return errors.New("invalid release tenant ID")
	}
	if err := platform.ValidateUsername(t.Username); err != nil {
		return err
	}
	return platform.CheckTenantIDs(t.UID, t.GID)
}

func (s *ReleaseStore) open(ctx context.Context, id string, t TenantRef) (*tenantfs.Dir, error) {
	if err := checkReleaseIdentity(id, t); err != nil {
		return nil, err
	}
	path := s.vfs.homeBase
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("invalid release mount")
	}
	// Never let failure to resolve the mount redirect setquota to / or /home.
	entry, err := lookupMountEntry(s.vfs.mountinfoPath, path)
	if err != nil {
		return nil, err
	}
	if entry.mount != path || entry.fstype != "ext4" {
		return nil, errors.New("expected a dedicated ext4 release mount")
	}
	// Do not adopt or traverse a nested mount during teardown.
	mounts, err := os.ReadFile(s.vfs.mountinfoPath) // #nosec G304 -- fixed /proc/self/mountinfo from the VFS backend
	if err != nil {
		return nil, err
	}
	for line := range strings.SplitSeq(string(mounts), "\n") {
		left, _, ok := splitMountinfoLine(line)
		if ok && len(left) > 4 && (left[4] == filepath.Join(path, id) || strings.HasPrefix(left[4], filepath.Join(path, id)+"/") || left[4] == filepath.Join(path, ".prepare-"+id)) {
			return nil, errors.New("nested mount in release directory")
		}
	}
	for p := path; p != "/"; p = filepath.Dir(p) {
		info, e := os.Lstat(p)
		if e != nil {
			return nil, e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || st.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return nil, fmt.Errorf("unsafe release ancestor %s", p)
		}
	}
	var dev syscall.Stat_t
	if err := syscall.Stat(path, &dev); err != nil {
		return nil, err
	}
	for _, base := range []string{"/", filepath.Dir(t.HomeDir), t.HomeDir} {
		var other syscall.Stat_t
		if err := syscall.Stat(base, &other); err != nil {
			if base == t.HomeDir && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		if other.Dev == dev.Dev {
			return nil, errors.New("release volume shares the system or home device")
		}
	}
	// quotaon -p only reports state. Its exit status counts enabled quotas.
	res, err := platform.NewRealExecutor().RunEnv(ctx, []string{"LC_ALL=C"}, "quotaon", "-pu", path)
	if err != nil {
		return nil, fmt.Errorf("read quota state: %w", err)
	}
	line := strings.TrimSpace(res.Stdout)
	if res.ExitCode != 1 || !strings.HasPrefix(line, "user quota on "+path+" (") || !strings.HasSuffix(line, ") is on") {
		return nil, errors.New("user quota enforcement not confirmed on release mount")
	}
	return tenantfs.OpenRoot(path)
}

func releaseExists(root *tenantfs.Dir, id string, t TenantRef) (bool, error) {
	info, err := root.Lstat(id)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() || info.UID != t.UID || info.GID != t.GID || info.Mode.Perm() != 0750 {
		return false, errors.New("unsafe release directory or mismatched tenant owner")
	}
	return true, nil
}

// Exists reports whether the account has a folder on the volume. A mount that
// cannot be trusted is an error, never an account without one.
func (s *ReleaseStore) Exists(ctx context.Context, id string, t TenantRef) (exists bool, err error) {
	root, err := s.open(ctx, id, t)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return releaseExists(root, id, t)
}

// Managed deploys hold the tenant lock across extraction and activation.
// Allow for retained versions and a snapshot of writable live files, plus
// one new site. Even incremental archives count reused bytes and implicit
// directories. Allow 256 MiB for rounding 50,000 entries to 4 KiB blocks
// and metadata. Actual writes still check spare bytes under the volume lock.
// disk has already passed releaseLimits. SpareBytes excludes the node reserve.
func checkReleaseSpace(disk, free uint64) error {
	const candidate = sitefs.MaxExtractedBytes + (256 << 20)
	if free < 2*disk+min(disk, candidate) {
		return errors.New("insufficient release space for history, live snapshot and one deploy above reserve")
	}
	return nil
}

// Ensure checks the applied quota before making a directory usable.
// Existing customer data is never chowned to a different identity.
func (s *ReleaseStore) Ensure(ctx context.Context, id string, t TenantRef, disk, files uint64) (changed bool, err error) {
	want, err := releaseLimits(disk, files)
	if err != nil {
		return false, err
	}
	root, err := s.open(ctx, id, t)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	exists, err := releaseExists(root, id, t)
	if err != nil {
		return false, err
	}
	path := root.Path()
	current, ok := s.vfs.currentLimits(ctx, path, t.Username)
	if exists && ok && current == want {
		return false, nil
	}
	if !exists || !ok || current.blockHardKB < want.blockHardKB {
		free, e := staging.SpareBytes(path)
		if e != nil {
			return false, e
		}
		if e := checkReleaseSpace(disk, free); e != nil {
			return false, e
		}
	}
	if !ok || current != want {
		if err := s.vfs.writeLimits(ctx, path, t, want); err != nil {
			return false, err
		}
	}
	if !exists {
		if err := prepareReleaseDir(root, id, t); err != nil {
			return false, err
		}
	}
	if got, ok := s.vfs.currentLimits(ctx, path, t.Username); !ok || got != want {
		return false, errors.New("release quota readback failed")
	}
	return true, nil
}

func prepareReleaseDir(root *tenantfs.Dir, id string, t TenantRef) (err error) {
	// A crash before rename leaves a private, retryable staging entry.
	name := ".prepare-" + id
	dir, err := root.EnsureDir(name, 0700)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if (info.UID != 0 && (info.UID != t.UID || info.GID != t.GID)) || !root.EmptySubdir(name) {
		return errors.New("unsafe pending release directory")
	}
	if err := dir.Chmod(0750); err != nil {
		return err
	}
	if err := dir.Chown(t.UID, t.GID); err != nil {
		return err
	}
	return root.Rename(name, id)
}

// Remove runs only during verified account teardown, before UID reuse.
// Never clear a per-UID quota for a user that has already disappeared.
func (s *ReleaseStore) Remove(ctx context.Context, id string, t TenantRef, accountExists bool) (err error) {
	root, err := s.open(ctx, id, t)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	exists, err := releaseExists(root, id, t)
	if err != nil {
		return err
	}
	if exists {
		if !accountExists {
			return errors.New("release directory remains without verified account")
		}
		if err := root.RemoveAll(id); err != nil {
			return err
		}
	}
	pending := ".prepare-" + id
	if err := root.RemoveEmptyDir(pending); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if accountExists {
		return s.vfs.writeLimits(ctx, root.Path(), t, quotaLimits{})
	}
	return nil
}
