package host

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// sharedSocketDirMode lets nginx and every tenant runtime traverse the shared
// socket dir while only the agent creates entries in it. The runtime
// provisioner binds each pool socket in an agent-owned <socket_dir>/<username>
// directory (mode 0710, tenant group) and passes the listener to the runtime;
// no socket directory is mounted into a jail.
// It matches the mode the package install script gives the directory.
const sharedSocketDirMode fs.FileMode = 0o755

// ensureSharedSocketDir creates the shared socket dir and makes it
// agent-owned 0755. Earlier agents made it world-writable with the sticky bit
// so jailed runtimes could bind directly in it, which let any tenant bind
// another tenant's socket name while that name was free. The dir is reached
// through a tenantfs descriptor on its parent, so a symlink at its name is
// refused instead of redirecting the owner and mode change.
func ensureSharedSocketDir(socketDir string) (err error) {
	if !filepath.IsAbs(socketDir) || filepath.Clean(socketDir) != socketDir || socketDir == string(filepath.Separator) {
		return fmt.Errorf("socket dir %q must be a clean absolute path below the filesystem root", socketDir)
	}
	parentPath := filepath.Dir(socketDir)
	if err := os.MkdirAll(parentPath, sharedSocketDirMode); err != nil { // #nosec G301 -- nginx and tenant runtimes traverse the socket parent; see sharedSocketDirMode
		return fmt.Errorf("create socket dir parent %s: %w", parentPath, err)
	}
	parent, err := tenantfs.OpenRoot(parentPath)
	if err != nil {
		return fmt.Errorf("open socket dir parent %s: %w", parentPath, err)
	}
	defer func() { err = errors.Join(err, parent.Close()) }()
	dir, err := parent.EnsureDir(filepath.Base(socketDir), sharedSocketDirMode)
	if err != nil {
		return fmt.Errorf("open socket dir %s: %w", socketDir, err)
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	if err := dir.EnsureOwner(os.Geteuid(), os.Getegid()); err != nil {
		return fmt.Errorf("chown socket dir %s: %w", socketDir, err)
	}
	if err := dir.Chmod(sharedSocketDirMode); err != nil {
		return fmt.Errorf("chmod socket dir %s: %w", socketDir, err)
	}
	return nil
}

// sweepLegacySocketDir removes entries in the shared socket dir that another
// tenant planted under a tenant's name while the dir was world-writable: a
// socket or per-tenant directory not owned by the tenant it is named after,
// an entry for a tenant that no longer exists, or anything else at a socket
// name. Sockets the named tenant owns stay, because nginx may still route to
// them until the runtime provisioner moves that tenant's pools, and so do the
// agent's own compatibility links. Names the agent does not manage are left
// alone. Run it only after ensureSharedSocketDir, when no tenant can add
// entries any more.
func sweepLegacySocketDir(socketDir string, lookupUID func(username string) (int, error)) error {
	entries, err := os.ReadDir(socketDir)
	if err != nil {
		return fmt.Errorf("read socket dir %s: %w", socketDir, err)
	}
	var errs []error
	for _, entry := range entries {
		name := entry.Name()
		username, managed := legacySocketEntryOwner(name)
		if !managed {
			continue
		}
		path := filepath.Join(socketDir, name)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("inspect %s: %w", path, err))
			continue
		}
		keep, err := keepLegacySocketEntry(path, info, name == username, username, lookupUID)
		if err != nil {
			errs = append(errs, fmt.Errorf("resolve owner of %s: %w", path, err))
			continue
		}
		if keep {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			errs = append(errs, fmt.Errorf("remove planted socket dir entry %s: %w", path, err))
		}
	}
	return errors.Join(errs...)
}

// legacySocketEntryOwner maps a shared socket dir entry name to the tenant it
// belongs to: a per-tenant directory is named <username>, a pre-isolation
// socket <username>.sock or <username>.php-<version>.sock.
func legacySocketEntryOwner(name string) (string, bool) {
	if platform.ValidateUsername(name) == nil {
		return name, true
	}
	stem, ok := strings.CutSuffix(name, ".sock")
	if !ok {
		return "", false
	}
	username, version, override := strings.Cut(stem, ".php-")
	if override && !provisioner.ValidPHPVersionRef(version) {
		return "", false
	}
	if platform.ValidateUsername(username) != nil {
		return "", false
	}
	return username, true
}

func keepLegacySocketEntry(path string, info fs.FileInfo, isTenantDir bool, username string, lookupUID func(string) (int, error)) (bool, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, fmt.Errorf("ownership metadata unavailable")
	}
	owner := int(stat.Uid)
	mode := info.Mode()
	if !isTenantDir && mode&fs.ModeSymlink != 0 {
		// Root ownership is not provenance: while the directory was
		// writable a tenant could move in an existing root-owned link.
		// Only the exact relative target for this pool is compatible.
		if owner != os.Geteuid() {
			return false, nil
		}
		target, err := os.Readlink(path)
		if err != nil {
			return false, fmt.Errorf("read compatibility link: %w", err)
		}
		if target != filepath.Join(username, info.Name()) {
			return false, nil
		}
	}
	if isTenantDir && !mode.IsDir() {
		return false, nil
	}
	if !isTenantDir && mode.Type() != fs.ModeSocket && mode&fs.ModeSymlink == 0 {
		return false, nil
	}
	uid, err := lookupUID(username)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if isTenantDir && owner == os.Geteuid() && mode.Perm() == runtime.TenantSocketDirMode {
		// The runtime provisioner's own directory, agent-owned with exactly
		// the mode it sets. A tenant cannot move a directory it does not own
		// into place, so this one was made by the agent.
		return true, nil
	}
	return mode&fs.ModeSymlink != 0 || owner == uid, nil
}

// lookupTenantUID resolves a tenant account's uid from the system user
// database.
func lookupTenantUID(username string) (int, error) {
	account, err := user.Lookup(username)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return 0, fmt.Errorf("parse uid %q of %s: %w", account.Uid, username, err)
	}
	return uid, nil
}
