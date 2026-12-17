package runtime

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// TenantSocketDirMode lets the web server, which is a member of every tenant
// group, and the tenant traverse to the pool sockets the agent binds there.
// Only the agent can list the directory or add, remove or rename names in it,
// so the name nginx proxies to always stays the agent's listener.
const TenantSocketDirMode fs.FileMode = 0o710

// tenantSocketDirOwner returns the identity that owns a tenant's socket
// directory: the agent, with the tenant's group. An unprivileged agent (unit
// tests, development) cannot give a file to another group, so it keeps its
// own.
func tenantSocketDirOwner(gid int) (int, int) {
	if euid := os.Geteuid(); euid != 0 {
		return euid, os.Getegid()
	}
	return 0, gid
}

// prepareTenantSocketDir makes <socketDir>/<username> an agent-owned
// directory the tenant group can traverse, replacing anything else found at
// that name, including the tenant-owned directory earlier agents created. It
// runs before every launch, so a changed mode is reset on the next reconcile.
// Every step goes through tenantfs descriptors, so a symlink at either name
// is refused or removed, never followed. It returns the group the pool
// sockets in the directory get.
func (p *Provisioner) prepareTenantSocketDir(username string, gid int) (_ int, err error) {
	if _, err := provisioner.TenantSocketDir(p.socketDir, username); err != nil {
		return 0, err
	}
	shared, err := openSharedSocketDir(p.socketDir)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, shared.Close()) }()
	ownerUID, ownerGID := tenantSocketDirOwner(gid)
	if err := removeForeignTenantSocketDir(shared, username, ownerUID); err != nil {
		return 0, err
	}
	if err := createOwnedTenantSocketDir(shared, username, ownerUID, ownerGID); err != nil {
		return 0, err
	}
	return ownerGID, nil
}

// removeTenantSocketDir deletes a deprovisioned tenant's socket directory.
// tenantfs removes a symlink at the name, or anywhere below it, rather than
// following it.
func (p *Provisioner) removeTenantSocketDir(username string) (err error) {
	if p.socketDir == "" {
		return nil
	}
	if _, err := provisioner.TenantSocketDir(p.socketDir, username); err != nil {
		return err
	}
	shared, err := openSharedSocketDir(p.socketDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open socket dir %s: %w", p.socketDir, err)
	}
	defer func() { err = errors.Join(err, shared.Close()) }()
	if err := shared.RemoveAll(username); err != nil {
		return fmt.Errorf("remove tenant socket dir %s: %w", filepath.Join(p.socketDir, username), err)
	}
	return nil
}

// sweepSocketEntries uses directory descriptors for both layouts. A legacy
// tenant-dir symlink is removed itself, never traversed. Unlike filepath.Glob,
// directory enumeration reports I/O and permission failures to the reconciler.
func (p *Provisioner) sweepSocketEntries(username string, keepTenant, keepLegacy map[string]bool) (err error) {
	if p.socketDir == "" {
		return nil
	}
	if _, err := provisioner.TenantSocketDir(p.socketDir, username); err != nil {
		return err
	}
	shared, err := openSharedSocketDir(p.socketDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, shared.Close()) }()
	dir, err := openTenantSocketDirForCleanup(shared, username)
	if err != nil {
		return err
	}
	var tenantErr error
	if dir != nil {
		tenantErr = errors.Join(sweepSocketDirEntries(dir, username, keepTenant), dir.Close())
	}
	return errors.Join(tenantErr, sweepSocketDirEntries(shared, username, keepLegacy))
}

// openTenantSocketDirForCleanup refuses to follow even a leftover link planted
// before bootstrap secured the shared directory. Non-directories at the tenant
// name cannot contain a managed socket, so remove them for an idempotent retry.
func openTenantSocketDirForCleanup(shared *tenantfs.Dir, username string) (*tenantfs.Dir, error) {
	info, err := shared.Lstat(username)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, shared.RemoveAll(username)
	}
	return shared.OpenDir(username)
}

func sweepSocketDirEntries(dir *tenantfs.Dir, username string, keep map[string]bool) error {
	names, err := dir.ReadDirNames()
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		if name != username+".sock" && (!strings.HasPrefix(name, username+".php-") || !strings.HasSuffix(name, ".sock")) {
			continue
		}
		if keep[filepath.Join(dir.Path(), name)] {
			continue
		}
		// Tenants can put directories at socket names too. RemoveAll walks
		// them without following links, so those entries cannot block recovery.
		if err := dir.RemoveAll(name); err != nil {
			errs = append(errs, fmt.Errorf("remove socket entry %s: %w", filepath.Join(dir.Path(), name), err))
		}
	}
	return errors.Join(errs...)
}

// removePoolSocket handles exact paths tracked by supervisors, applying the
// same confinement as the sweep even on failure, replacement, or teardown.
func (p *Provisioner) removePoolSocket(path string) (err error) {
	if path == "" {
		return nil
	}
	parent := filepath.Dir(path)
	username := filepath.Base(parent)
	if parent != p.socketDir {
		want, err := provisioner.TenantSocketDir(p.socketDir, username)
		if err != nil || parent != want {
			return fmt.Errorf("socket %s is outside the managed socket directory", path)
		}
	}
	shared, err := openSharedSocketDir(p.socketDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, shared.Close()) }()
	dir := shared
	if parent != p.socketDir {
		dir, err = openTenantSocketDirForCleanup(shared, username)
		if err != nil || dir == nil {
			return err
		}
		defer func() { err = errors.Join(err, dir.Close()) }()
	}
	return dir.RemoveAll(filepath.Base(path))
}

// openSharedSocketDir opens the shared socket dir, refusing a symlink at its
// own name, and refuses a dir that anyone but the agent can create entries
// in. Host bootstrap makes the dir agent-owned 0755; a dir still carrying the
// old world-writable mode would let a tenant plant a directory or symlink
// under another tenant's name between the checks below and the launch.
func openSharedSocketDir(dir string) (_ *tenantfs.Dir, err error) {
	parent, err := tenantfs.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return nil, fmt.Errorf("open socket dir parent of %s: %w", dir, err)
	}
	defer func() { err = errors.Join(err, parent.Close()) }()
	shared, err := parent.OpenDir(filepath.Base(dir))
	if err != nil {
		return nil, fmt.Errorf("open socket dir %s: %w", dir, err)
	}
	info, err := shared.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("inspect socket dir %s: %w", dir, err), shared.Close())
	}
	if info.Mode.Perm()&0o022 != 0 {
		return nil, errors.Join(fmt.Errorf("socket dir %s is writable by group or others (mode %s); host bootstrap must restrict it to the agent", dir, info.Mode), shared.Close())
	}
	if info.UID != os.Geteuid() {
		return nil, errors.Join(fmt.Errorf("socket dir %s is owned by uid %d, not the agent", dir, info.UID), shared.Close())
	}
	return shared, nil
}

// removeForeignTenantSocketDir clears whatever sits at a tenant's socket
// directory name below shared unless it is a directory owned by owner.
// Before per-tenant directories existed the shared dir was world-writable, so
// another tenant may have left a directory, file, or symlink under this
// tenant's name, and earlier agents made the directory the tenant's own,
// which let the tenant replace its socket name with a link. tenantfs never
// follows a link while removing.
func removeForeignTenantSocketDir(shared *tenantfs.Dir, name string, owner int) error {
	info, err := shared.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect tenant socket dir: %w", err)
	}
	if info.IsDir() && info.UID == owner {
		return nil
	}
	if err := shared.RemoveAll(name); err != nil {
		return fmt.Errorf("remove foreign entry at tenant socket dir: %w", err)
	}
	return nil
}

// createOwnedTenantSocketDir creates the tenant socket directory below shared
// if needed and sets its owner and mode through its descriptor; a symlink at
// the name fails the open instead of redirecting the chown and chmod. A new
// directory starts 0700 and agent-owned, so it is unusable by anyone else
// until the final owner and mode are in place.
func createOwnedTenantSocketDir(shared *tenantfs.Dir, name string, uid, gid int) (err error) {
	dir, err := shared.EnsureDir(name, 0o700)
	if err != nil {
		return fmt.Errorf("prepare tenant socket dir: %w", err)
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	info, err := dir.Stat()
	if err != nil {
		return fmt.Errorf("inspect tenant socket dir: %w", err)
	}
	if info.UID != uid && info.UID != os.Geteuid() {
		return fmt.Errorf("tenant socket dir %s changed while it was being prepared", dir.Path())
	}
	if err := dir.EnsureOwner(uid, gid); err != nil {
		return fmt.Errorf("chown tenant socket dir: %w", err)
	}
	if err := dir.Chmod(TenantSocketDirMode); err != nil {
		return fmt.Errorf("chmod tenant socket dir: %w", err)
	}
	return nil
}

// linkLegacySocketName keeps a pool's pre-isolation socket name working after
// the pool moved into the tenant's socket directory. Vhosts written before the
// move still proxy to <socketDir>/<name> until the web provisioner rewrites
// them and reloads nginx, and that step can run later or fail. Always publish
// the alias: reboot, bootstrap cleanup, or an exiting runtime can have removed
// the old inode while nginx still uses the path. Keep it until pool teardown;
// a reload acknowledgment does not prove nginx's old workers have drained.
func linkLegacySocketName(socketDir, username, socketPath string) error {
	name := filepath.Base(socketPath)
	if socketPath != filepath.Join(socketDir, username, name) {
		return fmt.Errorf("socket %s is outside the tenant socket dir", socketPath)
	}
	legacy := filepath.Join(socketDir, name)
	target := filepath.Join(username, name)
	info, err := os.Lstat(legacy)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect legacy socket %s: %w", legacy, err)
	}
	if info != nil && info.Mode()&fs.ModeSymlink != 0 {
		uid, ownerErr := fileOwnerUID(info)
		current, readErr := os.Readlink(legacy)
		if ownerErr == nil && readErr == nil && uid == os.Geteuid() && current == target {
			return nil
		}
	}
	// The temporary name starts with a dot, so it can never be a username or
	// a socket name the agent manages.
	tmp := filepath.Join(socketDir, "."+name+".link")
	if err := os.RemoveAll(tmp); err != nil {
		return fmt.Errorf("clear legacy socket link staging %s: %w", tmp, err)
	}
	if err := os.Symlink(target, tmp); err != nil {
		return fmt.Errorf("stage legacy socket link %s: %w", legacy, err)
	}
	if info != nil && info.IsDir() {
		// rename(2) cannot replace a directory with a symlink.
		if err := os.RemoveAll(legacy); err != nil {
			return errors.Join(fmt.Errorf("remove legacy socket dir %s: %w", legacy, err), removeIfExists(tmp))
		}
	}
	if err := os.Rename(tmp, legacy); err != nil {
		return errors.Join(fmt.Errorf("replace legacy socket %s: %w", legacy, err), removeIfExists(tmp))
	}
	return nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", path, err)
	}
	return nil
}

func fileOwnerUID(info fs.FileInfo) (int, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("ownership metadata unavailable for %s", info.Name())
	}
	return int(stat.Uid), nil
}
