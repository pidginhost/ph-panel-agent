package mail

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// Mailbox storage lives inside tenant homes: <home>/Maildir/<domain>/<local>
// is a mailbox's Dovecot home and the Maildir below it holds its messages.
// The tenant owns that whole tree and can swap any part of it for a symlink,
// so the agent, which runs as root, never resolves a path through it. It
// opens the tenant home, which the tenant cannot replace, and walks down one
// entry at a time with tenantfs, refusing links on the way.

const (
	tenantMaildirRoot = "Maildir"
	dovecotHomePerm   = 0o750
	maildirPerm       = 0o700
	managedSieveMode  = 0o640
)

// dovecotHomePath lists the entries below the tenant home that lead to one
// mailbox's Dovecot home.
func dovecotHomePath(domain, local string) []string {
	return []string{tenantMaildirRoot, domain, local}
}

// tenantMailboxHome resolves the tenant home anchoring a mailbox's Dovecot
// home and the entries below it.
func tenantMailboxHome(tenant *provisioner.TenantInfo, address string) (string, []string, error) {
	if tenant == nil {
		return "", nil, fmt.Errorf("tenant is required")
	}
	home, err := normalizeMailHomeBase(tenant.HomeDir)
	if err != nil {
		return "", nil, err
	}
	_, domain, local, ok := splitAddress(address)
	if !ok {
		return "", nil, fmt.Errorf("invalid email address %q", address)
	}
	return home, dovecotHomePath(domain, local), nil
}

// openTenantPath opens the directory at names below the tenant home. ok is
// false when the home or any entry on the way does not exist.
func openTenantPath(home string, names ...string) (*tenantfs.Dir, bool, error) {
	root, err := tenantfs.OpenRoot(home)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("open tenant home: %w", err)
	}
	if len(names) == 0 {
		return root, true, nil
	}
	dir, ok, err := openTenantSubdirs(root, names...)
	if closeErr := root.Close(); closeErr != nil {
		return nil, false, errors.Join(err, closeErr, closeTenantDir(dir))
	}
	return dir, ok, err
}

// openTenantSubdirs opens the directory at names below start, which stays
// open and owned by the caller. names must not be empty.
func openTenantSubdirs(start *tenantfs.Dir, names ...string) (*tenantfs.Dir, bool, error) {
	if len(names) == 0 {
		return nil, false, fmt.Errorf("no directory below %s to open", start.Path())
	}
	dir, err := start.OpenPath(names...)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return dir, true, nil
}

// ensureTenantPath opens the directory at names below the tenant home,
// creating missing directories with perm and handing every directory on the
// way to uid:gid. The home itself is left as it is.
func ensureTenantPath(home string, perm os.FileMode, uid, gid int, names ...string) (*tenantfs.Dir, error) {
	root, err := tenantfs.OpenRoot(home)
	if err != nil {
		return nil, fmt.Errorf("open tenant home: %w", err)
	}
	dir, err := ensureTenantSubdirs(root, perm, uid, gid, names...)
	if closeErr := root.Close(); closeErr != nil {
		return nil, errors.Join(err, closeErr, closeTenantDir(dir))
	}
	return dir, err
}

// ensureTenantSubdirs is ensureTenantPath below an open directory, which
// stays open and owned by the caller. names must not be empty.
func ensureTenantSubdirs(start *tenantfs.Dir, perm os.FileMode, uid, gid int, names ...string) (*tenantfs.Dir, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("no directory below %s to create", start.Path())
	}
	return start.EnsurePath(perm, func(dir *tenantfs.Dir) error {
		return chownTenantDir(dir, uid, gid)
	}, names...)
}

// chownTenantDir hands an open directory to uid:gid when it is not already
// theirs.
func chownTenantDir(dir *tenantfs.Dir, uid, gid int) error {
	// Only the ownership handoff may be skipped by an unprivileged agent.
	// Inspect outside chownToTenant so it cannot suppress a stat failure.
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if info.UID == uid && info.GID == gid {
		return nil
	}
	return chownToTenant(dir.Chown, uid, gid, dir.Path())
}

// chownToTenant applies a descriptor-based chown. Only root can give a file
// away, so an unprivileged agent (development and tests) leaves ownership as
// it is rather than failing.
func chownToTenant(chown func(uid, gid int) error, uid, gid int, path string) error {
	if uid <= 0 || gid <= 0 {
		return fmt.Errorf("chown tenant %s: invalid uid/gid uid=%d gid=%d", path, uid, gid)
	}
	if err := chown(uid, gid); err != nil && os.Geteuid() == 0 {
		return fmt.Errorf("chown tenant %s: %w", path, err)
	}
	return nil
}

// foreignHardLink reports a regular file that the mailbox owner does not own
// and that has other names. A tenant can hard-link any file it can reach into
// its own tree, so handing such an inode to the tenant, or reading it back
// out, would act on the file behind the link rather than on mailbox data.
func foreignHardLink(info tenantfs.Info, uid int) bool {
	return info.IsRegular() && info.UID != uid && info.Nlink > 1
}

// writeTenantFile installs data as the regular file name in dir, with mode
// perm and owned by uid:gid, and reports whether it had to write. Like
// provisioner.WriteFileIfChanged it leaves a file that already holds data
// alone, and otherwise replaces the entry through a temp file and a rename,
// so a link planted at name is replaced rather than followed.
func writeTenantFile(dir *tenantfs.Dir, name string, data []byte, perm os.FileMode, uid, gid int) (bool, error) {
	current, err := tenantFileHolds(dir, name, data, perm, uid, gid)
	if err != nil || current {
		return false, err
	}
	err = replaceTenantFile(dir, name, ".phpanel-write-", perm, uid, gid, true, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
	if err != nil {
		return false, err
	}
	return true, nil
}

// tenantFileHolds reports whether name in dir is a regular file with exactly
// data, perm and the tenant's ownership. Ownership drift requires replacement:
// a tenant can add a hard link after any fstat, so even a descriptor-based
// chown of an existing inode could change a file outside the mailbox.
func tenantFileHolds(dir *tenantfs.Dir, name string, data []byte, perm os.FileMode, uid, gid int) (holds bool, err error) {
	listed, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fileMatchesShape(listed, data, perm, uid, gid) {
		return false, nil
	}
	f, info, err := dir.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, tenantfs.ErrSymlink) || errors.Is(err, tenantfs.ErrNotRegular) {
		// Swapped since the Lstat; replacing the entry converges it.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	path := filepath.Join(dir.Path(), name)
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close %s: %w", path, closeErr))
		}
	}()
	if !fileMatchesShape(info, data, perm, uid, gid) {
		return false, nil
	}
	return openedTenantFileHolds(dir, name, f, info, data)
}

// openedTenantFileHolds compares content and then verifies that the directory
// entry still names the same inode with the same metadata as before the read.
func openedTenantFileHolds(dir *tenantfs.Dir, name string, f *os.File, info tenantfs.Info, data []byte) (bool, error) {
	existing, err := io.ReadAll(io.LimitReader(f, int64(len(data))+1))
	if err != nil {
		return false, fmt.Errorf("read %s for comparison: %w", filepath.Join(dir.Path(), name), err)
	}
	if !bytes.Equal(existing, data) {
		return false, nil
	}
	current, err := dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return info == current, nil
}

func fileMatchesShape(info tenantfs.Info, data []byte, perm os.FileMode, uid, gid int) bool {
	// Unprivileged development runs cannot hand files to another identity.
	// Preserve their no-op behavior once content and permissions converge.
	if os.Geteuid() == 0 && (info.UID != uid || info.GID != gid) {
		return false
	}
	return info.IsRegular() && info.Mode.Perm() == perm.Perm() &&
		info.Size == int64(len(data)) && !foreignHardLink(info, uid)
}

// replaceTenantFile writes a new file through write and renames it over name
// in dir. The temp file is created O_EXCL|O_NOFOLLOW and gets its mode and
// owner through its own descriptor before the rename, so the tenant never
// sees it with the wrong owner and the rename replaces whatever entry sits
// at name without following it. sync flushes the content before the rename
// for files a daemon reads on its own schedule.
func replaceTenantFile(dir *tenantfs.Dir, name, tempPrefix string, perm os.FileMode, uid, gid int, sync bool, write func(io.Writer) error) error {
	path := filepath.Join(dir.Path(), name)
	return dir.ReplaceFile(name, tenantfs.ReplaceOptions{
		TempPrefix: tempPrefix,
		Perm:       perm,
		Chown:      func(f *os.File) error { return chownToTenant(f.Chown, uid, gid, path) },
		Sync:       sync,
	}, write)
}

func closeUnlessStart(dir, start *tenantfs.Dir) error {
	if dir == start {
		return nil
	}
	return dir.Close()
}

func closeTenantDir(dir *tenantfs.Dir) error {
	if dir == nil {
		return nil
	}
	return dir.Close()
}
