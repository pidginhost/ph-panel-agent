package mail

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// atomicWriteFile writes data to path via a temp file in the same
// directory and a rename, and reports whether it had to write. Postfix
// and Dovecot read these maps from running daemons; a partial overwrite
// mid-write produces a truncated file that the daemons interpret as a
// wholesale alias / mailbox removal until the next provision cycle.
// Atomic rename keeps the previous content visible until the new
// content is fully on disk.
//
// Mode is applied to the tmp file before the rename; readers therefore
// only ever see the file at the requested mode.
//
// The reconciler re-applies desired state every tick, so a write that
// always reported a change made every node rewrite its mail config and
// reload postfix, dovecot, opendkim and rspamd every five minutes.
func atomicWriteFile(path string, data []byte, mode os.FileMode) (bool, error) {
	return atomicWriteFileGroup(path, data, mode, "")
}

// atomicWriteFileGroup is atomicWriteFile + optional root:group ownership.
// Used for the dovecot passwd file: 0640 alone keeps it as root:root,
// which dovecot (running as the dovecot user, not root) cannot read.
// Empty group leaves ownership untouched. Unknown group is non-fatal --
// fall back to leaving owner+group as-is and log nothing here (manager
// surfaces the actual auth failure if it ever bites).
func atomicWriteFileGroup(path string, data []byte, mode os.FileMode, group string) (bool, error) {
	changed, err := provisioner.WriteFileIfChanged(path, data, mode)
	if err != nil {
		return false, err
	}
	if group == "" {
		return changed, nil
	}
	groupChanged, err := ensureFileGroup(path, group)
	if err != nil {
		return changed, err
	}
	return changed || groupChanged, nil
}

// ensureFileGroup repairs root ownership and the file's group when either
// differs, and reports whether it had to. The old unconditional atomic write
// incidentally replaced a wrong-owner file with a root-owned temp file; the
// conditional writer must preserve that convergence property explicitly.
func ensureFileGroup(path, group string) (bool, error) {
	g, err := user.LookupGroup(group)
	if err != nil {
		// An unknown group is not fatal: the file is still written at the
		// requested mode and the manager surfaces the real auth failure if
		// the daemon cannot read it.
		return false, nil //nolint:nilerr // unknown group leaves ownership as-is by design
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return false, nil //nolint:nilerr // unparsable gid leaves ownership as-is, same as an unknown group
	}
	changed, err := repairManagedFileOwnership(path, 0, gid)
	if err != nil {
		return false, fmt.Errorf("set %s ownership to root:%s: %w", path, group, err)
	}
	return changed, nil
}

// repairManagedFileOwnership opens the managed file without following a final
// symlink and applies ownership through the file descriptor. The path is
// verified again before success so a concurrent replacement cannot be
// mistaken for the inode that was repaired.
func repairManagedFileOwnership(path string, ownerUID, groupGID int) (changed bool, err error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- path is an agent-managed aggregate destination.
	if err != nil {
		return false, fmt.Errorf("open managed file %s for ownership repair: %w", path, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close managed file %s after ownership repair: %w", path, closeErr))
		}
	}()

	info, err := file.Stat()
	if err != nil {
		return false, fmt.Errorf("stat managed file %s for ownership repair: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("managed file %s is not a regular file", path)
	}
	changed, err = repairFileOwnership(path, info, ownerUID, groupGID,
		func(_ string, uid, gid int) error { return file.Chown(uid, gid) })
	if err != nil {
		return false, err
	}

	currentInfo, err := os.Lstat(path)
	if err != nil {
		return false, fmt.Errorf("restat managed file %s after ownership repair: %w", path, err)
	}
	if !currentInfo.Mode().IsRegular() || !os.SameFile(info, currentInfo) {
		return false, fmt.Errorf("managed file %s changed during ownership repair", path)
	}
	return changed, nil
}

// repairFileOwnership performs the state-dependent part of ownership repair.
// Keeping the chown operation injectable makes the failure path testable
// without requiring the test process to run as root.
func repairFileOwnership(
	path string,
	info os.FileInfo,
	ownerUID, groupGID int,
	chown func(string, int, int) error,
) (bool, error) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) == ownerUID && int(st.Gid) == groupGID {
		return false, nil
	}
	if err := chown(path, ownerUID, groupGID); err != nil {
		return false, fmt.Errorf("chown %s to uid %d gid %d: %w", path, ownerUID, groupGID, err)
	}
	return true, nil
}
