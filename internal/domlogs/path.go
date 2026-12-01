package domlogs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// openLogParent walks from the filesystem root, checking each directory
// before using it to create or open the next component. Trusted system
// symlinks (e.g. macOS /var) are resolved by the same walk, never by an
// unchecked multi-component open. Sticky system temp directories are safe
// ancestors because their trusted child entries cannot be replaced by tenants.
func openLogParent(path string, create bool, links int) (*os.File, error) {
	if links > 40 {
		return nil, fmt.Errorf("too many symlinks in log parent %s", path)
	}
	if path == "/" {
		return os.Open("/")
	}
	parent, err := openLogParent(filepath.Dir(path), create, links)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	parentFD := int(parent.Fd()) // #nosec G115 -- a live file descriptor fits in int
	name := filepath.Base(path)
	if create {
		if err := unix.Mkdirat(parentFD, name, baseDirMode); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("create log parent %s: %w", path, err)
		}
	}
	dir, err := openDirAt(parent, name, path)
	if err != nil {
		var st unix.Stat_t
		if statErr := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); statErr != nil {
			return nil, err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) {
			return nil, err
		}
		target := make([]byte, 4096)
		n, readErr := unix.Readlinkat(parentFD, name, target)
		if readErr != nil {
			return nil, fmt.Errorf("read log parent symlink %s: %w", path, readErr)
		}
		if n == len(target) {
			return nil, fmt.Errorf("log parent symlink too long: %s", path)
		}
		dest := string(target[:n])
		// Refuse ambiguous symlink/.. traversal rather than cleaning away a
		// component whose real parent may differ from its lexical parent.
		for _, part := range strings.Split(dest, "/") {
			if part == ".." {
				return nil, fmt.Errorf("parent traversal in log symlink %s", path)
			}
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(filepath.Dir(path), dest)
		}
		return openLogParent(filepath.Clean(dest), false, links+1)
	}
	if err := validateDirOwner(dir, true); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func openDirAt(parent *os.File, name, path string) (*os.File, error) {
	parentFD := int(parent.Fd()) // #nosec G115 -- a live file descriptor fits in int
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open log directory %s: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil // #nosec G115 -- openat returned a non-negative descriptor
}

func openManagedDir(parent *os.File, name, path string) (*os.File, error) {
	dir, err := openDirAt(parent, name, path)
	if err != nil {
		return nil, err
	}
	if err := validateDirOwner(dir, false); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

// tenantIDFloor is the tenant id floor that a group-writable ancestor's
// group must stay below.
var tenantIDFloor = platform.HostTenantIDFloor

func validateDirOwner(dir *os.File, ancestor bool) error {
	info, err := dir.Stat()
	if err != nil {
		return fmt.Errorf("stat log directory %s: %w", dir.Name(), err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("no ownership information for %s", dir.Name())
	}
	trusted := int(st.Uid) == os.Geteuid() || (ancestor && st.Uid == 0)
	perm := info.Mode().Perm()
	switch {
	case !trusted:
	case perm&0o022 == 0:
		return nil
	case !ancestor:
	case info.Mode()&os.ModeSticky != 0:
		return nil
	case st.Uid == 0 && perm&0o002 == 0 && systemGroup(st.Gid):
		// Ubuntu ships /var/log as root:syslog 0775. Only system accounts
		// are assigned groups below the tenant floor: tenant creation
		// pins the primary group policy and clears default extra groups.
		return nil
	}
	return fmt.Errorf("unsafe owner or permissions on log directory %s", dir.Name())
}

// systemGroup reports whether gid is below the tenant id floor. An
// unreadable floor counts as not, so the ancestor is refused.
func systemGroup(gid uint32) bool {
	floor, err := tenantIDFloor()
	return err == nil && int64(gid) < int64(floor.GID)
}

// A hardened directory may still contain entries planted before its mode
// was repaired. Inspect metadata without opening any target. nginx and
// root-run logrotate must not follow a symlink, append to a hardlink, or
// block on a FIFO left there.
func validateLogEntries(dir *os.File) error {
	for {
		entries, err := dir.ReadDir(128)
		for _, entry := range entries {
			var st unix.Stat_t
			fd := int(dir.Fd()) // #nosec G115 -- a live file descriptor fits in int
			if err := unix.Fstatat(fd, entry.Name(), &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					// logrotate may have removed a rotated file.
					continue
				}
				return fmt.Errorf("stat log entry %s: %w", entry.Name(), err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
				return fmt.Errorf("unsafe log entry %s in %s", entry.Name(), dir.Name())
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("list log directory %s: %w", dir.Name(), err)
		}
	}
}
