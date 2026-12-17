package backup

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// resticSearchPath is where the view looks for restic. Its environment is
// restic's own and carries no PATH.
const resticSearchPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// stNoSymFollow is ST_NOSYMFOLLOW from linux/statfs.h, which x/sys/unix
// does not define.
const stNoSymFollow = 0x2000

// sourceViewExecutable is what a runner reads tenant homes through: the
// agent binary for a root agent, nothing for an unprivileged one, which
// reads only what its own uid may read anyway.
func sourceViewExecutable() (string, error) {
	if os.Geteuid() != 0 {
		return "", nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("backup source view: resolve agent executable: %w", err)
	}
	return exe, nil
}

// RunSourceView runs restic backup in a private mount namespace where the
// tenant home is a read-only bind of itself that refuses to follow symlinks.
// The bind keeps the home's path and device, so snapshot paths and parent
// snapshot matching do not change. It replaces the process with restic and
// returns only when that could not happen; restic's exit status, including
// 3 for files it could not read, is the process's.
func RunSourceView(args []string) error {
	home, resticArgs, err := parseSourceViewArgs(args)
	if err != nil {
		return err
	}
	info, err := os.Lstat(home)
	if err != nil {
		return fmt.Errorf("backup source view: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("backup source view: tenant home %s is not a directory", home)
	}
	restic, err := findRestic()
	if err != nil {
		return err
	}

	// The namespace belongs to this thread only; never unlocked, so restic
	// is executed from it.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); err != nil {
		return fmt.Errorf("backup source view: unshare mount namespace: %w", err)
	}
	// Without this the bind would propagate back to the host's namespace.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("backup source view: make mounts private: %w", err)
	}
	if err := unix.Mount(home, home, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("backup source view: bind %s: %w", home, err)
	}
	attr := &unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY | unix.MOUNT_ATTR_NOSYMFOLLOW}
	if err := unix.MountSetattr(unix.AT_FDCWD, home, unix.AT_RECURSIVE|unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, attr); err != nil {
		return fmt.Errorf("backup source view: restrict %s: %w", home, err)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(home, &st); err != nil {
		return fmt.Errorf("backup source view: verify %s: %w", home, err)
	}
	if want := int64(unix.ST_RDONLY | stNoSymFollow); int64(st.Flags)&want != want {
		return fmt.Errorf("backup source view: %s is not read-only without symlinks (flags %#x)", home, st.Flags)
	}
	argv := append([]string{restic}, resticArgs...)
	err = unix.Exec(restic, argv, os.Environ()) // #nosec G204 -- restic from the fixed search path, arguments from the agent's runner
	return fmt.Errorf("backup source view: exec %s: %w", restic, err)
}

func findRestic() (string, error) {
	for _, dir := range filepath.SplitList(resticSearchPath) {
		path := filepath.Join(dir, "restic")
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return path, nil
		}
	}
	return "", fmt.Errorf("backup source view: restic not found in %s", resticSearchPath)
}
