package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// AttachCgroup writes the pid only to an existing cgroup v2 control file.
// Checking the opened descriptor prevents an ordinary file from being
// mistaken for a successful attachment, even if it predates this invocation.
func (osSystem) AttachCgroup(procsPath string, pid int) error {
	if err := provisioner.CheckCgroupReady(filepath.Dir(procsPath)); err != nil {
		return err
	}
	// Do not follow a final symlink or block on a FIFO before checking the
	// filesystem. The path is fixed by cgexec.Validate; it is never created.
	f, err := os.OpenFile(procsPath, os.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) // #nosec G304 -- procsPath is pinned to <cgroupBase>/tenant-<validated username>/cgroup.procs by cgexec.Validate
	if err != nil {
		return err
	}
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &stat); err != nil {
		return errors.Join(fmt.Errorf("inspect cgroup filesystem: %w", err), f.Close())
	}
	if stat.Type != unix.CGROUP2_SUPER_MAGIC {
		return errors.Join(fmt.Errorf("attachment target is not on cgroup v2"), f.Close())
	}
	if err := provisioner.CheckCgroupReady(filepath.Dir(procsPath)); err != nil {
		return errors.Join(err, f.Close())
	}
	if _, err := f.WriteString(strconv.Itoa(pid)); err != nil {
		return errors.Join(err, f.Close())
	}
	return f.Close()
}
