//go:build linux

package runtime

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// configureProcessCgroup asks os/exec to use clone3(CLONE_INTO_CGROUP). This
// closes the post-start race where a runtime could fork before its parent PID
// was written to cgroup.procs, leaving descendants outside tenant limits.
func configureProcessCgroup(cmd *exec.Cmd, cgroupDir string) (func() error, error) {
	if cgroupDir == "" {
		return func() error { return nil }, nil
	}
	if err := provisioner.CheckCgroupReady(cgroupDir); err != nil {
		return nil, err
	}
	dir, err := os.Open(cgroupDir) // #nosec G304 -- agent-owned cgroup path assembled by the runtime provisioner
	if err != nil {
		return nil, fmt.Errorf("open process cgroup %s: %w", cgroupDir, err)
	}
	if err := provisioner.CheckCgroupReady(cgroupDir); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	// #nosec G115 -- dir.Fd() is a kernel file descriptor: a small non-negative
	// int returned as uintptr; the int(...) conversion cannot overflow, and
	// SysProcAttr.CgroupFD is itself typed int.
	cmd.SysProcAttr.CgroupFD = int(dir.Fd())
	return dir.Close, nil
}
