//go:build linux

package tenantcmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// commandCgroupPrefix names the cgroups RunAsTenant creates below a tenant's
// leaf.
const commandCgroupPrefix = "agent-cmd-"

// commandCgroup is the cgroup one tenant command runs in. It is a child of
// the tenant's leaf, so the leaf's limits cover the command, while killing it
// reaches only the command and never the tenant's runtime in the leaf.
type commandCgroup struct {
	dir string
	fd  *os.File
}

// placeInCgroup creates a command cgroup below tenantDir and has cmd start in
// it through clone3(CLONE_INTO_CGROUP), so no descendant can be created
// outside it. An empty tenantDir places nothing.
func placeInCgroup(cmd *exec.Cmd, tenantDir string) (*commandCgroup, error) {
	if tenantDir == "" {
		return nil, nil
	}
	if err := provisioner.CheckCgroupReady(tenantDir); err != nil {
		return nil, err
	}
	// The system stage creates every tenant's leaf. Without it the command
	// would run under none of the tenant's limits, so fail closed.
	dir, err := os.MkdirTemp(tenantDir, commandCgroupPrefix)
	if err != nil {
		return nil, fmt.Errorf("create command cgroup in %s: %w", tenantDir, err)
	}
	fd, err := os.Open(dir) // #nosec G304 -- dir was just created below the agent-owned tenant cgroup
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open command cgroup: %w", err), os.Remove(dir))
	}
	fdNum := int(fd.Fd()) // #nosec G115 -- a live file descriptor fits in int
	var stat unix.Statfs_t
	if err := unix.Fstatfs(fdNum, &stat); err != nil {
		return nil, errors.Join(fmt.Errorf("inspect command cgroup filesystem: %w", err), fd.Close(), os.Remove(dir))
	}
	if stat.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, errors.Join(fmt.Errorf("tenant cgroup %s is not on cgroup v2", tenantDir), fd.Close(), os.Remove(dir))
	}
	if err := provisioner.CheckCgroupReady(tenantDir); err != nil {
		return nil, errors.Join(err, fd.Close(), os.Remove(dir))
	}
	cgroup := &commandCgroup{dir: dir, fd: fd}
	// clone3 predates cgroup.kill. Check that the command cgroup has one
	// before launching code whose descendants may escape sudo's process
	// group. Only open it: once written, even while empty, some kernels
	// (7.0) kill every process later cloned into the cgroup.
	if err := cgroup.checkKill(); err != nil {
		return nil, errors.Join(fmt.Errorf("prepare command cgroup cleanup: %w", err), fd.Close(), os.Remove(dir))
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = fdNum
	return cgroup, nil
}

// checkKill opens the command cgroup's cgroup.kill for writing without
// writing it.
func (c *commandCgroup) checkKill() error {
	f, err := os.OpenFile(filepath.Join(c.dir, "cgroup.kill"), os.O_WRONLY, 0) // #nosec G304 -- control file of the command cgroup placeInCgroup created
	if err != nil {
		return fmt.Errorf("open command cgroup kill control: %w", err)
	}
	return f.Close()
}

// kill SIGKILLs every process in the command cgroup, including any that left
// the command's process group.
func (c *commandCgroup) kill() error {
	return provisioner.KillCgroup(c.dir)
}

// release kills whatever the command left in its cgroup, waits for the
// cgroup to empty and removes it. A command that left nothing behind needs
// no kill.
func (c *commandCgroup) release() error {
	return errors.Join(c.remove(), c.fd.Close())
}

func (c *commandCgroup) remove() error {
	if err := provisioner.DrainCgroup(c.dir); err != nil {
		return err
	}
	if err := os.Remove(c.dir); err != nil {
		return fmt.Errorf("remove command cgroup: %w", err)
	}
	return nil
}

// SweepCommandCgroups kills and removes the command cgroups below every
// tenant leaf under base. One outlives its agent when the agent dies
// mid-command, and nothing then waits for or bounds what runs in it. Call it
// at startup, before any tenant command runs. An empty base sweeps nothing.
func SweepCommandCgroups(base string) error {
	if base == "" {
		return nil
	}
	tenants, err := os.ReadDir(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list command cgroups: %w", err)
	}
	var errs []error
	for _, tenant := range tenants {
		if !tenant.IsDir() || !strings.HasPrefix(tenant.Name(), provisioner.TenantCgroupName("")) {
			continue
		}
		dir := filepath.Join(base, tenant.Name())
		children, err := os.ReadDir(dir)
		if err != nil {
			errs = append(errs, fmt.Errorf("list tenant command cgroups: %w", err))
			continue
		}
		for _, child := range children {
			if child.IsDir() && strings.HasPrefix(child.Name(), commandCgroupPrefix) {
				errs = append(errs, (&commandCgroup{dir: filepath.Join(dir, child.Name())}).remove())
			}
		}
	}
	return errors.Join(errs...)
}
