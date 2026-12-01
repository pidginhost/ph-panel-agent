//go:build linux

package provisioner_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// A command cgroup tenantcmd left below the leaf, for example after an agent
// crash, stays once its processes exit. rmdir of the leaf fails while it
// remains, so tenant removal must take it first. Needs root on a host with a
// writable cgroup v2 hierarchy.
func TestRemoveCgroupRemovesLeftoverCommandCgroupsLive(t *testing.T) {
	base := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("phpanel-provisioner-test-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Skipf("requires writable cgroup v2: %v", err)
	}
	leaf := filepath.Join(base, "tenant-alice")
	child := filepath.Join(leaf, "agent-cmd-1")
	t.Cleanup(func() {
		_ = os.Remove(child)
		_ = os.Remove(leaf)
		assert.NoError(t, os.Remove(base))
	})
	require.NoError(t, os.Mkdir(leaf, 0o755))
	require.NoError(t, os.Mkdir(child, 0o755))

	require.NoError(t, provisioner.RemoveCgroup(base, "tenant-alice"))
	assert.NoDirExists(t, leaf)
}

// Processes left in the tenant cgroup, in the leaf or in a command cgroup
// below it, are killed and the cgroup is removed. Without the kill, rmdir
// fails with EBUSY and tenant removal leaves the account on the node. Needs
// root on a host with a writable cgroup v2 hierarchy.
func TestRemoveCgroupKillsRemainingProcessesLive(t *testing.T) {
	base := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("phpanel-provisioner-test-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Skipf("requires writable cgroup v2: %v", err)
	}
	leaf := filepath.Join(base, "tenant-alice")
	child := filepath.Join(leaf, "agent-cmd-1")
	var procs []*exec.Cmd
	t.Cleanup(func() {
		for _, cmd := range procs {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = os.Remove(child)
		_ = os.Remove(leaf)
		assert.NoError(t, os.Remove(base))
	})
	require.NoError(t, os.Mkdir(leaf, 0o755))
	require.NoError(t, os.Mkdir(child, 0o755))
	// The runtime runs in the leaf and tenant commands in children of it.
	for _, dir := range []string{leaf, child} {
		cmd := exec.Command("sleep", "600")
		require.NoError(t, cmd.Start())
		procs = append(procs, cmd)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(cmd.Process.Pid)), 0o644))
	}

	require.NoError(t, provisioner.RemoveCgroup(base, "tenant-alice"))
	assert.NoDirExists(t, leaf)
	for _, cmd := range procs {
		var exitErr *exec.ExitError
		require.ErrorAs(t, cmd.Wait(), &exitErr)
		status, ok := exitErr.Sys().(syscall.WaitStatus)
		require.True(t, ok)
		assert.Equal(t, syscall.SIGKILL, status.Signal())
	}
	procs = nil
}

// Model an agent crash after the kill but before rmdir. Provisioning must
// replace the poisoned leaf before clone3 can start another runtime in it.
func TestRecoverKilledTenantCgroupLive(t *testing.T) {
	base := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("phpanel-recovery-test-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Skipf("requires writable cgroup v2: %v", err)
	}
	leaf := filepath.Join(base, "tenant-alice")
	marker := filepath.Join(base, ".removing-tenant-alice")
	t.Cleanup(func() {
		assert.NoError(t, provisioner.RemoveCgroup(base, "tenant-alice"))
		assert.NoError(t, os.Remove(base))
	})
	require.NoError(t, os.Mkdir(leaf, 0o755))
	require.NoError(t, os.Mkdir(marker, 0o700))
	old, err := os.Open(leaf)
	require.NoError(t, err)
	defer old.Close()
	before, err := old.Stat()
	require.NoError(t, err)
	cmd := exec.Command("sleep", "600")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(old.Fd())} // #nosec G115 -- a live descriptor fits in int
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			require.NoError(t, cmd.Process.Kill())
			var exitErr *exec.ExitError
			require.ErrorAs(t, cmd.Wait(), &exitErr)
		}
	})
	require.NoError(t, provisioner.DrainCgroup(leaf))
	var exitErr *exec.ExitError
	require.ErrorAs(t, cmd.Wait(), &exitErr)

	require.NoError(t, provisioner.EnsureTenantCgroup(base, &provisioner.TenantInfo{Username: "alice", HomeDir: t.TempDir()}))
	require.NoError(t, provisioner.CheckCgroupReady(leaf))
	fresh, err := os.Open(leaf)
	require.NoError(t, err)
	defer fresh.Close()
	after, err := fresh.Stat()
	require.NoError(t, err)
	assert.False(t, os.SameFile(before, after), "the killed cgroup must be removed, not reused")
	probe := exec.Command("true")
	probe.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(fresh.Fd())} // #nosec G115 -- a live descriptor fits in int
	require.NoError(t, probe.Run(), "a replacement runtime must survive clone3 placement")
}
