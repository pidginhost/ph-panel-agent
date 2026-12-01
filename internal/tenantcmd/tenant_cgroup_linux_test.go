//go:build linux

package tenantcmd_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// liveTenantCgroup makes a throwaway cgroup base holding a tenant-alice leaf
// and resolves alice against it. It needs root on a host with a writable
// cgroup v2 hierarchy, the same gate as phpanel-cgexec's live attach test.
func liveTenantCgroup(t *testing.T) (tenantcmd.Tenant, string) {
	t.Helper()
	base := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("phpanel-tenantcmd-test-%d-%d", os.Getpid(), time.Now().UnixNano()))
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Skipf("requires writable cgroup v2: %v", err)
	}
	t.Cleanup(func() { assert.NoError(t, os.Remove(base)) })
	var stat unix.Statfs_t
	require.NoError(t, unix.Statfs(base, &stat))
	if stat.Type != unix.CGROUP2_SUPER_MAGIC {
		t.Skip("requires writable cgroup v2: /sys/fs/cgroup is not cgroup v2")
	}
	leaf := filepath.Join(base, "tenant-alice")
	require.NoError(t, os.Mkdir(leaf, 0o755))
	t.Cleanup(func() { assert.NoError(t, os.Remove(leaf)) })
	tenant, err := tenantcmd.Resolver{CgroupBase: base}.Resolve(context.Background(), "alice")
	require.NoError(t, err)
	return tenant, leaf
}

func childCgroups(t *testing.T, leaf string) []string {
	t.Helper()
	entries, err := os.ReadDir(leaf)
	require.NoError(t, err)
	var dirs []string
	for _, entry := range entries {
		if entry.IsDir() {
			dirs = append(dirs, entry.Name())
		}
	}
	return dirs
}

// The command starts in its own cgroup below the tenant's leaf, and a
// process it left running, even in a new session, is killed when the
// command ends, so the cgroup can be removed.
func TestRunAsTenantRunsInTheTenantCgroupLive(t *testing.T) {
	tenant, leaf := liveTenantCgroup(t)
	fakeSudo(t, `setsid sleep 60 </dev/null >/dev/null 2>&1 &
cat /proc/self/cgroup`)

	stdout, _, err := tenantcmd.RunAsTenant(context.Background(), tenant, tenantSpec(), "wp", "core", "update")
	require.NoError(t, err)
	assert.Contains(t, stdout, "/"+filepath.Base(filepath.Dir(leaf))+"/tenant-alice/agent-cmd-")
	assert.Empty(t, childCgroups(t, leaf), "the command cgroup must be drained and removed")
}

func TestRunAsTenantPreservesExitStatusAfterCleanupLive(t *testing.T) {
	tenant, leaf := liveTenantCgroup(t)
	fakeSudo(t, "exit 1")
	_, _, err := tenantcmd.RunAsTenant(context.Background(), tenant, tenantSpec(), "git", "config", "--get", "remote.origin.url")
	require.Error(t, err)
	exitErr, ok := err.(*exec.ExitError)
	require.True(t, ok, "successful cleanup must preserve the plain command exit status: %v", err)
	assert.Equal(t, 1, exitErr.ExitCode())
	assert.Empty(t, childCgroups(t, leaf))
}

func TestRunAsTenantRequiresCgroupKillLive(t *testing.T) {
	tenant, leaf := liveTenantCgroup(t)
	_, capabilityErr := os.Stat(filepath.Join(leaf, "cgroup.kill"))
	if capabilityErr != nil {
		require.True(t, os.IsNotExist(capabilityErr), "cannot inspect cgroup.kill: %v", capabilityErr)
	}
	fakeSudo(t, "printf ran")
	stdout, _, err := tenantcmd.RunAsTenant(context.Background(), tenant, tenantSpec(), "wp")
	if capabilityErr != nil {
		require.Error(t, err, "kernels with clone3 but no cgroup.kill must refuse commands before starting them")
		assert.Empty(t, stdout)
	} else {
		require.NoError(t, err)
		assert.Equal(t, "ran", stdout)
	}
	assert.Empty(t, childCgroups(t, leaf))
}

// A timeout kills the whole command cgroup, including a process that
// escaped the process group with setsid, rather than only sudo's group.
func TestRunAsTenantTimeoutKillsTheCommandCgroupLive(t *testing.T) {
	tenant, leaf := liveTenantCgroup(t)
	fakeSudo(t, `setsid sleep 60 </dev/null >/dev/null 2>&1 &
exec sleep 60`)

	spec := tenantSpec()
	spec.Timeout = 200 * time.Millisecond
	started := time.Now()
	_, _, err := tenantcmd.RunAsTenant(context.Background(), tenant, spec, "wp", "core", "update")
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "timed out after"), err.Error())
	assert.Less(t, time.Since(started), 30*time.Second)
	assert.Empty(t, childCgroups(t, leaf), "the command cgroup must be drained and removed")
}

// A command cgroup outlives its agent when the agent dies mid-command, and
// nothing then bounds what runs in it. The startup sweep kills and removes
// every one, and leaves other entries in the tenant cgroup alone.
func TestSweepCommandCgroupsKillsLeftoversLive(t *testing.T) {
	_, leaf := liveTenantCgroup(t)
	base := filepath.Dir(leaf)
	leftover := filepath.Join(leaf, "agent-cmd-crashed")
	require.NoError(t, os.Mkdir(leftover, 0o755))
	t.Cleanup(func() { _ = os.Remove(leftover) })
	other := filepath.Join(leaf, "not-a-command")
	require.NoError(t, os.Mkdir(other, 0o755))
	t.Cleanup(func() { assert.NoError(t, os.Remove(other)) })

	dir, err := os.Open(leftover)
	require.NoError(t, err)
	orphan := exec.Command("sleep", "60")
	orphan.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(dir.Fd())}
	require.NoError(t, orphan.Start())
	require.NoError(t, dir.Close())
	exited := make(chan error, 1)
	go func() { exited <- orphan.Wait() }()

	require.NoError(t, tenantcmd.SweepCommandCgroups(base))
	assert.NoDirExists(t, leftover)
	assert.DirExists(t, other)
	select {
	case err := <-exited:
		assert.Error(t, err, "the leftover command must end by signal")
	case <-time.After(10 * time.Second):
		t.Fatal("the leftover command was not killed")
	}
}

func TestSweepCommandCgroupsWithNothingToSweep(t *testing.T) {
	require.NoError(t, tenantcmd.SweepCommandCgroups(""))
	require.NoError(t, tenantcmd.SweepCommandCgroups(t.TempDir()))
}

func TestSweepCommandCgroupsSurfacesScanErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		base string
	}{
		{name: "ordinary path", base: "base"},
		{name: "literal glob characters", base: "base[1]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), tc.base)
			require.NoError(t, os.WriteFile(base, nil, 0o600))
			require.Error(t, tenantcmd.SweepCommandCgroups(base))
		})
	}
}
