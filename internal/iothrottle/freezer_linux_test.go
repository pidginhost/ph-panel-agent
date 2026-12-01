//go:build linux

package iothrottle

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cgroupFrozen reads cgroup.events and reports the kernel's frozen state.
func cgroupFrozen(t *testing.T, cgDir string) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(cgDir, "cgroup.events"))
	require.NoError(t, err)
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "frozen ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "frozen ")) == "1"
		}
	}
	return false
}

func waitFrozen(t *testing.T, cgDir string, want bool) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if cgroupFrozen(t, cgDir) == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("cgroup %s did not reach frozen=%v within 1s", cgDir, want)
}

// TestFreezer_RealCgroupFreezesProcess creates a real cgroup v2 child, puts a
// live process in it, and asserts our actuator freezes and thaws it via the
// kernel. Needs root; skips otherwise.
func TestFreezer_RealCgroupFreezesProcess(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to manage cgroups")
	}
	const base = "/sys/fs/cgroup"
	const name = "iothrottle-it"
	cgDir := filepath.Join(base, name)

	if err := os.Mkdir(cgDir, 0o755); err != nil && !os.IsExist(err) {
		// CI containers run as root but mount /sys/fs/cgroup read-only, so a
		// writable cgroup hierarchy is not guaranteed even with euid 0. Skip
		// rather than fail when the environment can't host a test cgroup.
		t.Skipf("cannot create test cgroup (need a writable cgroup2 hierarchy): %v", err)
	}

	f := newFreezer(base)
	// Make sure we always thaw, evacuate, and remove the cgroup.
	t.Cleanup(func() {
		_ = f.thaw(name)
		_ = os.Remove(cgDir)
	})

	require.NoError(t, f.thaw(name)) // baseline thawed

	cmd := exec.Command("sleep", "60")
	require.NoError(t, cmd.Start())
	pid := cmd.Process.Pid
	t.Cleanup(func() {
		// Move the process back to the root cgroup, then kill+reap, so the
		// test cgroup is empty and removable.
		_ = os.WriteFile(filepath.Join(base, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644)
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	require.NoError(t, os.WriteFile(filepath.Join(cgDir, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0o644))

	require.NoError(t, f.freeze(name))
	waitFrozen(t, cgDir, true)
	assert.True(t, cgroupFrozen(t, cgDir), "process cgroup must be frozen")

	require.NoError(t, f.thaw(name))
	waitFrozen(t, cgDir, false)
	assert.False(t, cgroupFrozen(t, cgDir), "process cgroup must be thawed")
}
