package provisioner_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// fakeCgroup gives dir the two cgroup v2 control files the drain reads and
// writes. Regular files let CI check what was written without root.
func fakeCgroup(t *testing.T, dir string, populated bool) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o755))
	setPopulated(t, dir, populated)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.kill"), nil, 0o600))
}

func setPopulated(t *testing.T, dir string, populated bool) {
	t.Helper()
	require.NoError(t, writeEvents(dir, populated))
}

// writeEvents replaces cgroup.events in one rename, so a concurrent reader
// never sees a truncated file.
func writeEvents(dir string, populated bool) error {
	value := "0"
	if populated {
		value = "1"
	}
	tmp := filepath.Join(dir, ".cgroup.events.tmp")
	if err := os.WriteFile(tmp, []byte("populated "+value+"\nfrozen 0\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "cgroup.events"))
}

func killWrites(t *testing.T, dir string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, "cgroup.kill"))
	require.NoError(t, err)
	return string(body)
}

// emptyOnKill models the kernel: once cgroup.kill is written, the cgroup
// empties. The returned channel yields the error of that update.
func emptyOnKill(dir string) <-chan error {
	done := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if body, err := os.ReadFile(filepath.Join(dir, "cgroup.kill")); err == nil && string(body) == "1" {
				done <- writeEvents(dir, false)
				return
			}
			time.Sleep(time.Millisecond)
		}
		done <- errors.New("cgroup.kill was never written")
	}()
	return done
}

func TestDrainCgroupLeavesEmptyCgroupUnkilled(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tenant-alice")
	fakeCgroup(t, dir, false)

	require.NoError(t, provisioner.DrainCgroup(dir))
	// Once written, even while empty, some kernels (7.0) kill every process
	// later cloned into the cgroup.
	assert.Empty(t, killWrites(t, dir), "an empty cgroup must never be killed")
}

func TestDrainCgroupKillsAndWaitsForProcesses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tenant-alice")
	fakeCgroup(t, dir, true)
	done := emptyOnKill(dir)

	require.NoError(t, provisioner.DrainCgroup(dir))
	require.NoError(t, <-done)
	assert.Equal(t, "1", killWrites(t, dir))
}

func TestDrainCgroupWithoutCgroupIsEmpty(t *testing.T) {
	base := t.TempDir()
	require.NoError(t, provisioner.DrainCgroup(filepath.Join(base, "missing")))
	// An existing directory without events has unknown population.
	require.Error(t, provisioner.DrainCgroup(base))
}

func TestDrainCgroupRejectsUnknownPopulation(t *testing.T) {
	for _, events := range []string{"frozen 0\n", "populated \n", "populated 2\n", "populated 0\npopulated 1\n"} {
		t.Run(events, func(t *testing.T) {
			dir := t.TempDir()
			fakeCgroup(t, dir, false)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.events"), []byte(events), 0o600))
			require.Error(t, provisioner.DrainCgroup(dir))
			assert.Empty(t, killWrites(t, dir), "unknown state must never trigger a kill")
		})
	}
}

// A runtime worker still exiting or a running cron job keeps the tenant
// cgroup populated, and rmdir then fails with EBUSY. Tenant removal kills
// what is left and removes the cgroup.
func TestRemoveCgroupKillsRemainingProcesses(t *testing.T) {
	base := t.TempDir()
	leaf := filepath.Join(base, "tenant-alice")
	fakeCgroup(t, leaf, true)
	done := emptyOnKill(leaf)

	require.NoError(t, provisioner.RemoveCgroup(base, "tenant-alice"))
	require.NoError(t, <-done)
	assert.NoDirExists(t, leaf)
}

// The leaf's cgroup.kill reaches its whole subtree. A child that is not a
// command cgroup is refused before anything in it can be killed.
func TestRemoveCgroupChecksChildrenBeforeKilling(t *testing.T) {
	for _, child := range []string{"operator-owned", "agent-cmd-1/operator-owned", "agent-cmd-1/agent-cmd-2"} {
		t.Run(child, func(t *testing.T) {
			base := t.TempDir()
			leaf := filepath.Join(base, "tenant-alice")
			fakeCgroup(t, leaf, true)
			require.NoError(t, os.MkdirAll(filepath.Join(leaf, child), 0o755))

			require.Error(t, provisioner.RemoveCgroup(base, "tenant-alice"))
			assert.Empty(t, killWrites(t, leaf))
			assert.DirExists(t, filepath.Join(leaf, child))
		})
	}
}

func TestRemoveCgroupFailureBlocksReuseUntilRemoved(t *testing.T) {
	for _, retry := range []string{"remove", "provision"} {
		t.Run(retry, func(t *testing.T) {
			t.Parallel()
			base := t.TempDir()
			leaf := filepath.Join(base, "tenant-alice")
			fakeCgroup(t, leaf, true)
			before, err := os.Stat(leaf)
			require.NoError(t, err)

			// A killed process that stays populated makes removal time out.
			require.Error(t, provisioner.RemoveCgroup(base, "tenant-alice"))
			assert.Equal(t, "1", killWrites(t, leaf))
			require.ErrorIs(t, provisioner.CheckCgroupReady(leaf), provisioner.ErrCgroupRemoving)

			// A restart must retain this refusal without any in-memory state.
			// Invalid population also blocks a new provision without deleting it.
			require.NoError(t, os.WriteFile(filepath.Join(leaf, "cgroup.events"), []byte("frozen 0\n"), 0o600))
			require.Error(t, provisioner.WriteCgroupLimits(base, "tenant-alice", provisioner.ResourceLimits{}, nil))
			after, err := os.Stat(leaf)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after))

			// Once the old processes exit, retry must remove the killed leaf.
			setPopulated(t, leaf, false)
			if retry == "remove" {
				require.NoError(t, provisioner.RemoveCgroup(base, "tenant-alice"))
				assert.NoDirExists(t, leaf)
			} else {
				require.NoError(t, provisioner.WriteCgroupLimits(base, "tenant-alice", provisioner.ResourceLimits{MemoryMaxBytes: 1024}, nil))
				assert.NoFileExists(t, filepath.Join(leaf, "cgroup.kill"), "the killed directory must not be reused")
			}
			require.NoError(t, provisioner.CheckCgroupReady(leaf))
		})
	}
}

func TestRemoveCgroupRequiresRemovalGuardBeforeKill(t *testing.T) {
	for _, state := range []string{"present", "absent"} {
		t.Run(state, func(t *testing.T) {
			base := t.TempDir()
			leaf := filepath.Join(base, "tenant-alice")
			if state == "present" {
				fakeCgroup(t, leaf, true)
			}
			marker := filepath.Join(base, ".removing-tenant-alice")
			require.NoError(t, os.WriteFile(marker, []byte("unknown"), 0o600))
			require.Error(t, provisioner.RemoveCgroup(base, "tenant-alice"))
			require.Error(t, provisioner.WriteCgroupLimits(base, "tenant-alice", provisioner.ResourceLimits{}, nil))
			body, err := os.ReadFile(marker)
			require.NoError(t, err)
			assert.Equal(t, "unknown", string(body))
			if state == "present" {
				assert.Empty(t, killWrites(t, leaf))
				assert.DirExists(t, leaf)
			} else {
				assert.NoDirExists(t, leaf)
			}
		})
	}
}

func TestCgroupRemovalRecoversAfterLeafWasRemoved(t *testing.T) {
	for _, retry := range []string{"delete", "provision"} {
		t.Run(retry, func(t *testing.T) {
			base := t.TempDir()
			marker := filepath.Join(base, ".removing-tenant-alice")
			require.NoError(t, os.Mkdir(marker, 0o700))
			if retry == "provision" {
				require.NoError(t, provisioner.WriteCgroupLimits(base, "tenant-alice", provisioner.ResourceLimits{}, nil))
				assert.DirExists(t, filepath.Join(base, "tenant-alice"))
			} else {
				require.NoError(t, provisioner.RemoveCgroup(base, "tenant-alice"))
				assert.NoDirExists(t, filepath.Join(base, "tenant-alice"))
			}
			assert.NoDirExists(t, marker)
		})
	}
}
