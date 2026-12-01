package iothrottle

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTenantCgroupNameMatchesRuntimeProvisioner(t *testing.T) {
	name, err := tenantCgroupName("alice")
	require.NoError(t, err)
	assert.Equal(t, "tenant-alice", name)
}

func TestTenantCgroupNameRejectsUnsafeUsernames(t *testing.T) {
	tests := []string{"", "../alice", "team/alice", `team\alice`, "bad user", "-alice"}
	for _, username := range tests {
		t.Run(username, func(t *testing.T) {
			_, err := tenantCgroupName(username)
			require.Error(t, err)
		})
	}
}

func TestTenantSourceResolvesPrefixedRuntimeCgroup(t *testing.T) {
	const base = "/sys/fs/cgroup/phpanel"
	var resolvedPath string
	source := newTenantSource(base, func() []TenantInfo {
		return []TenantInfo{{Username: "alice", WriteBPS: 1024}}
	}, func(path string) (uint64, error) {
		resolvedPath = path
		return 42, nil
	})

	got := source()

	require.Len(t, got, 1)
	assert.Equal(t, filepath.Join(base, "tenant-alice"), resolvedPath)
	assert.Equal(t, TenantBudget{Name: "tenant-alice", CgroupID: 42, WriteBPS: 1024}, got[0])
}

func TestTenantSourceIncludesUnthrottledTenantsForStaleThaw(t *testing.T) {
	source := newTenantSource("/sys/fs/cgroup/phpanel", func() []TenantInfo {
		return []TenantInfo{{Username: "alice"}}
	}, func(_ string) (uint64, error) {
		return 42, nil
	})

	got := source()

	require.Len(t, got, 1)
	assert.Equal(t, TenantBudget{Name: "tenant-alice", CgroupID: 42}, got[0])
}

func TestTenantSourceSkipsInvalidAndMissingCgroups(t *testing.T) {
	errMissing := errors.New("missing cgroup")
	source := newTenantSource("/sys/fs/cgroup/phpanel", func() []TenantInfo {
		return []TenantInfo{
			{Username: "alice"},
			{Username: "../bob", WriteBPS: 1024},
			{Username: "carol", WriteBPS: 2048},
			{Username: "dave", ReadBPS: 4096},
		}
	}, func(path string) (uint64, error) {
		if filepath.Base(path) == "tenant-carol" {
			return 0, errMissing
		}
		return 7, nil
	})

	got := source()

	require.Len(t, got, 2)
	assert.Equal(t, TenantBudget{Name: "tenant-alice", CgroupID: 7}, got[0])
	assert.Equal(t, TenantBudget{Name: "tenant-dave", CgroupID: 7, ReadBPS: 4096}, got[1])
}

// Kernel counters include descendants, even after a command exits, so the
// source must only request the tenant counter and never add child counters.
func TestTenantSourceUsesHierarchicalCounter(t *testing.T) {
	base := t.TempDir()
	leaf := filepath.Join(base, "tenant-alice")
	require.NoError(t, os.MkdirAll(filepath.Join(leaf, "agent-cmd-1"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(leaf, "cgroup.procs"), nil, 0o644))
	ids := map[string]uint64{leaf: 42}
	source := newTenantSource(base, func() []TenantInfo {
		return []TenantInfo{{Username: "alice", WriteBPS: 1024}}
	}, func(path string) (uint64, error) {
		assert.Equal(t, leaf, path)
		id, ok := ids[path]
		if !ok {
			return 0, errors.New("not a cgroup")
		}
		return id, nil
	})

	got := source()

	require.Len(t, got, 1)
	assert.Equal(t, TenantBudget{Name: "tenant-alice", CgroupID: 42, WriteBPS: 1024}, got[0])
}
