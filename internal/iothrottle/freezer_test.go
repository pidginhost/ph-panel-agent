package iothrottle

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFreezer_FreezeThawFrozen(t *testing.T) {
	base := t.TempDir()
	tenant := "alice"
	require.NoError(t, os.MkdirAll(filepath.Join(base, tenant), 0o755))
	// Seed the control file so reads work, mimicking the kernel-created file.
	require.NoError(t, os.WriteFile(filepath.Join(base, tenant, "cgroup.freeze"), []byte("0\n"), 0o644))

	f := newFreezer(base)

	require.NoError(t, f.freeze(tenant))
	file, err := f.file(tenant)
	require.NoError(t, err)
	b, _ := os.ReadFile(file)
	assert.Equal(t, "1", string(b))
	frozen, err := f.frozen(tenant)
	require.NoError(t, err)
	assert.True(t, frozen)

	require.NoError(t, f.thaw(tenant))
	frozen, err = f.frozen(tenant)
	require.NoError(t, err)
	assert.False(t, frozen)
}

func TestFreezer_ErrorsWhenCgroupMissing(t *testing.T) {
	f := newFreezer(t.TempDir())
	assert.Error(t, f.freeze("ghost"), "freezing a non-existent cgroup must error")
}

func TestFreezer_RejectsTenantPathTraversal(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	require.NoError(t, os.MkdirAll(outside, 0o755))
	outsideFreeze := filepath.Join(outside, "cgroup.freeze")
	require.NoError(t, os.WriteFile(outsideFreeze, []byte("0"), 0o644))

	f := newFreezer(filepath.Join(base, "phpanel"))
	err := f.freeze(filepath.Join("..", "outside"))
	require.Error(t, err)

	b, readErr := os.ReadFile(outsideFreeze)
	require.NoError(t, readErr)
	assert.Equal(t, "0", string(b), "invalid tenant names must not escape the cgroup base")
}
