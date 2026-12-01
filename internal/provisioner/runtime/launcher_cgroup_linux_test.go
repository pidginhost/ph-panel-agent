//go:build linux

package runtime

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestConfigureProcessCgroupUsesAtomicClonePlacement(t *testing.T) {
	cmd := exec.Command("true")
	closeCgroup, err := configureProcessCgroup(cmd, t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, closeCgroup()) })

	require.NotNil(t, cmd.SysProcAttr)
	assert.True(t, cmd.SysProcAttr.UseCgroupFD)
	assert.GreaterOrEqual(t, cmd.SysProcAttr.CgroupFD, 0)
}

func TestConfigureProcessCgroupRejectsPendingRemoval(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "tenant-alice")
	require.NoError(t, os.Mkdir(dir, 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(base, ".removing-tenant-alice"), 0o700))
	cmd := exec.Command("true")
	closeCgroup, err := configureProcessCgroup(cmd, dir)
	if closeCgroup != nil {
		t.Cleanup(func() { require.NoError(t, closeCgroup()) })
	}
	require.ErrorIs(t, err, provisioner.ErrCgroupRemoving)
	assert.Nil(t, cmd.SysProcAttr)
}
