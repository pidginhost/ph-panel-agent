package quota

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

func TestSelect_ZFSHomeBase(t *testing.T) {
	mi := writeMountinfo(t,
		mountLine("/", "rw", "ext4", "/dev/sda1"),
		mountLine("/home", "rw", "zfs", "tank/home"),
	)
	b, err := selectBackend(platform.NewMockExecutor(), "/home", mi)
	require.NoError(t, err)
	assert.Equal(t, "zfs", b.Name())
	z, ok := b.(*ZFSQuota)
	require.True(t, ok)
	assert.Equal(t, "tank/home", z.parent)
}

func TestSelect_Ext4HomeBase(t *testing.T) {
	mi := writeMountinfo(t, mountLine("/home", "rw,usrquota", "ext4", "/dev/sda1"))
	b, err := selectBackend(platform.NewMockExecutor(), "/home", mi)
	require.NoError(t, err)
	assert.Equal(t, "vfsquota", b.Name())
}

func TestSelect_DetectFailureFallsBackToVFS(t *testing.T) {
	b, err := selectBackend(platform.NewMockExecutor(), "/home", filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err, "fallback must be reported, not silent")
	require.NotNil(t, b)
	assert.Equal(t, "vfsquota", b.Name())
}

func TestDiskLimitMB(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("repquota", platform.CmdResult{Stdout: "FileHardLimit,BlockSoftLimit,User,BlockHardLimit,FileSoftLimit\n0,0,alice,10240,0\n"}, nil)
	v := NewVFSQuota(exec, "/home")
	mb, err := v.DiskLimitMB(t.Context(), "alice")
	require.NoError(t, err)
	assert.EqualValues(t, 10, mb)
	_, err = v.DiskLimitMB(t.Context(), "unknown")
	require.Error(t, err)
	z := NewZFSQuota(exec, "tank/home")
	exec.Register("zfs", platform.CmdResult{Stdout: "10485760\n"}, nil)
	mb, err = z.DiskLimitMB(t.Context(), "alice")
	require.NoError(t, err)
	assert.EqualValues(t, 10, mb)
	exec.Register("zfs", platform.CmdResult{Stdout: "none\n"}, nil)
	mb, err = z.DiskLimitMB(t.Context(), "alice")
	require.NoError(t, err)
	assert.Zero(t, mb)
}
