package quota

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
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
