package quota

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// Run only in a private mount namespace with the disposable account and
// empty ext4 loopback filesystem described in the provisioner guide.
func TestReleaseLoopback(t *testing.T) {
	if os.Getenv("PHPANEL_RELEASE_QUOTA_LAB") != "private-loopback" {
		t.Skip("requires isolated ext4 quota lab")
	}
	const root = "/srv/quota-lab"
	const id = "00000000-1111-2222-3333-0123456789ab"
	const uid = 42017
	ref := TenantRef{Username: "phqlab", UID: uid, GID: uid, HomeDir: "/srv/labhome"}
	fs, err := DetectFilesystem(root)
	require.NoError(t, err)
	require.Regexp(t, "^/dev/loop[0-9]+$", fs.Source)
	require.Equal(t, root, fs.Mount)
	require.NoDirExists(t, filepath.Join(root, id))
	s := NewReleaseStore(root)
	ctx := t.Context()
	ensure := func(disk uint64) (bool, error) { return s.Ensure(ctx, id, ref, disk, 0) }
	path := filepath.Join(root, id)
	require.NoError(t, os.Symlink(ref.HomeDir, path))
	_, err = ensure(512 << 20)
	require.Error(t, err)
	require.Error(t, s.Remove(ctx, id, ref, true))
	require.NoError(t, os.Remove(path))
	_, err = ensure(25 << 30)
	require.ErrorContains(t, err, "insufficient")
	require.NoDirExists(t, path)
	exists, err := s.Exists(ctx, id, ref)
	require.NoError(t, err)
	require.False(t, exists)
	for _, tc := range []struct {
		mib     uint64
		changed bool
	}{{512, true}, {512, false}, {1024, true}, {512, true}} {
		changed, e := ensure(tc.mib << 20)
		require.NoError(t, e)
		require.Equal(t, tc.changed, changed)
		got, ok := s.vfs.currentLimits(ctx, root, ref.Username)
		require.True(t, ok)
		require.Equal(t, tc.mib*4096, got.blockHardKB)
		require.Equal(t, uint64(200000), got.inodeHard)
	}
	exists, err = s.Exists(ctx, id, ref)
	require.NoError(t, err)
	require.True(t, exists)
	require.NoError(t, s.vfs.writeLimits(ctx, root, ref, quotaLimits{blockHardKB: 2048, inodeHard: 100}))
	changed, err := ensure(512 << 20)
	require.NoError(t, err)
	require.True(t, changed)
	other := ref
	other.UID++
	_, err = s.Ensure(ctx, id, other, 512<<20, 0)
	require.Error(t, err)
	require.Error(t, s.Remove(ctx, id, other, true))
	require.Error(t, s.Remove(ctx, id, ref, false))
	require.NoError(t, os.Symlink(ref.HomeDir, filepath.Join(path, "link")))
	require.NoError(t, s.Remove(ctx, id, ref, true))
	require.NoDirExists(t, path)
	require.DirExists(t, ref.HomeDir)
	require.NoError(t, s.Remove(ctx, id, ref, true))
	res, err := platform.NewRealExecutor().Run(ctx, "repquota", "-uv", root)
	require.NoError(t, err)
	require.Zero(t, res.ExitCode)
	require.NotContains(t, res.Stdout, "2097152")
}
