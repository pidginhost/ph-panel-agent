package runtime

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func openTestSharedDir(t *testing.T, path string) *tenantfs.Dir {
	t.Helper()
	dir, err := tenantfs.OpenRoot(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, dir.Close()) })
	return dir
}

// shortSocketTestDir returns a directory whose paths fit in sun_path. macOS
// caps unix socket paths at 104 bytes and t.TempDir lives far deeper.
func shortSocketTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "phpanel-rt-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return dir
}

func listenUnix(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
}

func TestWaitForSocketAcceptsListenerOwnedByExpectedUID(t *testing.T) {
	path := filepath.Join(shortSocketTestDir(t), "alice.sock")
	listenUnix(t, path)

	require.NoError(t, waitForSocket(context.Background(), path, time.Second, []int{os.Geteuid()}))
}

func TestWaitForSocketRejectsListenerOwnedByAnotherUID(t *testing.T) {
	path := filepath.Join(shortSocketTestDir(t), "alice.sock")
	listenUnix(t, path)

	start := time.Now()
	err := waitForSocket(context.Background(), path, 5*time.Second, []int{os.Geteuid() + 1})
	require.ErrorContains(t, err, "owned by uid")
	assert.Less(t, time.Since(start), 2*time.Second,
		"a listener owned by another uid is a hijack, not a slow start: fail without waiting out the timeout")
}

func TestWaitForSocketRejectsSymlinkToListener(t *testing.T) {
	dir := shortSocketTestDir(t)
	target := filepath.Join(dir, "target.sock")
	listenUnix(t, target)
	link := filepath.Join(dir, "alice.sock")
	require.NoError(t, os.Symlink(target, link))

	err := waitForSocket(context.Background(), link, 5*time.Second, []int{os.Geteuid()})
	require.ErrorContains(t, err, "not a unix socket")
}

func TestWaitForSocketRequiresExpectedOwners(t *testing.T) {
	path := filepath.Join(shortSocketTestDir(t), "alice.sock")
	listenUnix(t, path)

	err := waitForSocket(context.Background(), path, time.Second, nil)
	require.ErrorContains(t, err, "owned by uid")
}

func TestRemoveForeignTenantSocketDir(t *testing.T) {
	euid := os.Geteuid()
	tests := []struct {
		name        string
		prepare     func(t *testing.T, path string)
		owner       int
		wantRemoved bool
	}{
		{
			name:    "missing entry",
			prepare: func(*testing.T, string) {},
			owner:   euid,
		},
		{
			name: "directory owned by the tenant is kept",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.Mkdir(path, 0o750))
				require.NoError(t, os.WriteFile(filepath.Join(path, "alice.sock"), nil, 0o600))
			},
			owner: euid,
		},
		{
			name: "directory owned by another uid is removed",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.Mkdir(path, 0o777))
				require.NoError(t, os.WriteFile(filepath.Join(path, "alice.sock"), nil, 0o600))
			},
			owner:       euid + 1,
			wantRemoved: true,
		},
		{
			name: "regular file is removed",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.WriteFile(path, nil, 0o600))
			},
			owner:       euid,
			wantRemoved: true,
		},
		{
			name: "symlink is removed without touching its target",
			prepare: func(t *testing.T, path string) {
				target := filepath.Join(filepath.Dir(path), "elsewhere")
				require.NoError(t, os.Mkdir(target, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(target, "keep"), []byte("x"), 0o600))
				require.NoError(t, os.Symlink(target, path))
			},
			owner:       euid,
			wantRemoved: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parent := t.TempDir()
			path := filepath.Join(parent, "alice")
			tt.prepare(t, path)

			require.NoError(t, removeForeignTenantSocketDir(openTestSharedDir(t, parent), "alice", tt.owner))
			if tt.wantRemoved {
				_, err := os.Lstat(path)
				require.ErrorIs(t, err, os.ErrNotExist)
			}
			if tt.name == "directory owned by the tenant is kept" {
				assert.FileExists(t, filepath.Join(path, "alice.sock"))
			}
			if tt.name == "symlink is removed without touching its target" {
				assert.FileExists(t, filepath.Join(parent, "elsewhere", "keep"))
			}
		})
	}
}

func TestCreateOwnedTenantSocketDir(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()

	t.Run("creates a private directory", func(t *testing.T) {
		parent := t.TempDir()
		path := filepath.Join(parent, "alice")
		require.NoError(t, createOwnedTenantSocketDir(openTestSharedDir(t, parent), "alice", uid, gid))
		assertTenantSocketDir(t, path, uid, gid)
	})

	t.Run("repairs the mode of an existing directory in place", func(t *testing.T) {
		parent := t.TempDir()
		path := filepath.Join(parent, "alice")
		require.NoError(t, os.Mkdir(path, 0o700))
		require.NoError(t, os.Chmod(path, 0o777))
		require.NoError(t, os.WriteFile(filepath.Join(path, "alice.sock"), nil, 0o600))

		require.NoError(t, createOwnedTenantSocketDir(openTestSharedDir(t, parent), "alice", uid, gid))
		assertTenantSocketDir(t, path, uid, gid)
		assert.FileExists(t, filepath.Join(path, "alice.sock"), "a live socket in the tenant's own directory must survive")
	})

	t.Run("refuses a symlink", func(t *testing.T) {
		parent := t.TempDir()
		target := filepath.Join(parent, "elsewhere")
		require.NoError(t, os.Mkdir(target, 0o700))
		path := filepath.Join(parent, "alice")
		require.NoError(t, os.Symlink(target, path))

		require.ErrorIs(t, createOwnedTenantSocketDir(openTestSharedDir(t, parent), "alice", uid, gid), tenantfs.ErrSymlink)
		info, err := os.Stat(target)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the symlink target must not be chmodded")
	})
}

func assertTenantSocketDir(t *testing.T, path string, uid, gid int) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.True(t, info.IsDir())
	assert.Equal(t, os.FileMode(0o750), info.Mode().Perm())
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uid, int(stat.Uid))
	assert.Equal(t, gid, int(stat.Gid))
}

func TestOpenSharedSocketDir(t *testing.T) {
	t.Run("private directory is accepted", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, 0o755))
		shared, err := openSharedSocketDir(dir)
		require.NoError(t, err)
		require.NoError(t, shared.Close())
	})
	for _, mode := range []os.FileMode{0o777, 0o775, 0o757, 0o777 | os.ModeSticky} {
		t.Run("writable by others "+mode.String(), func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, mode))
			_, err := openSharedSocketDir(dir)
			require.ErrorContains(t, err, "writable")
		})
	}
	t.Run("symlink is refused", func(t *testing.T) {
		parent := t.TempDir()
		link := filepath.Join(parent, "sockets")
		require.NoError(t, os.Symlink(t.TempDir(), link))
		_, err := openSharedSocketDir(link)
		require.ErrorIs(t, err, tenantfs.ErrSymlink)
	})
	t.Run("missing directory is refused", func(t *testing.T) {
		_, err := openSharedSocketDir(filepath.Join(t.TempDir(), "missing"))
		require.Error(t, err)
	})
}
