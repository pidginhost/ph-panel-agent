package mail

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func TestChownTenantDirPreservesFilesystemErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		closed bool
	}{
		{name: "ownership handoff"},
		{name: "closed descriptor", closed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := tenantfs.OpenRoot(t.TempDir())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, dir.Close()) })
			if tc.closed {
				require.NoError(t, dir.Close())
			}

			uid, gid := os.Getuid()+1001, os.Getgid()+1001
			err = chownTenantDir(dir, uid, gid)
			if tc.closed {
				require.ErrorIs(t, err, syscall.EBADF, "stat failures must survive the unprivileged chown fallback")
				return
			}
			require.NoError(t, err, "unprivileged ownership handoffs still tolerate permission failures")
			info, err := dir.Stat()
			require.NoError(t, err)
			wantUID, wantGID := expectedTenantOwner(uid, gid)
			assert.EqualValues(t, wantUID, info.UID)
			assert.EqualValues(t, wantGID, info.GID)
		})
	}
}

func TestOpenedTenantFileHoldsDetectsConcurrentChanges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, string, time.Time)
		want   bool
	}{
		{name: "unchanged", want: true},
		{name: "removed", change: func(t *testing.T, path string, _ time.Time) {
			require.NoError(t, os.Remove(path))
		}},
		{name: "replaced by same content and metadata", change: func(t *testing.T, path string, mtime time.Time) {
			require.NoError(t, os.Rename(path, path+".old"))
			require.NoError(t, os.WriteFile(path, []byte("managed"), 0o640))
			require.NoError(t, os.Chtimes(path, mtime, mtime))
		}},
		{name: "replaced by symlink", change: func(t *testing.T, path string, _ time.Time) {
			require.NoError(t, os.Rename(path, path+".old"))
			require.NoError(t, os.Symlink(path+".old", path))
		}},
		{name: "permissions changed", change: func(t *testing.T, path string, _ time.Time) {
			require.NoError(t, os.Chmod(path, 0o600))
		}},
		{name: "modified during comparison", change: func(t *testing.T, path string, mtime time.Time) {
			require.NoError(t, os.Chtimes(path, mtime, mtime.Add(time.Hour)))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, "script")
			require.NoError(t, os.WriteFile(path, []byte("managed"), 0o640))
			dir, err := tenantfs.OpenRoot(home)
			require.NoError(t, err)
			defer func() { require.NoError(t, dir.Close()) }()
			file, info, err := dir.OpenFile("script")
			require.NoError(t, err)
			defer file.Close()
			// Reproduce a change between opening the comparison descriptor
			// and finishing the read without depending on goroutine timing.
			if tc.change != nil {
				tc.change(t, path, info.ModTime)
			}

			holds, err := openedTenantFileHolds(dir, "script", file, info, []byte("managed"))

			require.NoError(t, err)
			assert.Equal(t, tc.want, holds)
		})
	}
}
