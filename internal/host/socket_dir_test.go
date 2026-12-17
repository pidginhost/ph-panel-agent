package host

import (
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnsureSharedSocketDirTightensLegacyMode(t *testing.T) {
	socketDir := filepath.Join(t.TempDir(), "phpanel")
	require.NoError(t, os.Mkdir(socketDir, 0o700))
	require.NoError(t, os.Chmod(socketDir, 0o777|os.ModeSticky))

	require.NoError(t, ensureSharedSocketDir(socketDir))

	info, err := os.Lstat(socketDir)
	require.NoError(t, err)
	assert.Equal(t, os.ModeDir|0o755, info.Mode(), "no tenant may create entries in the shared socket dir")
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, os.Geteuid(), int(stat.Uid))
}

func TestEnsureSharedSocketDirCreatesMissingDir(t *testing.T) {
	socketDir := filepath.Join(t.TempDir(), "run", "phpanel")

	require.NoError(t, ensureSharedSocketDir(socketDir))

	info, err := os.Lstat(socketDir)
	require.NoError(t, err)
	assert.Equal(t, os.ModeDir|0o755, info.Mode())
}

func TestEnsureSharedSocketDirRefusesSymlink(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "elsewhere")
	require.NoError(t, os.Mkdir(target, 0o700))
	socketDir := filepath.Join(parent, "phpanel")
	require.NoError(t, os.Symlink(target, socketDir))

	require.Error(t, ensureSharedSocketDir(socketDir))

	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "the symlink target must not be chmodded")
}

func TestEnsureSharedSocketDirRejectsNonCanonicalPath(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	require.NoError(t, os.Mkdir(target, 0o700))
	link := filepath.Join(parent, "link")
	require.NoError(t, os.Symlink(target, link))

	// A trailing slash makes O_NOFOLLOW apply after resolving the link.
	require.Error(t, ensureSharedSocketDir(link+"/"))
	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestSweepLegacySocketDirChecksCompatibilityLinkTarget(t *testing.T) {
	for _, tt := range []struct {
		name   string
		target string
		exists bool
		keep   bool
	}{
		{name: "own socket", target: "alice/alice.sock", exists: true, keep: true},
		{name: "another tenant", target: "bob/bob.sock", exists: true},
		{name: "another pool", target: "alice/alice.php-8.3.sock", exists: true},
		{name: "outside socket directory", target: "../../elsewhere", exists: true},
		{name: "removed tenant", target: "alice/alice.sock"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			// Ownership alone does not prove provenance: an agent-owned
			// symlink can be moved or hard-linked from a writable directory.
			source := filepath.Join(t.TempDir(), "link")
			require.NoError(t, os.Symlink(tt.target, source))
			path := filepath.Join(dir, "alice.sock")
			require.NoError(t, os.Rename(source, path))
			require.NoError(t, sweepLegacySocketDir(dir, func(name string) (int, error) {
				if !tt.exists {
					return 0, user.UnknownUserError(name)
				}
				return os.Geteuid() + 1, nil
			}))
			_, err := os.Lstat(path)
			if tt.keep {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

func TestSweepLegacySocketDirRemovesEntriesTheNamedTenantDoesNotOwn(t *testing.T) {
	socketDir := shortHostSocketDir(t)
	self := os.Geteuid()
	uids := map[string]int{
		"alice": self,     // entries the test creates are alice's own
		"bob":   self + 1, // entries named after bob that bob does not own
	}
	lookup := func(name string) (int, error) {
		if uid, ok := uids[name]; ok {
			return uid, nil
		}
		return 0, user.UnknownUserError(name)
	}
	listen := func(name string) string {
		path := filepath.Join(socketDir, name)
		ln, listenErr := net.Listen("unix", path)
		require.NoError(t, listenErr)
		t.Cleanup(func() { _ = ln.Close() })
		return path
	}

	kept := []string{
		listen("alice.sock"),         // a pool the runtime has not moved yet
		listen("alice.php-8.3.sock"), // an override pool the runtime has not moved yet
		filepath.Join(socketDir, "alice"),
		filepath.Join(socketDir, "bob.php-8.3.sock"), // the agent's own compatibility link
		filepath.Join(socketDir, "README"),           // not a name the agent manages
	}
	require.NoError(t, os.Mkdir(kept[2], 0o750))
	require.NoError(t, os.Symlink(filepath.Join("bob", "bob.php-8.3.sock"), kept[3]))
	require.NoError(t, os.WriteFile(kept[4], nil, 0o600))

	removed := []string{
		listen("bob.sock"),   // another tenant bound bob's name while it was free
		listen("carol.sock"), // no such tenant any more
		filepath.Join(socketDir, "alice.php-7.4.sock"),
		filepath.Join(socketDir, "bob"),
	}
	require.NoError(t, os.WriteFile(removed[2], nil, 0o600))
	require.NoError(t, os.Mkdir(removed[3], 0o777))
	require.NoError(t, os.WriteFile(filepath.Join(removed[3], "bob.sock"), nil, 0o600))

	require.NoError(t, sweepLegacySocketDir(socketDir, lookup))

	for _, path := range kept {
		_, statErr := os.Lstat(path)
		assert.NoError(t, statErr, "kept: %s", path)
	}
	for _, path := range removed {
		_, statErr := os.Lstat(path)
		assert.ErrorIs(t, statErr, os.ErrNotExist, "removed: %s", path)
	}
}

// The runtime provisioner now owns each tenant's socket directory itself, so
// bootstrap must keep that directory instead of treating it as planted.
func TestSweepLegacySocketDirKeepsAgentOwnedTenantDirs(t *testing.T) {
	socketDir := shortHostSocketDir(t)
	self := os.Geteuid()
	lookup := func(name string) (int, error) {
		if name == "bob" {
			return self + 1, nil
		}
		return 0, user.UnknownUserError(name)
	}
	bob := filepath.Join(socketDir, "bob")
	require.NoError(t, os.Mkdir(bob, 0o710))
	require.NoError(t, os.Chmod(bob, 0o710))
	gone := filepath.Join(socketDir, "dave")
	require.NoError(t, os.Mkdir(gone, 0o710))
	writable := filepath.Join(socketDir, "bob.php-8.3.sock")
	require.NoError(t, os.Mkdir(writable, 0o777))

	require.NoError(t, sweepLegacySocketDir(socketDir, lookup))

	assert.DirExists(t, bob, "the agent's own tenant socket dir is kept")
	assert.NoDirExists(t, gone, "a dir for a tenant that no longer exists is removed")
	assert.NoDirExists(t, writable, "a directory at a socket name is never kept")
}

func TestSweepLegacySocketDirKeepsEntriesWhenLookupFails(t *testing.T) {
	socketDir := shortHostSocketDir(t)
	path := filepath.Join(socketDir, "alice.sock")
	ln, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	lookupErr := errors.New("nss unavailable")

	err = sweepLegacySocketDir(socketDir, func(string) (int, error) { return 0, lookupErr })
	require.ErrorIs(t, err, lookupErr)
	_, statErr := os.Lstat(path)
	assert.NoError(t, statErr, "an unresolved owner is not proof that the socket is foreign")
}

// shortHostSocketDir returns a directory whose paths fit in sun_path, which
// macOS caps at 104 bytes.
func shortHostSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "phpanel-host-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return dir
}
