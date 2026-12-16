package provisioner

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The reconciler re-applies desired state on every tick, which is the
// point: it corrects drift. Provisioners are expected to be idempotent,
// so a non-zero Changed count is what tells the reconciler something
// actually drifted — and what gates the service reload and the
// drift_fixed event.
//
// Writing every managed file unconditionally broke that signal. Each
// pass rewrote identical content, reported Changed, reloaded nginx,
// Postfix and Knot, and emitted an event — every five minutes, on every
// node, forever. WriteFileIfChanged restores the distinction.
func TestWriteFileIfChanged(t *testing.T) {
	t.Run("creates a missing file and reports the change", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vhost.conf")

		changed, err := WriteFileIfChanged(path, []byte("server {}\n"), 0o644)
		require.NoError(t, err)
		assert.True(t, changed, "creating a file must report changed")
		body, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, "server {}\n", string(body))
	})

	t.Run("identical content and permissions leave metadata untouched", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vhost.conf")
		content := []byte("server {}\n")

		_, err := WriteFileIfChanged(path, content, 0o644)
		require.NoError(t, err)
		before, err := os.Stat(path)
		require.NoError(t, err)
		beforeChangeTime, ok := fileChangeTime(before)
		require.True(t, ok, "platform must expose a change timestamp")
		time.Sleep(20 * time.Millisecond)

		// Non-permission FileMode flags do not describe on-disk permission
		// drift and must not turn this into a chmod or rewrite.
		changed, err := WriteFileIfChanged(path, content, 0o644|os.ModeSetuid)
		require.NoError(t, err)
		assert.False(t, changed, "rewriting identical content must not report changed")

		after, err := os.Stat(path)
		require.NoError(t, err)
		afterChangeTime, ok := fileChangeTime(after)
		require.True(t, ok, "platform must expose a change timestamp")
		assert.Equal(t, before.ModTime(), after.ModTime(), "no-op must preserve mtime")
		assert.Equal(t, beforeChangeTime, afterChangeTime, "no-op must preserve ctime")
	})

	t.Run("content and permission drift are atomically replaced", func(t *testing.T) {
		tests := []struct {
			name        string
			current     string
			currentMode os.FileMode
		}{
			{name: "different content", current: "old complete config\n", currentMode: 0o644},
			{name: "partial content from interrupted writer", current: "server {", currentMode: 0o644},
			{name: "too restrictive mode", current: "server {}\n", currentMode: 0o600},
			{name: "world writable mode", current: "server {}\n", currentMode: 0o666},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "vhost.conf")
				require.NoError(t, os.WriteFile(path, []byte(tt.current), tt.currentMode))
				require.NoError(t, os.Chmod(path, tt.currentMode))

				changed, err := WriteFileIfChanged(path, []byte("server {}\n"), 0o644)
				require.NoError(t, err)
				assert.True(t, changed, "drift must be reported")
				body, readErr := os.ReadFile(path)
				require.NoError(t, readErr)
				assert.Equal(t, "server {}\n", string(body))
				info, statErr := os.Stat(path)
				require.NoError(t, statErr)
				assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
			})
		}
	})

	t.Run("requested permissions are not restricted by umask", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "vhost.conf")
		previousUmask := syscall.Umask(0o777)
		t.Cleanup(func() { syscall.Umask(previousUmask) })

		// FileMode carries type and special-mode flags outside Perm(). They do
		// not belong to the managed file's effective permission contract and
		// must not leak through the explicit chmod that defeats umask.
		changed, err := WriteFileIfChanged(path, []byte("server {}\n"), 0o644|os.ModeSetuid)
		require.NoError(t, err)
		assert.True(t, changed)
		info, err := os.Stat(path)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
		assert.Zero(t, info.Mode()&os.ModeSetuid)
	})

	t.Run("no temp files are left behind", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "vhost.conf")

		for i := 0; i < 3; i++ {
			_, err := WriteFileIfChanged(path, []byte("server {}\n"), 0o644)
			require.NoError(t, err, "write %d", i)
		}
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, e := range entries {
			assert.False(t, strings.HasPrefix(e.Name(), "."), "stray file left behind: %s", e.Name())
			assert.Equal(t, "vhost.conf", e.Name())
		}
	})

	t.Run("replacing a file does not follow a symlink", func(t *testing.T) {
		dir := t.TempDir()
		victim := filepath.Join(dir, "victim")
		path := filepath.Join(dir, "vhost.conf")
		require.NoError(t, os.WriteFile(victim, []byte("keep me\n"), 0o644))
		require.NoError(t, os.Symlink(victim, path))

		changed, err := WriteFileIfChanged(path, []byte("managed\n"), 0o644)
		require.NoError(t, err)
		assert.True(t, changed)
		body, err := os.ReadFile(victim)
		require.NoError(t, err)
		assert.Equal(t, "keep me\n", string(body), "symlink target must not be overwritten")
		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular(), "managed path must replace the symlink")
	})
}

type changeTime struct {
	sec  int64
	nsec int64
}

func fileChangeTime(info os.FileInfo) (changeTime, bool) {
	stat := reflect.Indirect(reflect.ValueOf(info.Sys()))
	if !stat.IsValid() {
		return changeTime{}, false
	}
	field := stat.FieldByName("Ctim")
	if !field.IsValid() {
		field = stat.FieldByName("Ctimespec")
	}
	if !field.IsValid() {
		return changeTime{}, false
	}
	sec := field.FieldByName("Sec")
	nsec := field.FieldByName("Nsec")
	if !sec.IsValid() || !nsec.IsValid() {
		return changeTime{}, false
	}
	return changeTime{sec: sec.Int(), nsec: nsec.Int()}, true
}

// A daemon that reads a file through its group needs that group on every
// version of the file, and a file left in another group is replaced even
// when its content and mode already match.
func TestWriteGroupFileIfChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users.htpasswd")
	defaultGID, gid := secondGroup(t, dir)
	content := []byte("editor:$2y$hash\n")

	changed, err := WriteGroupFileIfChanged(path, content, 0o640, gid)
	require.NoError(t, err)
	assert.True(t, changed)
	assertGroupFile(t, path, 0o640, gid)

	changed, err = WriteGroupFileIfChanged(path, content, 0o640, gid)
	require.NoError(t, err)
	assert.False(t, changed, "content, mode and group already match")

	require.NoError(t, os.Chown(path, -1, defaultGID))
	changed, err = WriteGroupFileIfChanged(path, content, 0o640, gid)
	require.NoError(t, err)
	assert.True(t, changed, "a file in another group is replaced")
	assertGroupFile(t, path, 0o640, gid)
}

// secondGroup returns the group new files in dir get and another group this
// process may give a file. Root can use any id.
func secondGroup(t *testing.T, dir string) (defaultGID, other int) {
	t.Helper()
	probe := filepath.Join(dir, ".probe")
	require.NoError(t, os.WriteFile(probe, nil, 0o600))
	info, err := os.Stat(probe)
	require.NoError(t, err)
	require.NoError(t, os.Remove(probe))
	defaultGID = int(info.Sys().(*syscall.Stat_t).Gid)
	if os.Geteuid() == 0 {
		return defaultGID, 4242
	}
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, g := range groups {
		if g > 0 && g != defaultGID {
			return defaultGID, g
		}
	}
	t.Skip("needs membership in a second group to observe a group change")
	return 0, 0
}

func assertGroupFile(t *testing.T, path string, mode os.FileMode, gid int) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Equal(t, mode, info.Mode().Perm())
	assert.Equal(t, uint32(gid), info.Sys().(*syscall.Stat_t).Gid)
}

func TestWriteGroupFileRepairsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing a file's owner requires root")
	}
	for _, mode := range []os.FileMode{0o600, 0o640} {
		t.Run(mode.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "managed")
			content := []byte("current\n")
			require.NoError(t, os.WriteFile(path, content, mode))
			require.NoError(t, os.Chmod(path, mode))
			require.NoError(t, os.Chown(path, 4242, os.Getegid()))
			before, err := os.Lstat(path)
			require.NoError(t, err)

			changed, err := WriteGroupFileIfChanged(path, content, mode, os.Getegid())
			require.NoError(t, err)
			require.True(t, changed)
			after, err := os.Lstat(path)
			require.NoError(t, err)
			assert.False(t, os.SameFile(before, after))
			assert.Zero(t, after.Sys().(*syscall.Stat_t).Uid)
			assertGroupFile(t, path, mode, os.Getegid())
		})
	}
}
