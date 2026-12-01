package apps_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

func openTenantDir(t *testing.T, dir string) *tenantfs.Dir {
	t.Helper()
	d, err := tenantfs.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, d.Close()) })
	return d
}

// returnsPromptly fails the test when call does not return quickly. An open
// that waits for the other end of a FIFO never returns, so a hang is the
// failure these tests look for.
func returnsPromptly(t *testing.T, call func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		call()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("call blocked; a FIFO in the tenant tree must never stall the agent")
	}
}

// Extract runs as root over a tree the tenant can write into. It hands the
// tenant what it creates and nothing else: links already in the tree, their
// targets, and unrelated files keep their owners.
func TestExtractHandsOnlyCreatedEntriesToTenant(t *testing.T) {
	home, outside := tenantLayout(t)
	require.NoError(t, os.WriteFile(filepath.Join(outside, "passwd"), []byte("keep"), 0o600))
	dirBefore := ownerOf(t, outside)
	fileBefore := ownerOf(t, filepath.Join(outside, "passwd"))
	uid, gid := chownTarget(t, outside)

	tree := filepath.Join(home, "public_html")
	require.NoError(t, os.MkdirAll(filepath.Join(tree, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(tree, "unrelated"), []byte("x"), 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(tree, "sub", "dir-link")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "passwd"), filepath.Join(tree, "file-link")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "missing"), filepath.Join(tree, "dangling")))
	untouched := map[string]ownerAndMode{}
	for _, rel := range []string{"unrelated", "sub/dir-link", "file-link", "dangling"} {
		untouched[rel] = ownerOf(t, filepath.Join(tree, rel))
	}

	body, _ := tgz(t, map[string]string{"app/index.php": "<?php", "app/sub/deeper/f": "x"})
	arc := filepath.Join(t.TempDir(), "a.tgz")
	require.NoError(t, os.WriteFile(arc, body, 0o644))
	require.NoError(t, apps.Extract(context.Background(), openTenantDir(t, tree), arc, 1, uid, gid))

	assert.Equal(t, dirBefore, ownerOf(t, outside))
	assert.Equal(t, fileBefore, ownerOf(t, filepath.Join(outside, "passwd")))
	for _, rel := range []string{"index.php", "sub", "sub/deeper", "sub/deeper/f"} {
		assert.Equal(t, uint32(gid), ownerOf(t, filepath.Join(tree, rel)).gid, rel)
	}
	for rel, before := range untouched {
		assert.Equal(t, before, ownerOf(t, filepath.Join(tree, rel)), rel)
	}
}

// The docroot itself is reached without following links too: a tenant that
// made the docroot a link gets an error, not an install into the link's
// target.
func TestEngineInstallRefusesSymlinkedDocroot(t *testing.T) {
	body, sum := tgz(t, map[string]string{"app/index.php": "<?php"})
	cacheDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, sum+".tgz"), body, 0o644))
	home, outside := tenantLayout(t)
	dirBefore := ownerOf(t, outside)
	uid, gid := chownTarget(t, outside)
	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.Symlink(outside, docroot))

	m, err := apps.ParseManifest([]byte(`{
	  "slug":"app","name":"App","version":"1.0",
	  "fetch":{"url":"https://example.invalid/app.tgz","sha256":"` + sum + `","strip_components":1},
	  "inputs":[],"setup":"true",
	  "success":{"installed_marker":"index.php","url_template":"{{ site.url }}/"}}`))
	require.NoError(t, err)
	e := &apps.Engine{HTTP: http.DefaultClient, CacheDir: cacheDir, Launcher: &fakeLauncher{}, RedisProbe: func(apps.RedisConfig) bool { return false }}
	_, err = e.Install(context.Background(), apps.InstallSpec{
		Manifest:   m,
		Context:    apps.Context{Site: map[string]string{"url": "https://ex.com"}, Tenant: map[string]string{"username": "alice"}, Docroot: docroot},
		UID:        uid,
		GID:        gid,
		ConfineDir: home,
	})
	require.ErrorIs(t, err, tenantfs.ErrSymlink)

	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Empty(t, entries)
	assert.Equal(t, dirBefore, ownerOf(t, outside))
}

// Extract used to open an existing entry with O_WRONLY|O_TRUNC, which waits
// forever for a reader when the tenant planted a FIFO at an archive file's
// name. The entry is now replaced by rename without being opened; a FIFO
// where the archive needs a directory fails at once.
func TestExtractDoesNotBlockOnPlantedFIFO(t *testing.T) {
	body, _ := tgz(t, map[string]string{"app/index.php": "<?php", "app/sub/x": "x"})
	arc := filepath.Join(t.TempDir(), "a.tgz")
	require.NoError(t, os.WriteFile(arc, body, 0o644))

	t.Run("at a file", func(t *testing.T) {
		dest := t.TempDir()
		require.NoError(t, os.Mkdir(filepath.Join(dest, "sub"), 0o755))
		require.NoError(t, syscall.Mkfifo(filepath.Join(dest, "index.php"), 0o600))
		returnsPromptly(t, func() {
			require.NoError(t, apps.Extract(context.Background(), openTenantDir(t, dest), arc, 1, 0, 0))
		})
		info, err := os.Lstat(filepath.Join(dest, "index.php"))
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular(), "the FIFO is replaced by the archive file")
	})

	t.Run("at a directory", func(t *testing.T) {
		dest := t.TempDir()
		require.NoError(t, syscall.Mkfifo(filepath.Join(dest, "sub"), 0o600))
		returnsPromptly(t, func() {
			err := apps.Extract(context.Background(), openTenantDir(t, dest), arc, 1, 0, 0)
			require.ErrorContains(t, err, "not a directory")
		})
	})
}
