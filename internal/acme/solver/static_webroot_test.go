package solver

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A static site's document root is a link the tenant replaces on every
// deploy, and the solver refuses to follow links. Its challenges go to a
// directory the agent owns instead.
func TestStaticWebroot(t *testing.T) {
	base := filepath.Join(t.TempDir(), "static-acme")

	root, err := staticWebrootIn(base, "static.example")
	require.NoError(t, err)
	dir := filepath.Join(base, "static.example")
	assert.Equal(t, Webroot{Base: dir, Dir: dir}, root)
	for _, path := range []string{base, dir} {
		info, err := os.Lstat(path)
		require.NoError(t, err)
		assert.True(t, info.IsDir(), path)
		assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), path)
		assert.Equal(t, uint32(os.Geteuid()), info.Sys().(*syscall.Stat_t).Uid, path)
	}

	// Repeating it keeps the directory and puts back its mode.
	require.NoError(t, os.Chmod(dir, 0o700))
	again, err := staticWebrootIn(base, "static.example")
	require.NoError(t, err)
	assert.Equal(t, root, again)
	info, err := os.Lstat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())

	s := NewHTTP01(map[string]Webroot{"static.example": root})
	require.NoError(t, s.Present(context.Background(), "static.example", "tok", "tok.auth"))
	token, err := os.ReadFile(filepath.Join(dir, ".well-known", "acme-challenge", "tok"))
	require.NoError(t, err)
	assert.Equal(t, "tok.auth", string(token))
	require.NoError(t, s.CleanUp(context.Background(), "static.example", "tok", "tok.auth"))
	assert.NoFileExists(t, filepath.Join(dir, ".well-known", "acme-challenge", "tok"))
}

func TestStaticWebrootRefuses(t *testing.T) {
	base := filepath.Join(t.TempDir(), "static-acme")
	for _, domain := range []string{"", ".", "..", "a/b", "../x", "-x.example", "x.example.", "a b", "a_b.example", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "ab"} {
		_, err := staticWebrootIn(base, domain)
		assert.Error(t, err, domain)
	}
	entries, err := os.ReadDir(base)
	if err == nil {
		assert.Empty(t, entries, "a refused name creates nothing")
	}

	require.NoError(t, os.MkdirAll(base, 0o755))
	outside := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(base, "link.example")))
	_, err = staticWebrootIn(base, "link.example")
	assert.Error(t, err, "a link in the agent's directory is never followed")
	require.NoError(t, os.WriteFile(filepath.Join(base, "file.example"), nil, 0o644))
	_, err = staticWebrootIn(base, "file.example")
	assert.Error(t, err)
	if os.Geteuid() == 0 {
		foreign := filepath.Join(base, "foreign.example")
		require.NoError(t, os.Mkdir(foreign, 0o755))
		require.NoError(t, os.Chown(foreign, 65534, 65534))
		_, err = staticWebrootIn(base, "foreign.example")
		assert.Error(t, err, "a directory the agent did not create is not used")
	}
}

func TestStaticWebrootUsesAgentDirectory(t *testing.T) {
	assert.Equal(t, "/var/lib/phpanel/static-acme", StaticWebrootBase)
}
