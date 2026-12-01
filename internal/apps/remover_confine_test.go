package apps_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// RemoveAppFiles deletes as root inside a tenant home. A docroot the tenant
// turned into a link, or a link on the way to it, must not turn an app
// uninstall into a root delete of whatever the link points at.
func TestRemoveAppFilesRefusesSymlinkedDocroot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		docroot    string
		removeRoot bool
		dangling   bool
	}{
		{name: "clear contents through a docroot link", docroot: "public_html", removeRoot: false},
		{name: "remove root through a docroot link", docroot: "public_html", removeRoot: true},
		{name: "clear contents below a linked component", docroot: "public_html/blog", removeRoot: false},
		{name: "remove root below a linked component", docroot: "public_html/blog", removeRoot: true},
		{name: "clear contents through a dangling link", docroot: "public_html", dangling: true},
		{name: "remove root through a dangling link", docroot: "public_html", removeRoot: true, dangling: true},
		{name: "clear contents below a dangling link", docroot: "public_html/blog", dangling: true},
		{name: "remove root below a dangling link", docroot: "public_html/blog", removeRoot: true, dangling: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, outside := tenantLayout(t)
			for _, rel := range []string{"passwd", "blog/index.php"} {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(outside, rel)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(outside, rel), []byte("keep"), 0o644))
			}
			target := outside
			if tc.dangling {
				target = filepath.Join(outside, "missing")
			}
			require.NoError(t, os.Symlink(target, filepath.Join(home, "public_html")))

			_, err := apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
				HomeDir:      home,
				DocumentRoot: filepath.Join(home, tc.docroot),
				RemoveRoot:   tc.removeRoot,
			})
			require.ErrorIs(t, err, tenantfs.ErrSymlink)

			for _, rel := range []string{"passwd", "blog/index.php"} {
				_, err := os.Lstat(filepath.Join(outside, rel))
				assert.NoError(t, err, "%s behind the link must survive", rel)
			}
		})
	}
}

// Links inside the docroot are removed as links; their targets survive.
func TestRemoveAppFilesRemovesLinksNotTargets(t *testing.T) {
	for _, tc := range []struct {
		name       string
		removeRoot bool
	}{
		{name: "clear contents"},
		{name: "remove root", removeRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home, outside := tenantLayout(t)
			target := filepath.Join(outside, "passwd")
			require.NoError(t, os.WriteFile(target, []byte("keep"), 0o644))
			docroot := filepath.Join(home, "public_html")
			require.NoError(t, os.MkdirAll(filepath.Join(docroot, "sub"), 0o755))
			require.NoError(t, os.Symlink(outside, filepath.Join(docroot, "dir-link")))
			require.NoError(t, os.Symlink(target, filepath.Join(docroot, "sub", "file-link")))
			require.NoError(t, os.Link(target, filepath.Join(docroot, "hard-link")))
			require.NoError(t, syscall.Mkfifo(filepath.Join(docroot, "sub", "fifo"), 0o600))

			var result *apps.RemoveAppResult
			var err error
			returnsPromptly(t, func() {
				result, err = apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
					HomeDir: home, DocumentRoot: docroot, RemoveRoot: tc.removeRoot,
				})
			})
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.False(t, result.AlreadyUninstalled)

			if tc.removeRoot {
				assert.NoDirExists(t, docroot)
			} else {
				entries, err := os.ReadDir(docroot)
				require.NoError(t, err)
				assert.Empty(t, entries)
			}
			body, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.Equal(t, "keep", string(body))
		})
	}
}

func TestRemoveAppFilesRefusesNonDirectoryPaths(t *testing.T) {
	for _, tc := range []struct {
		name       string
		entry      string
		fifo       bool
		removeRoot bool
	}{
		{name: "file at home", entry: "."},
		{name: "file at home, remove root", entry: ".", removeRoot: true},
		{name: "FIFO at docroot", entry: "public_html/blog", fifo: true},
		{name: "FIFO at docroot, remove root", entry: "public_html/blog", fifo: true, removeRoot: true},
		{name: "FIFO at ancestor", entry: "public_html", fifo: true},
		{name: "FIFO at ancestor, remove root", entry: "public_html", fifo: true, removeRoot: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home")
			entry := filepath.Join(home, tc.entry)
			require.NoError(t, os.MkdirAll(filepath.Dir(entry), 0o755))
			if tc.fifo {
				require.NoError(t, syscall.Mkfifo(entry, 0o600))
			} else {
				require.NoError(t, os.WriteFile(entry, []byte("keep"), 0o600))
			}
			var result *apps.RemoveAppResult
			var err error
			returnsPromptly(t, func() {
				result, err = apps.RemoveAppFiles(apps.RemoveAppFilesRequest{
					HomeDir:      home,
					DocumentRoot: filepath.Join(home, "public_html", "blog"),
					RemoveRoot:   tc.removeRoot,
				})
			})
			require.ErrorIs(t, err, syscall.ENOTDIR)
			assert.Nil(t, result, "an invalid directory must not count as already uninstalled")
			_, err = os.Lstat(entry)
			require.NoError(t, err, "the invalid entry must be left in place")
		})
	}
}

func TestRemoveAppFilesRefusesHomeAndOutsideDocroots(t *testing.T) {
	home, outside := tenantLayout(t)
	require.NoError(t, os.WriteFile(filepath.Join(home, "keep"), []byte("keep"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "keep"), []byte("keep"), 0o644))

	_, err := apps.RemoveAppFiles(apps.RemoveAppFilesRequest{HomeDir: home, DocumentRoot: home, RemoveRoot: true})
	require.ErrorContains(t, err, "tenant home itself")
	_, err = apps.RemoveAppFiles(apps.RemoveAppFilesRequest{HomeDir: home, DocumentRoot: outside})
	require.ErrorContains(t, err, "outside the tenant home")
	_, err = apps.RemoveAppFiles(apps.RemoveAppFilesRequest{DocumentRoot: filepath.Join(home, "public_html")})
	require.ErrorContains(t, err, "home_dir")

	for _, dir := range []string{home, outside} {
		_, err := os.Lstat(filepath.Join(dir, "keep"))
		assert.NoError(t, err)
	}
}
