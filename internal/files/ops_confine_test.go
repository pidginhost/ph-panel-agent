package files_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/files"
)

// escapeFixture is a home with links that lead out of it, an absolute one
// and a relative one, next to a directory outside the home and a link that
// stays inside.
type escapeFixture struct {
	home, outside string
}

func newEscapeFixture(t *testing.T) escapeFixture {
	t.Helper()
	root := t.TempDir()
	f := escapeFixture{home: filepath.Join(root, "home"), outside: filepath.Join(root, "outside")}
	require.NoError(t, os.MkdirAll(filepath.Join(f.outside, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.outside, "secret"), []byte("outside"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(f.home, "docs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(f.home, "docs", "page.txt"), []byte("inside"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(f.home, "file.txt"), []byte("inside"), 0o644))
	require.NoError(t, os.Symlink(f.outside, filepath.Join(f.home, "abs")))
	require.NoError(t, os.Symlink("../outside", filepath.Join(f.home, "rel")))
	require.NoError(t, os.Symlink("docs", filepath.Join(f.home, "inlink")))
	return f
}

// assertOutsideUntouched proves nothing outside the home changed.
func (f escapeFixture) assertOutsideUntouched(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir(f.outside)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.ElementsMatch(t, []string{"secret", "sub"}, names)
	info, err := os.Stat(filepath.Join(f.outside, "secret"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// TestFileOperationsStayInsideTheHome covers every file manager operation
// that resolves a tenant path: a symbolic link in the home must not let it
// reach a file or directory outside the home. Links that stay inside the
// home keep working, as they do for Read and Write.
func TestFileOperationsStayInsideTheHome(t *testing.T) {
	for _, link := range []string{"abs", "rel"} {
		t.Run(link, func(t *testing.T) {
			f := newEscapeFixture(t)
			through := func(name string) string { return link + "/" + name }

			_, err := files.Browse(f.home, link)
			assert.Error(t, err, "browse")
			_, err = files.Browse(f.home, through("sub"))
			assert.Error(t, err, "browse below")
			_, err = files.StatPath(f.home, through("secret"))
			assert.Error(t, err, "stat")
			assert.Error(t, files.DeletePath(f.home, through("secret")), "delete")
			assert.Error(t, files.MovePath(f.home, through("secret"), "taken"), "move out of")
			assert.Error(t, files.MovePath(f.home, "file.txt", through("planted")), "move into")
			assert.Error(t, files.MkdirPath(f.home, through("made"), 0o755), "mkdir")
			assert.Error(t, files.ChmodPath(f.home, through("secret"), 0o666), "chmod")
			assert.Error(t, files.ChmodPath(f.home, link, 0o777), "chmod link target")
			_, err = files.Search(f.home, link, "secret", 0)
			assert.Error(t, err, "search")
			assert.Error(t, files.CreateArchive(f.home, []string{through("secret")}, "a.zip", "zip"), "archive source")
			assert.Error(t, files.CreateArchive(f.home, []string{"file.txt"}, through("a.zip"), "zip"), "archive destination")
			require.NoError(t, files.CreateArchive(f.home, []string{"file.txt"}, "a.zip", "zip"))
			assert.Error(t, files.ExtractArchive(f.home, "a.zip", through("dest")), "extract destination")
			require.NoError(t, os.Rename(filepath.Join(f.home, "a.zip"), filepath.Join(f.outside, "sub", "a.zip")))
			assert.Error(t, files.ExtractArchive(f.home, through("sub/a.zip"), "dest"), "extract source")
			require.NoError(t, os.Remove(filepath.Join(f.outside, "sub", "a.zip")))
			f.assertOutsideUntouched(t)

			// A search of the home lists the link but never descends it.
			found, err := files.Search(f.home, ".", "secret", 0)
			require.NoError(t, err)
			assert.Empty(t, found)

			// Deleting the link removes the link, not what it names.
			require.NoError(t, files.DeletePath(f.home, link))
			_, err = os.Lstat(filepath.Join(f.home, link))
			assert.ErrorIs(t, err, os.ErrNotExist)
			f.assertOutsideUntouched(t)
		})
	}
}

func TestFileOperationsFollowLinksInsideTheHome(t *testing.T) {
	f := newEscapeFixture(t)
	entries, err := files.Browse(f.home, "inlink")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "page.txt", entries[0].Name)
	assert.Equal(t, "inlink/page.txt", entries[0].Path)

	info, err := files.StatPath(f.home, "inlink/page.txt")
	require.NoError(t, err)
	assert.Equal(t, int64(len("inside")), info.Size)

	require.NoError(t, files.MkdirPath(f.home, "inlink/made/deeper", 0o750))
	assert.DirExists(t, filepath.Join(f.home, "docs", "made", "deeper"))
	require.NoError(t, files.ChmodPath(f.home, "inlink/page.txt", 0o600))
	st, err := os.Stat(filepath.Join(f.home, "docs", "page.txt"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	require.NoError(t, files.MovePath(f.home, "inlink/page.txt", "moved.txt"))
	assert.FileExists(t, filepath.Join(f.home, "moved.txt"))
	require.NoError(t, files.DeletePath(f.home, "inlink/made"))
	assert.NoDirExists(t, filepath.Join(f.home, "docs", "made"))
}
