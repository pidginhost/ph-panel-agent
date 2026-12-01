package files_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/files"
)

// failingReader returns its data and then err, like an upload whose client
// disconnects part way.
type failingReader struct {
	data []byte
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func requireFileBody(t *testing.T, path, want string) {
	t.Helper()
	body, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, want, string(body))
}

func TestWriteFileKeepsOriginalWhenSourceFails(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "index.php")
	require.NoError(t, os.WriteFile(target, []byte("original"), 0o644))

	err := files.WriteFile(dir, "index.php", &failingReader{data: []byte("half of the new"), err: errors.New("client went away")})
	require.ErrorContains(t, err, "client went away")

	requireFileBody(t, target, "original")
	requireOnlyEntries(t, dir, "index.php")
}

// TestWriteFileReplacesByRename shows the new content arrives as a new
// inode: a reader that opened the old file keeps reading the old content,
// which an in-place truncate would have destroyed.
func TestWriteFileReplacesByRename(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "data.txt")
	require.NoError(t, os.WriteFile(target, []byte("original"), 0o644))
	old, err := os.Open(target)
	require.NoError(t, err)
	defer old.Close()

	require.NoError(t, files.WriteFile(dir, "data.txt", strings.NewReader("replacement")))

	requireFileBody(t, target, "replacement")
	oldBody, err := io.ReadAll(old)
	require.NoError(t, err)
	assert.Equal(t, "original", string(oldBody))
	requireOnlyEntries(t, dir, "data.txt")
}

func TestWriteFileModes(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "private.cfg"), []byte("old"), 0o600))
	require.NoError(t, os.Chmod(filepath.Join(dir, "private.cfg"), 0o600))

	require.NoError(t, files.WriteFile(dir, "private.cfg", strings.NewReader("new")))
	require.NoError(t, files.WriteFile(dir, "fresh/new.txt", strings.NewReader("new")))

	for name, want := range map[string]os.FileMode{
		"private.cfg":   0o600,
		"fresh/new.txt": 0o644,
	} {
		info, err := os.Stat(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.Equal(t, want, info.Mode().Perm(), name)
	}
}

// TestWriteFileFollowsLinksInsideHome keeps the file manager's view of links
// inside the home: a symlinked directory and a symlinked file are written
// through, and the link itself stays in place.
func TestWriteFileFollowsLinksInsideHome(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "www"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "private"), 0o755))
	require.NoError(t, os.Symlink("www", filepath.Join(dir, "public_html")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "private", "wp-config.php"), []byte("secret v1"), 0o640))
	require.NoError(t, os.Chmod(filepath.Join(dir, "private", "wp-config.php"), 0o640))
	require.NoError(t, os.Symlink("../private/wp-config.php", filepath.Join(dir, "www", "wp-config.php")))

	require.NoError(t, files.WriteFile(dir, "public_html/index.php", strings.NewReader("index")))
	require.NoError(t, files.WriteFile(dir, "public_html/wp-config.php", strings.NewReader("secret v2")))

	requireFileBody(t, filepath.Join(dir, "www", "index.php"), "index")
	requireFileBody(t, filepath.Join(dir, "private", "wp-config.php"), "secret v2")
	link, err := os.Readlink(filepath.Join(dir, "www", "wp-config.php"))
	require.NoError(t, err)
	assert.Equal(t, "../private/wp-config.php", link, "the link must stay a link")
	info, err := os.Stat(filepath.Join(dir, "private", "wp-config.php"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	requireOnlyEntries(t, filepath.Join(dir, "www"), "index.php", "wp-config.php")
	requireOnlyEntries(t, filepath.Join(dir, "private"), "wp-config.php")
}

// TestWriteFileFollowsDanglingLinkInsideHome creates the file a link inside
// the home names when it does not exist yet, as an O_CREAT open would.
func TestWriteFileFollowsDanglingLinkInsideHome(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "shared"), 0o755))
	require.NoError(t, os.Symlink("shared/later.txt", filepath.Join(dir, "later.txt")))

	require.NoError(t, files.WriteFile(dir, "later.txt", strings.NewReader("created")))

	requireFileBody(t, filepath.Join(dir, "shared", "later.txt"), "created")
}

// TestWriteFileRefusesLinksOutOfHome keeps writes inside the home the way
// openat2(RESOLVE_BENEATH) does: absolute links and links that climb out of
// the home are refused, and nothing outside changes.
func TestWriteFileRefusesLinksOutOfHome(t *testing.T) {
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o644))
	for _, tc := range []struct {
		name, link, path string
	}{
		{"absolute file link", filepath.Join(outside, "secret"), "link"},
		{"absolute directory link", outside, "link/secret"},
		{"relative link out of the home", "../" + filepath.Base(outside) + "/secret", "link"},
		{"parent climb through a link", "..", "link/" + filepath.Base(outside) + "/secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(filepath.Dir(outside), "home-"+strings.ReplaceAll(tc.name, " ", "-"))
			require.NoError(t, os.Mkdir(home, 0o755))
			t.Cleanup(func() { require.NoError(t, os.RemoveAll(home)) })
			require.NoError(t, os.Symlink(tc.link, filepath.Join(home, "link")))

			err := files.WriteFile(home, tc.path, strings.NewReader("pwned"))
			require.Error(t, err)

			requireFileBody(t, filepath.Join(outside, "secret"), "outside")
			requireOnlyEntries(t, outside, "secret")
			requireOnlyEntries(t, home, "link")
		})
	}
}

func TestWriteFileRefusesTraversalAndHomeItself(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{"", ".", "..", "../x", "/etc/passwd", "a/../../x"} {
		err := files.WriteFile(dir, path, strings.NewReader("x"))
		require.Error(t, err, "path %q", path)
	}
	requireOnlyEntries(t, dir)
}

func TestWriteFileRefusesLinkLoop(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Symlink("b", filepath.Join(dir, "a")))
	require.NoError(t, os.Symlink("a", filepath.Join(dir, "b")))

	err := files.WriteFile(dir, "a", strings.NewReader("x"))
	require.Error(t, err)
	requireOnlyEntries(t, dir, "a", "b")
}

// TestWriteFileRefusesSpecialTargets never writes through a FIFO, which an
// O_WRONLY open would block on, or over a directory.
func TestWriteFileRefusesSpecialTargets(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "dir"), 0o755))

	done := make(chan error, 1)
	go func() { done <- files.WriteFile(dir, "fifo", strings.NewReader("x")) }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, files.ErrNotRegularFile)
	case <-time.After(fifoBlockBound):
		t.Fatal("writing over a FIFO blocked")
	}

	err := files.WriteFile(dir, "dir", strings.NewReader("x"))
	require.ErrorContains(t, err, "is a directory")
	requireOnlyEntries(t, dir, "fifo", "dir")
}

// TestCopyPathKeepsDestinationWhenSourceFails copies a directory, which
// cannot be read as a file. The destination must survive the failed copy,
// and copying a file onto itself must not empty it.
func TestCopyPathKeepsDestinationWhenSourceFails(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "folder"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "dest.txt"), []byte("original"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "self.txt"), []byte("same"), 0o644))

	require.Error(t, files.CopyPath(dir, "folder", "dest.txt"))
	requireFileBody(t, filepath.Join(dir, "dest.txt"), "original")

	require.NoError(t, files.CopyPath(dir, "self.txt", "self.txt"))
	requireFileBody(t, filepath.Join(dir, "self.txt"), "same")
	requireOnlyEntries(t, dir, "folder", "dest.txt", "self.txt")
}

func TestWriteFileEmptyUpload(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "data.txt"), []byte("original"), 0o644))

	require.NoError(t, files.WriteFile(dir, "data.txt", bytes.NewReader(nil)))

	requireFileBody(t, filepath.Join(dir, "data.txt"), "")
}
