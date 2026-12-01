package tenantfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func openTestRoot(t *testing.T, path string) *Dir {
	t.Helper()
	dir, err := OpenRoot(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, dir.Close()) })
	return dir
}

func closeDir(t *testing.T, dir *Dir) {
	t.Helper()
	require.NoError(t, dir.Close())
}

// outsideDir returns a directory standing in for /etc: a symlink planted in
// the tenant tree points here, and nothing in it may change.
func outsideDir(t *testing.T) string {
	t.Helper()
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o600))
	return outside
}

func requireOutsideUntouched(t *testing.T, outside string) {
	t.Helper()
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	assert.Equal(t, []string{"secret"}, names)
	body, err := os.ReadFile(filepath.Join(outside, "secret"))
	require.NoError(t, err)
	assert.Equal(t, "outside", string(body))
}

func TestOpenRootRejectsRelativePath(t *testing.T) {
	_, err := OpenRoot("relative/home")
	require.Error(t, err)
}

func TestOpenDirRefusesSymlink(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "Maildir")))
	root := openTestRoot(t, home)

	_, err := root.OpenDir("Maildir")

	require.ErrorIs(t, err, ErrSymlink)
	assert.Contains(t, err.Error(), filepath.Join(home, "Maildir"))
	requireOutsideUntouched(t, outside)
}

func TestOpenDirRefusesFileAndReportsMissing(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(home, "file"), nil, 0o600))
	root := openTestRoot(t, home)

	_, err := root.OpenDir("file")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrSymlink)

	_, err = root.OpenDir("missing")
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestEntryNamesAreSingleComponents(t *testing.T) {
	root := openTestRoot(t, t.TempDir())
	for _, name := range []string{"", ".", "..", "a/b", "../x", "nul\x00"} {
		_, err := root.OpenDir(name)
		require.Error(t, err, "OpenDir(%q)", name)
		_, err = root.EnsureDir(name, 0o700)
		require.Error(t, err, "EnsureDir(%q)", name)
		require.Error(t, root.Remove(name), "Remove(%q)", name)
		require.Error(t, root.RemoveAll(name), "RemoveAll(%q)", name)
	}
}

func TestEnsureDirCreatesAndReopens(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)

	first, err := root.EnsureDir("Maildir", 0o750)
	require.NoError(t, err)
	closeDir(t, first)
	second, err := root.EnsureDir("Maildir", 0o750)
	require.NoError(t, err)
	info, err := second.Stat()
	require.NoError(t, err)
	closeDir(t, second)

	assert.True(t, info.IsDir())
	assert.Equal(t, os.Getuid(), info.UID)
	onDisk, err := os.Lstat(filepath.Join(home, "Maildir"))
	require.NoError(t, err)
	assert.True(t, onDisk.IsDir())
}

func TestEnsureDirRefusesSymlinkWithoutCreatingBehindIt(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "Maildir")))
	root := openTestRoot(t, home)

	_, err := root.EnsureDir("Maildir", 0o750)

	require.ErrorIs(t, err, ErrSymlink)
	requireOutsideUntouched(t, outside)
}

func TestLstatReportsLinkItself(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "link")))
	require.NoError(t, os.WriteFile(filepath.Join(home, "file"), []byte("12345"), 0o640))
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	require.NoError(t, os.Chtimes(filepath.Join(home, "file"), mtime, mtime))
	root := openTestRoot(t, home)

	link, err := root.Lstat("link")
	require.NoError(t, err)
	assert.True(t, link.IsSymlink())
	assert.False(t, link.IsRegular())

	file, err := root.Lstat("file")
	require.NoError(t, err)
	assert.True(t, file.IsRegular())
	assert.Equal(t, int64(5), file.Size)
	assert.Equal(t, os.FileMode(0o640), file.Mode.Perm())
	assert.Equal(t, uint64(1), file.Nlink)
	assert.True(t, mtime.Equal(file.ModTime))
}

func TestReadlinkReturnsTargetWithoutFollowing(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	long := strings.Repeat("d/", 300) + "target"
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "absolute")))
	require.NoError(t, os.Symlink("../shared/config.php", filepath.Join(home, "relative")))
	require.NoError(t, os.Symlink(long, filepath.Join(home, "long")))
	require.NoError(t, os.WriteFile(filepath.Join(home, "file"), nil, 0o600))
	root := openTestRoot(t, home)

	for name, want := range map[string]string{
		"absolute": filepath.Join(outside, "secret"),
		"relative": "../shared/config.php",
		"long":     long,
	} {
		got, err := root.Readlink(name)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}

	_, err := root.Readlink("file")
	require.Error(t, err, "a regular file has no link target")
	_, err = root.Readlink("missing")
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, err = root.Readlink("../escape")
	require.Error(t, err, "names are single entries")
	requireOutsideUntouched(t, outside)
}

func TestOpenFileRefusesSymlinkAndSpecialFiles(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "link")))
	require.NoError(t, unix.Mkfifo(filepath.Join(home, "fifo"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(home, "dir"), 0o700))
	root := openTestRoot(t, home)

	_, _, err := root.OpenFile("link")
	require.ErrorIs(t, err, ErrSymlink)

	done := make(chan error, 1)
	go func() {
		_, _, openErr := root.OpenFile("fifo")
		done <- openErr
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrNotRegular)
	case <-time.After(5 * time.Second):
		t.Fatal("OpenFile blocked on a FIFO")
	}

	_, _, err = root.OpenFile("dir")
	require.ErrorIs(t, err, ErrNotRegular)
	requireOutsideUntouched(t, outside)
}

func TestOpenFileReadsRegularFile(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(home, "msg"), []byte("hello"), 0o600))
	root := openTestRoot(t, home)

	f, info, err := root.OpenFile("msg")
	require.NoError(t, err)
	body, readErr := io.ReadAll(f)
	require.NoError(t, f.Close())
	require.NoError(t, readErr)

	assert.Equal(t, "hello", string(body))
	assert.Equal(t, int64(5), info.Size)
	assert.True(t, info.IsRegular())
}

func TestCreateTempAndRenameReplaceLinkWithoutFollowingIt(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "script")))
	root := openTestRoot(t, home)

	f, name, err := root.CreateTemp(".phpanel-write-", 0o600)
	require.NoError(t, err)
	_, err = f.WriteString("managed")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	require.NoError(t, root.Rename(name, "script"))

	info, err := os.Lstat(filepath.Join(home, "script"))
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	body, err := os.ReadFile(filepath.Join(home, "script"))
	require.NoError(t, err)
	assert.Equal(t, "managed", string(body))
	requireOutsideUntouched(t, outside)
}

func TestCreateTempNeverReusesAnEntry(t *testing.T) {
	root := openTestRoot(t, t.TempDir())
	seen := map[string]bool{}
	for range 8 {
		f, name, err := root.CreateTemp(".tmp-", 0o600)
		require.NoError(t, err)
		require.NoError(t, f.Close())
		assert.False(t, seen[name], "temp name %s reused", name)
		seen[name] = true
	}
	_, _, err := root.CreateTemp("bad/prefix", 0o600)
	require.Error(t, err)
}

func TestRemoveUnlinksLinkNotTarget(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "link")))
	root := openTestRoot(t, home)

	require.NoError(t, root.Remove("link"))

	_, err := os.Lstat(filepath.Join(home, "link"))
	assert.True(t, os.IsNotExist(err))
	requireOutsideUntouched(t, outside)
	require.ErrorIs(t, root.Remove("link"), fs.ErrNotExist)
}

func TestRemoveAllDoesNotDescendThroughLinks(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	tree := filepath.Join(home, "example.com")
	require.NoError(t, os.MkdirAll(filepath.Join(tree, "alice", "Maildir", "cur"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(tree, "alice", "Maildir", "cur", "msg"), []byte("m"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(tree, "alice", "Maildir", "new")))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "linked.example")))
	root := openTestRoot(t, home)

	require.NoError(t, root.RemoveAll("example.com"))
	require.NoError(t, root.RemoveAll("linked.example"))
	require.NoError(t, root.RemoveAll("missing"))

	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	assert.Empty(t, entries)
	requireOutsideUntouched(t, outside)
}

func TestReadDirNamesIsSorted(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"new", "cur", "tmp"} {
		require.NoError(t, os.Mkdir(filepath.Join(home, name), 0o700))
	}
	root := openTestRoot(t, home)

	names, err := root.ReadDirNames()
	require.NoError(t, err)
	assert.Equal(t, []string{"cur", "new", "tmp"}, names)

	again, err := root.ReadDirNames()
	require.NoError(t, err)
	assert.Equal(t, names, again, "listing must not consume the directory handle")
}

func TestChownAppliesThroughDescriptor(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)
	dir, err := root.EnsureDir("Maildir", 0o700)
	require.NoError(t, err)
	defer closeDir(t, dir)

	require.NoError(t, dir.Chown(os.Getuid(), os.Getgid()))

	err = dir.Chown(os.Getuid()+1, os.Getgid())
	if os.Geteuid() == 0 {
		require.NoError(t, err)
		info, statErr := dir.Stat()
		require.NoError(t, statErr)
		assert.Equal(t, os.Getuid()+1, info.UID)
	} else {
		require.Error(t, err)
		assert.True(t, errors.Is(err, fs.ErrPermission), "unprivileged chown reports a permission error, got %v", err)
	}
}

func TestChmodAppliesThroughDescriptorNotLink(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)
	dir, err := root.EnsureDir("sockets", 0o700)
	require.NoError(t, err)
	defer closeDir(t, dir)

	require.NoError(t, dir.Chmod(0o750))
	info, err := dir.Stat()
	require.NoError(t, err)
	assert.Equal(t, os.ModeDir|0o750, info.Mode)

	// Only the permission bits are applied; the setuid, setgid, and sticky
	// bits are never set through this call.
	require.NoError(t, dir.Chmod(0o777|os.ModeSticky|os.ModeSetuid))
	info, err = dir.Stat()
	require.NoError(t, err)
	assert.Equal(t, os.ModeDir|0o777, info.Mode)

	outside := outsideDir(t)
	require.NoError(t, os.Chmod(outside, 0o700))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "link")))
	_, err = root.OpenDir("link")
	require.ErrorIs(t, err, ErrSymlink, "a link cannot be opened, so it cannot be chmodded")
	target, err := os.Stat(outside)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), target.Mode().Perm())
}

// TestFileHandsOutTheOpenDirectory proves File returns a new close-on-exec
// descriptor for the directory d already holds. It keeps naming that
// directory after its path is swapped for a link and after d is closed, so a
// child process given the descriptor cannot be redirected by the tenant.
func TestFileHandsOutTheOpenDirectory(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	docroot := filepath.Join(home, "public_html")
	require.NoError(t, os.Mkdir(docroot, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "index.html"), nil, 0o600))
	root := openTestRoot(t, home)
	dir, err := root.OpenDir("public_html")
	require.NoError(t, err)

	f, err := dir.File()
	require.NoError(t, err)
	defer f.Close()
	assert.Equal(t, docroot, f.Name())
	flags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
	require.NoError(t, err)
	assert.NotZero(t, flags&unix.FD_CLOEXEC, "descriptor must not leak into unrelated children")

	require.NoError(t, os.Rename(docroot, docroot+".real"))
	require.NoError(t, os.Symlink(outside, docroot))
	closeDir(t, dir)

	names, err := f.Readdirnames(-1)
	require.NoError(t, err)
	assert.Equal(t, []string{"index.html"}, names)
	got, err := f.Stat()
	require.NoError(t, err)
	want, err := os.Stat(docroot + ".real")
	require.NoError(t, err)
	assert.True(t, os.SameFile(want, got), "descriptor must still name the directory that was opened")
	requireOutsideUntouched(t, outside)
}

func TestChmodAppliesThroughDescriptor(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)
	dir, err := root.EnsureDir("private", 0o755)
	require.NoError(t, err)
	defer closeDir(t, dir)
	// Replace the entry with a link after it was opened: the mode must land
	// on the directory held open, never on the link's target.
	outside := outsideDir(t)
	require.NoError(t, os.Chmod(outside, 0o755))
	require.NoError(t, os.Rename(filepath.Join(home, "private"), filepath.Join(home, "moved")))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "private")))

	require.NoError(t, dir.Chmod(0o700))

	info, err := os.Stat(filepath.Join(home, "moved"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	info, err = os.Stat(outside)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
	requireOutsideUntouched(t, outside)
}

func TestOpenOrCreateCreatesOnceAndReopens(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)

	f, info, created, err := root.OpenOrCreate("seq.json.lock", 0o600)
	require.NoError(t, err)
	assert.True(t, created)
	assert.True(t, info.IsRegular())
	require.NoError(t, f.Close())
	disk, err := os.Lstat(filepath.Join(home, "seq.json.lock"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), disk.Mode().Perm())

	require.NoError(t, os.WriteFile(filepath.Join(home, "seq.json.lock"), []byte("kept"), 0o600))
	f, info, created, err = root.OpenOrCreate("seq.json.lock", 0o644)
	require.NoError(t, err)
	defer f.Close()
	assert.False(t, created, "an existing file is opened, not recreated")
	assert.Equal(t, int64(4), info.Size)
	body, err := io.ReadAll(f)
	require.NoError(t, err)
	assert.Equal(t, "kept", string(body))
}

// TestOpenOrCreateRefusesLinksAndSpecialFiles is the property a root-held
// lock file needs: a link is never followed, so nothing is created or opened
// outside the tree, and a FIFO does not block the caller.
func TestOpenOrCreateRefusesLinksAndSpecialFiles(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.Symlink(filepath.Join(outside, "created"), filepath.Join(home, "dangling")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "link")))
	require.NoError(t, unix.Mkfifo(filepath.Join(home, "fifo"), 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(home, "dir"), 0o700))
	root := openTestRoot(t, home)

	for _, name := range []string{"dangling", "link"} {
		_, _, _, err := root.OpenOrCreate(name, 0o600)
		require.ErrorIs(t, err, ErrSymlink, name)
	}
	done := make(chan error, 1)
	go func() {
		f, _, _, openErr := root.OpenOrCreate("fifo", 0o600)
		if f != nil {
			_ = f.Close()
		}
		done <- openErr
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrNotRegular)
	case <-time.After(5 * time.Second):
		t.Fatal("OpenOrCreate blocked on a FIFO")
	}
	_, _, _, err := root.OpenOrCreate("dir", 0o600)
	require.ErrorIs(t, err, ErrNotRegular)
	_, _, _, err = root.OpenOrCreate("../escape", 0o600)
	require.Error(t, err)

	requireOutsideUntouched(t, outside)
}

func TestOpenAppendAppendsToRegularFileOnly(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(home, "history"), []byte("one\n"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "link")))
	require.NoError(t, unix.Mkfifo(filepath.Join(home, "fifo"), 0o600))
	root := openTestRoot(t, home)

	f, info, err := root.OpenAppend("history")
	require.NoError(t, err)
	assert.True(t, info.IsRegular())
	_, err = f.WriteString("two\n")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	body, err := os.ReadFile(filepath.Join(home, "history"))
	require.NoError(t, err)
	assert.Equal(t, "one\ntwo\n", string(body))

	_, _, err = root.OpenAppend("link")
	require.ErrorIs(t, err, ErrSymlink)
	_, _, err = root.OpenAppend("missing")
	require.ErrorIs(t, err, fs.ErrNotExist)
	done := make(chan error, 1)
	go func() {
		f, _, openErr := root.OpenAppend("fifo")
		if f != nil {
			_ = f.Close()
		}
		done <- openErr
	}()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("OpenAppend blocked on a FIFO")
	}
	requireOutsideUntouched(t, outside)
}

// RenameTo moves an entry between two open directories. Both ends are named
// relative to their descriptors, so a directory the tenant renamed away keeps
// receiving the entry and a link at the new name is replaced, not followed.
func TestRenameToMovesBetweenOpenDirectories(t *testing.T) {
	base := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.MkdirAll(filepath.Join(base, "src"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "dst"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(base, "src", "a"), []byte("a"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(base, "src", "b"), []byte("b"), 0o600))
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(base, "dst", "b")))
	root := openTestRoot(t, base)
	src, err := root.OpenDir("src")
	require.NoError(t, err)
	defer closeDir(t, src)
	dst, err := root.OpenDir("dst")
	require.NoError(t, err)
	defer closeDir(t, dst)

	// The tenant renames the destination away and plants a link at its name.
	require.NoError(t, os.Rename(filepath.Join(base, "dst"), filepath.Join(base, "dst-aside")))
	require.NoError(t, os.Symlink(outside, filepath.Join(base, "dst")))

	require.NoError(t, src.RenameTo("a", dst, "a"))
	require.NoError(t, src.RenameTo("b", dst, "b"))
	for _, name := range []string{"a", "b"} {
		body, err := os.ReadFile(filepath.Join(base, "dst-aside", name))
		require.NoError(t, err)
		assert.Equal(t, name, string(body))
		assert.NoFileExists(t, filepath.Join(base, "src", name))
	}
	requireOutsideUntouched(t, outside)

	require.Error(t, src.RenameTo("a", dst, "../a"))
	require.Error(t, src.RenameTo("missing", dst, "missing"))
}

// SameFile compares the device and inode of two snapshots, so it tells
// whether an entry still names the directory a caller holds open.
func TestSameFileComparesIdentity(t *testing.T) {
	base := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(base, "a"), 0o700))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "b"), 0o700))
	root := openTestRoot(t, base)
	a, err := root.OpenDir("a")
	require.NoError(t, err)
	defer closeDir(t, a)
	held, err := a.Stat()
	require.NoError(t, err)

	require.NoError(t, root.Rename("a", "moved"))
	moved, err := root.Lstat("moved")
	require.NoError(t, err)
	other, err := root.Lstat("b")
	require.NoError(t, err)
	assert.True(t, SameFile(held, moved))
	assert.False(t, SameFile(held, other))
}

func TestLinkToPreservesExistingEntries(t *testing.T) {
	for _, kind := range []string{"missing", "file", "symlink", "fifo", "directory"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			require.NoError(t, os.Mkdir(filepath.Join(base, "src"), 0o700))
			require.NoError(t, os.Mkdir(filepath.Join(base, "dst"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(base, "src", "msg"), []byte("mail"), 0o600))
			target := filepath.Join(base, "dst", "msg")
			switch kind {
			case "file":
				require.NoError(t, os.WriteFile(target, []byte("delivered"), 0o600))
			case "symlink":
				require.NoError(t, os.Symlink("missing", target))
			case "fifo":
				mkfifo(t, target)
			case "directory":
				require.NoError(t, os.Mkdir(target, 0o700))
			}
			before, statErr := os.Lstat(target)
			root := openTestRoot(t, base)
			src, err := root.OpenDir("src")
			require.NoError(t, err)
			defer closeDir(t, src)
			dst, err := root.OpenDir("dst")
			require.NoError(t, err)
			defer closeDir(t, dst)
			require.NoError(t, os.Rename(filepath.Join(base, "dst"), filepath.Join(base, "held")))
			err = src.LinkTo("msg", dst, "msg")
			if kind == "missing" {
				require.NoError(t, err)
				body, err := os.ReadFile(filepath.Join(base, "held", "msg"))
				require.NoError(t, err)
				assert.Equal(t, "mail", string(body))
			} else {
				require.NoError(t, statErr)
				require.ErrorIs(t, err, os.ErrExist)
				after, err := os.Lstat(filepath.Join(base, "held", "msg"))
				require.NoError(t, err)
				assert.True(t, os.SameFile(before, after))
			}
			assert.FileExists(t, filepath.Join(base, "src", "msg"))
			require.Error(t, src.LinkTo("../msg", dst, "msg"))
			require.Error(t, src.LinkTo("msg", dst, "../msg"))
		})
	}
}
