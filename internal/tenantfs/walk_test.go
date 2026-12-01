package tenantfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// returnsPromptly fails the test if call does not return quickly. The FIFO
// tests use it: an open that follows the kernel's default and waits for the
// other end of a FIFO never returns, so a hang is the failure being tested.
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

func mkfifo(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, syscall.Mkfifo(path, 0o600))
}

func TestSplitPath(t *testing.T) {
	for rel, want := range map[string][]string{
		".":        nil,
		"a":        {"a"},
		"a/b":      {"a", "b"},
		"./a/b/":   {"a", "b"},
		"a/../a/b": {"a", "b"},
	} {
		got, err := SplitPath(rel)
		require.NoError(t, err, rel)
		assert.Equal(t, want, got, rel)
	}
	for _, rel := range []string{"", "..", "../outside", "a/../../outside", "/etc", "/"} {
		_, err := SplitPath(rel)
		assert.Error(t, err, "%q must be refused", rel)
	}
}

func TestOpenPathWalksRealDirectories(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "a", "b"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, "a", "b", "f"), []byte("x"), 0o644))
	root := openTestRoot(t, home)

	dir, err := root.OpenPath("a", "b")
	require.NoError(t, err)
	defer closeDir(t, dir)
	info, err := dir.Lstat("f")
	require.NoError(t, err)
	assert.True(t, info.IsRegular())
	assert.Equal(t, filepath.Join(home, "a", "b"), dir.Path())

	self, err := root.OpenPath()
	require.NoError(t, err)
	defer closeDir(t, self)
	_, err = self.Lstat("a")
	require.NoError(t, err)

	_, err = root.Lstat("a")
	require.NoError(t, err, "the starting directory stays open and usable")
}

func TestOpenPathRefusesSymlinkComponents(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.MkdirAll(filepath.Join(home, "real", "sub"), 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "abs")))
	require.NoError(t, os.Symlink("real", filepath.Join(home, "inside")))
	require.NoError(t, os.Symlink("sub", filepath.Join(home, "real", "last")))
	require.NoError(t, os.Symlink(filepath.Join(outside, "gone"), filepath.Join(home, "dangling")))
	root := openTestRoot(t, home)

	for _, names := range [][]string{{"abs"}, {"abs", "sub"}, {"inside"}, {"inside", "sub"}, {"real", "last"}, {"dangling"}} {
		dir, err := root.OpenPath(names...)
		require.ErrorIs(t, err, ErrSymlink, "%v", names)
		assert.Nil(t, dir)
	}
	requireOutsideUntouched(t, outside)

	_, err := root.OpenPath("real", "missing")
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, err = root.OpenPath("real", "..")
	require.Error(t, err, "entries are single components")
}

func TestEnsurePathCreatesMissingAndVisitsEachDirectory(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(home, "a"), 0o700))
	root := openTestRoot(t, home)

	var visited []string
	dir, err := root.EnsurePath(0o755, func(d *Dir) error {
		visited = append(visited, d.Path())
		return nil
	}, "a", "b", "c")
	require.NoError(t, err)
	defer closeDir(t, dir)

	assert.Equal(t, []string{
		filepath.Join(home, "a"),
		filepath.Join(home, "a", "b"),
		filepath.Join(home, "a", "b", "c"),
	}, visited)
	info, err := os.Stat(filepath.Join(home, "a"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "an existing directory keeps its mode")
	_, err = os.Stat(filepath.Join(home, "a", "b", "c"))
	require.NoError(t, err)

	again, err := root.EnsurePath(0o755, nil, "a", "b", "c")
	require.NoError(t, err)
	closeDir(t, again)
}

func TestEnsurePathStopsOnVisitError(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)
	stop := errors.New("stop")

	_, err := root.EnsurePath(0o755, func(d *Dir) error {
		if filepath.Base(d.Path()) == "a" {
			return stop
		}
		return nil
	}, "a", "b")
	require.ErrorIs(t, err, stop)
	_, err = os.Stat(filepath.Join(home, "a", "b"))
	assert.True(t, os.IsNotExist(err), "nothing is created past a failed visit")
}

// A link planted where a directory will be created is refused, and nothing is
// created at its target.
func TestEnsurePathRefusesSymlinkComponents(t *testing.T) {
	for _, names := range [][]string{{"link"}, {"link", "sub"}, {"real", "link"}, {"real", "link", "sub"}} {
		home := t.TempDir()
		outside := outsideDir(t)
		require.NoError(t, os.Mkdir(filepath.Join(home, "real"), 0o755))
		require.NoError(t, os.Symlink(outside, filepath.Join(home, "link")))
		require.NoError(t, os.Symlink(filepath.Join(outside, "gone"), filepath.Join(home, "real", "link")))
		root := openTestRoot(t, home)

		dir, err := root.EnsurePath(0o755, nil, names...)
		require.ErrorIs(t, err, ErrSymlink, "%v", names)
		assert.Nil(t, dir)
		requireOutsideUntouched(t, outside)
	}
}

// os.Root opens a directory without O_NONBLOCK or O_DIRECTORY, so a FIFO
// swapped in for a directory makes the open wait for a writer forever. Every
// directory open here must fail fast instead.
func TestDirectoryOpensDoNotBlockOnFIFO(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(home, "real"), 0o755))
	mkfifo(t, filepath.Join(home, "fifo"))
	mkfifo(t, filepath.Join(home, "real", "fifo"))
	root := openTestRoot(t, home)

	for name, open := range map[string]func() (*Dir, error){
		"OpenDir":    func() (*Dir, error) { return root.OpenDir("fifo") },
		"EnsureDir":  func() (*Dir, error) { return root.EnsureDir("fifo", 0o755) },
		"OpenPath":   func() (*Dir, error) { return root.OpenPath("real", "fifo") },
		"EnsurePath": func() (*Dir, error) { return root.EnsurePath(0o755, nil, "real", "fifo", "below") },
	} {
		returnsPromptly(t, func() {
			dir, err := open()
			assert.Error(t, err, name)
			assert.NotErrorIs(t, err, ErrSymlink, name)
			assert.Nil(t, dir, name)
		})
	}
}

func writeString(s string) func(io.Writer) error {
	return func(w io.Writer) error {
		_, err := io.WriteString(w, s)
		return err
	}
}

// ReplaceFile writes a file root creates on the tenant's behalf. Whatever the
// tenant left at the name, a link, a hard link, a FIFO or a stale file, is
// replaced as an entry and never written through or opened.
func TestReplaceFileReplacesEntryInsteadOfWritingThrough(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, home, outside string)
	}{
		{name: "absent", plant: func(*testing.T, string, string) {}},
		{name: "regular file", plant: func(t *testing.T, home, _ string) {
			require.NoError(t, os.WriteFile(filepath.Join(home, "cfg"), []byte("old"), 0o644))
		}},
		{name: "link to outside file", plant: func(t *testing.T, home, outside string) {
			require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "cfg")))
		}},
		{name: "dangling link", plant: func(t *testing.T, home, outside string) {
			require.NoError(t, os.Symlink(filepath.Join(outside, "created"), filepath.Join(home, "cfg")))
		}},
		{name: "hard link to outside file", plant: func(t *testing.T, home, outside string) {
			require.NoError(t, os.Link(filepath.Join(outside, "secret"), filepath.Join(home, "cfg")))
		}},
		{name: "fifo", plant: func(t *testing.T, home, _ string) {
			mkfifo(t, filepath.Join(home, "cfg"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			home := filepath.Join(parent, "home")
			require.NoError(t, os.Mkdir(home, 0o755))
			outside := outsideDir(t)
			tc.plant(t, home, outside)
			root := openTestRoot(t, home)

			returnsPromptly(t, func() {
				require.NoError(t, root.ReplaceFile("cfg", ReplaceOptions{TempPrefix: ".phpanel-test-", Perm: 0o640}, writeString("new")))
			})

			info, err := os.Lstat(filepath.Join(home, "cfg"))
			require.NoError(t, err)
			assert.True(t, info.Mode().IsRegular())
			assert.Equal(t, os.FileMode(0o640), info.Mode().Perm(), "perm is exact, not subject to the umask")
			body, err := os.ReadFile(filepath.Join(home, "cfg"))
			require.NoError(t, err)
			assert.Equal(t, "new", string(body))
			requireOutsideUntouched(t, outside)
			entries, err := os.ReadDir(home)
			require.NoError(t, err)
			assert.Len(t, entries, 1, "no temporary file may be left behind")
		})
	}
}

func TestReplaceFileSetsOwnerBeforeTheFileAppears(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)
	var sawVisible bool
	err := root.ReplaceFile("cfg", ReplaceOptions{
		TempPrefix: ".phpanel-test-",
		Perm:       0o600,
		Chown: func(f *os.File) error {
			_, statErr := os.Lstat(filepath.Join(home, "cfg"))
			sawVisible = statErr == nil
			return f.Chown(os.Getuid(), os.Getgid())
		},
		Sync: true,
	}, writeString("x"))
	require.NoError(t, err)
	assert.False(t, sawVisible, "ownership is set before the rename makes the file visible")
}

func TestReplaceFileRefusesNamesAndCleansUp(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)
	for _, name := range []string{"", ".", "..", "a/b"} {
		assert.Error(t, root.ReplaceFile(name, ReplaceOptions{TempPrefix: ".t-", Perm: 0o600}, writeString("x")), name)
	}
	assert.Error(t, root.ReplaceFile("cfg", ReplaceOptions{TempPrefix: "bad/", Perm: 0o600}, writeString("x")))

	require.NoError(t, os.MkdirAll(filepath.Join(home, "busy", "child"), 0o755))
	err := root.ReplaceFile("busy", ReplaceOptions{TempPrefix: ".t-", Perm: 0o600}, writeString("x"))
	require.Error(t, err, "a non-empty directory cannot be replaced by a file")

	writeErr := errors.New("write failed")
	err = root.ReplaceFile("cfg", ReplaceOptions{TempPrefix: ".t-", Perm: 0o600}, func(io.Writer) error { return writeErr })
	require.ErrorIs(t, err, writeErr)

	chownErr := errors.New("chown failed")
	err = root.ReplaceFile("cfg", ReplaceOptions{TempPrefix: ".t-", Perm: 0o600, Chown: func(*os.File) error { return chownErr }}, writeString("x"))
	require.ErrorIs(t, err, chownErr)

	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	require.Len(t, entries, 1, "every failure removes its temporary file")
	assert.Equal(t, "busy", entries[0].Name())
}

func TestEnsureOwnerChangesOnlyWhenNeeded(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)
	dir, err := root.EnsureDir("d", 0o755)
	require.NoError(t, err)
	defer closeDir(t, dir)
	info, err := dir.Stat()
	require.NoError(t, err)

	require.NoError(t, dir.EnsureOwner(info.UID, info.GID), "already owned is a no-op")

	uid, gid := info.UID, info.GID
	if os.Geteuid() == 0 {
		uid, gid = 4242, 4242
	} else if groups, err := os.Getgroups(); err == nil {
		for _, g := range groups {
			if g > 0 && g != info.GID {
				gid = g
				break
			}
		}
	}
	require.NoError(t, dir.EnsureOwner(uid, gid))
	after, err := dir.Stat()
	require.NoError(t, err)
	assert.Equal(t, uid, after.UID)
	assert.Equal(t, gid, after.GID)
}

func TestRemoveEmptyDir(t *testing.T) {
	home := t.TempDir()
	outside := outsideDir(t)
	require.NoError(t, os.Mkdir(filepath.Join(home, "empty"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "full", "child"), 0o755))
	require.NoError(t, os.Symlink(outside, filepath.Join(home, "link")))
	require.NoError(t, os.WriteFile(filepath.Join(home, "file"), nil, 0o600))
	root := openTestRoot(t, home)

	require.NoError(t, root.RemoveEmptyDir("empty"))
	_, err := os.Lstat(filepath.Join(home, "empty"))
	assert.True(t, os.IsNotExist(err))

	require.Error(t, root.RemoveEmptyDir("full"), "operator content lingers")
	require.Error(t, root.RemoveEmptyDir("link"), "a link is not a directory to remove")
	require.Error(t, root.RemoveEmptyDir("file"))
	require.ErrorIs(t, root.RemoveEmptyDir("missing"), fs.ErrNotExist)
	for _, name := range []string{"full", "link", "file"} {
		_, err := os.Lstat(filepath.Join(home, name))
		assert.NoError(t, err, name)
	}
	requireOutsideUntouched(t, outside)
}

// An exclusive ReplaceFile only adds a file: whatever already sits at the
// name, a file, a link, a hard link or a FIFO, stays as it was and the call
// fails with fs.ErrExist, leaving no temporary file behind.
func TestReplaceFileExclusiveNeverReplaces(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, home, outside string)
	}{
		{name: "regular file", plant: func(t *testing.T, home, _ string) {
			require.NoError(t, os.WriteFile(filepath.Join(home, "msg"), []byte("old"), 0o600))
		}},
		{name: "link to outside file", plant: func(t *testing.T, home, outside string) {
			require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "msg")))
		}},
		{name: "dangling link", plant: func(t *testing.T, home, outside string) {
			require.NoError(t, os.Symlink(filepath.Join(outside, "created"), filepath.Join(home, "msg")))
		}},
		{name: "hard link to outside file", plant: func(t *testing.T, home, outside string) {
			require.NoError(t, os.Link(filepath.Join(outside, "secret"), filepath.Join(home, "msg")))
		}},
		{name: "fifo", plant: func(t *testing.T, home, _ string) {
			mkfifo(t, filepath.Join(home, "msg"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := t.TempDir()
			home := filepath.Join(parent, "home")
			require.NoError(t, os.Mkdir(home, 0o755))
			outside := outsideDir(t)
			tc.plant(t, home, outside)
			before, err := os.Lstat(filepath.Join(home, "msg"))
			require.NoError(t, err)
			root := openTestRoot(t, home)

			returnsPromptly(t, func() {
				err := root.ReplaceFile("msg", ReplaceOptions{TempPrefix: ".phpanel-test-", Perm: 0o600, Exclusive: true}, writeString("new"))
				require.ErrorIs(t, err, fs.ErrExist)
			})

			after, err := os.Lstat(filepath.Join(home, "msg"))
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after), "the existing entry must be left in place")
			requireOutsideUntouched(t, outside)
			entries, err := os.ReadDir(home)
			require.NoError(t, err)
			assert.Len(t, entries, 1, "no temporary file may be left behind")
		})
	}

	home := t.TempDir()
	root := openTestRoot(t, home)
	require.NoError(t, root.ReplaceFile("msg", ReplaceOptions{TempPrefix: ".phpanel-test-", Perm: 0o640, Exclusive: true}, writeString("new")))
	body, err := os.ReadFile(filepath.Join(home, "msg"))
	require.NoError(t, err)
	assert.Equal(t, "new", string(body))
	info, err := os.Lstat(filepath.Join(home, "msg"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "the temporary name is gone once the file is in place")
}

// ModTime is applied through the temporary file's descriptor, so the file
// carries it the moment it appears under its name.
func TestReplaceFileSetsModTime(t *testing.T) {
	home := t.TempDir()
	root := openTestRoot(t, home)
	stamp := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	require.NoError(t, root.ReplaceFile("msg", ReplaceOptions{TempPrefix: ".phpanel-test-", Perm: 0o600, ModTime: stamp}, writeString("x")))
	info, err := os.Lstat(filepath.Join(home, "msg"))
	require.NoError(t, err)
	assert.True(t, info.ModTime().Equal(stamp), "mtime %s, want %s", info.ModTime(), stamp)
}

func TestReplaceFilePreservesSubsecondModTime(t *testing.T) {
	for _, stamp := range []time.Time{
		time.Date(2020, 1, 2, 3, 4, 5, 123456789, time.UTC),
		time.Unix(-1, 999999999),
	} {
		t.Run(stamp.String(), func(t *testing.T) {
			home := t.TempDir()
			root := openTestRoot(t, home)
			require.NoError(t, root.ReplaceFile("msg", ReplaceOptions{TempPrefix: ".phpanel-test-", Perm: 0o600, ModTime: stamp}, writeString("x")))
			info, err := os.Stat(filepath.Join(home, "msg"))
			require.NoError(t, err)
			assert.True(t, info.ModTime().Equal(stamp), "mtime %s, want %s", info.ModTime(), stamp)
		})
	}
}

// The tenant can replace any temporary entry in the destination directory.
// Publishing it by name must never substitute that entry for the written file.
func TestReplaceFileExclusiveRejectsTemporarySubstitution(t *testing.T) {
	for _, replacement := range []string{"symlink", "regular file"} {
		t.Run(replacement, func(t *testing.T) {
			home := t.TempDir()
			root := openTestRoot(t, home)
			outside := filepath.Join(t.TempDir(), "secret")
			require.NoError(t, os.WriteFile(outside, []byte("outside"), 0o600))
			err := root.ReplaceFile("msg", ReplaceOptions{TempPrefix: ".phpanel-test-", Perm: 0o600, Exclusive: true}, func(w io.Writer) error {
				entries, err := os.ReadDir(home)
				require.NoError(t, err)
				require.Len(t, entries, 1)
				temp := filepath.Join(home, entries[0].Name())
				require.NoError(t, os.Rename(temp, temp+"-aside"))
				if replacement == "symlink" {
					require.NoError(t, os.Symlink(outside, temp))
				} else {
					require.NoError(t, os.WriteFile(temp, []byte("substitute"), 0o600))
				}
				_, err = io.WriteString(w, "message")
				return err
			})
			info, statErr := os.Lstat(filepath.Join(home, "msg"))
			if errors.Is(statErr, fs.ErrNotExist) {
				require.Error(t, err, "a successful call must publish the message")
				return
			}
			require.NoError(t, statErr)
			require.True(t, info.Mode().IsRegular(), "published the tenant's substituted entry")
			body, readErr := os.ReadFile(filepath.Join(home, "msg"))
			require.NoError(t, readErr)
			assert.Equal(t, "message", string(body))
		})
	}
}
