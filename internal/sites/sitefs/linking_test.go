package sitefs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// liveTime is when the live version of these tests was published.
var liveTime = deployTime.Add(-48 * time.Hour)

// liveSite is a site with rid(1) live, whose files carry liveTime.
func liveSite(t *testing.T, files map[string]string) string {
	t.Helper()
	home := t.TempDir()
	addVersionFiles(t, home, rid(1), liveTime, "", files)
	for name := range files {
		p := inVersion(home, 1, name)
		require.NoError(t, os.Chmod(p, 0o644))
		require.NoError(t, os.Chtimes(p, liveTime, liveTime))
	}
	setLink(t, home, "current", "releases/"+rid(1))
	return home
}

func inVersion(home string, n int, name string) string {
	return filepath.Join(releasesDir(home), rid(n), name)
}

func statOf(t *testing.T, name string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(name)
	require.NoError(t, err)
	return info
}

func bodyOf(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	require.NoError(t, err)
	return string(b)
}

// shared reports whether name is one file in versions 1 and 2.
func shared(t *testing.T, home, name string) bool {
	t.Helper()
	return os.SameFile(statOf(t, inVersion(home, 1, name)), statOf(t, inVersion(home, 2, name)))
}

// requireOwnFile checks a file of version 2 that was written, not linked.
func requireOwnFile(t *testing.T, home, name, body string) {
	t.Helper()
	info := statOf(t, inVersion(home, 2, name))
	assert.False(t, shared(t, home, name), "%s shares its inode", name)
	assert.Equal(t, os.FileMode(0o644), info.Mode(), name)
	assert.True(t, info.ModTime().Equal(deployTime), "time of %s is %v", name, info.ModTime())
	assert.Equal(t, body, bodyOf(t, inVersion(home, 2, name)))
}

// requireNothingLeft checks that a refused deploy of version 2 left only the
// live version, which shares no file.
func requireNothingLeft(t *testing.T, home string) {
	t.Helper()
	assert.Equal(t, []string{rid(1)}, entries(t, releasesDir(home)))
	assert.EqualValues(t, 1, linksOf(t, inVersion(home, 1, "a.css")))
}

func linksOf(t *testing.T, name string) uint64 {
	t.Helper()
	st, ok := statOf(t, name).Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return uint64(st.Nlink)
}

func extract2(t *testing.T, home string, archive *os.File) (*Extracted, error) {
	t.Helper()
	return extractLinked(openHome(t, home), archive, testDomain, rid(2), Limits{}, nil, nil, deployTime)
}

func manifestOf(t *testing.T, home string, n int) *Manifest {
	t.Helper()
	dir, err := os.OpenRoot(releasesDir(home))
	require.NoError(t, err)
	defer dir.Close() //nolint:errcheck // read-only
	m, err := readManifest(dir, rid(n)+manifestSuffix, rid(n))
	require.NoError(t, err)
	return m
}

// onLink runs before as each hard link is about to be made.
func onLink(t *testing.T, before func(site *os.Root, from, to string) error) {
	t.Helper()
	original := hardLink
	t.Cleanup(func() { hardLink = original })
	hardLink = func(site *os.Root, from, to string) error {
		if err := before(site, from, to); err != nil {
			return err
		}
		return original(site, from, to)
	}
}

func TestIncrementalLinksUnchanged(t *testing.T) {
	home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
	x, err := extract2(t, home, deltaFile(t, rid(1), "a.css", "css"))
	require.NoError(t, err)
	assert.Equal(t, &Extracted{Files: 2, Bytes: 7}, x)

	assert.True(t, shared(t, home, "a.css"))
	assert.True(t, statOf(t, inVersion(home, 2, "a.css")).ModTime().Equal(liveTime), "browsers keep their cached copy")
	requireOwnFile(t, home, "index.html", "next")
	assert.True(t, statOf(t, filepath.Join(releasesDir(home), rid(2))).ModTime().Equal(deployTime))
	assert.Equal(t, map[string]string{"a.css": "css", "index.html": "old"}, snapshotFiles(t, home, 1))

	m := manifestOf(t, home, 2)
	assert.True(t, m.Created.Equal(deployTime))
	assert.True(t, m.Replaced.IsZero())
	assert.False(t, m.Incomplete)
	assert.Nil(t, m.Config)
	assert.Equal(t, []ManifestEntry{
		{Path: "a.css", Size: 3, Key: keyOf("a.css", "css")},
		{Path: "index.html", Size: 4, Key: keyOf("index.html", "next")},
	}, m.Entries)
	assert.ElementsMatch(t, []string{rid(1), rid(2), rid(2) + manifestSuffix}, entries(t, releasesDir(home)))
}

// snapshotFiles is what version n holds.
func snapshotFiles(t *testing.T, home string, n int) map[string]string {
	t.Helper()
	got := snapshot(t, filepath.Join(releasesDir(home), rid(n)))
	delete(got, ".")
	return got
}

func TestFullArchiveLinksUnchanged(t *testing.T) {
	const config = "spa = true\n"
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			home := liveSite(t, map[string]string{"css/a.css": "css", "index.html": "old", "b.js": "same size", "gone.js": "gone"})
			x, err := extract2(t, home, archiveFile(t, f.build(t,
				file("site/pidgin.toml", config), file("site/index.html", "next"), file("site/css/a.css", "css"),
				file("site/b.js", "SAME SIZE"), file("site/new.js", "new"), symlink("site/alias", "b.js"))))
			require.NoError(t, err)
			assert.Equal(t, &Extracted{Files: 4, Bytes: 19}, x)

			assert.True(t, shared(t, home, "css/a.css"))
			assert.True(t, statOf(t, inVersion(home, 2, "css/a.css")).ModTime().Equal(liveTime))
			requireOwnFile(t, home, "index.html", "next")
			requireOwnFile(t, home, "b.js", "SAME SIZE")
			assert.Equal(t, map[string]string{"css": "/", "css/a.css": "css", "index.html": "next", "b.js": "SAME SIZE", "new.js": "new", "alias": "-> b.js"}, snapshotFiles(t, home, 2))
			assert.Equal(t, map[string]string{"css": "/", "css/a.css": "css", "index.html": "old", "b.js": "same size", "gone.js": "gone"}, snapshotFiles(t, home, 1))
			assert.True(t, statOf(t, inVersion(home, 2, "css")).ModTime().Equal(deployTime))

			m := manifestOf(t, home, 2)
			assert.Equal(t, config, string(m.Config))
			assert.Equal(t, []ManifestEntry{
				{Path: "alias", Target: "b.js"},
				{Path: "b.js", Size: 9, Key: keyOf("b.js", "SAME SIZE")},
				{Path: "css", Dir: true},
				{Path: "css/a.css", Size: 3, Key: keyOf("css/a.css", "css")},
				{Path: "index.html", Size: 4, Key: keyOf("index.html", "next")},
				{Path: "new.js", Size: 3, Key: keyOf("new.js", "new")},
			}, m.Entries)
		})
	}
}

func TestLinkFirstVersion(t *testing.T) {
	home := t.TempDir()
	_, err := extract2(t, home, archiveFile(t, zipOf(t, file("index.html", "home"))))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"index.html": "home"}, tree(t, filepath.Join(releasesDir(home), rid(2))))
	assert.Equal(t, []ManifestEntry{{Path: "index.html", Size: 4, Key: keyOf("index.html", "home")}}, manifestOf(t, home, 2).Entries)
}

func TestLinkOnlyPlainFiles(t *testing.T) {
	cases := []struct {
		name string
		// full: the case needs a full archive, as a delta refuses it.
		full bool
		live func(t *testing.T, name string)
	}{
		{"mode 0600", false, func(t *testing.T, name string) { require.NoError(t, os.Chmod(name, 0o600)) }},
		{"mode 0755", false, func(t *testing.T, name string) { require.NoError(t, os.Chmod(name, 0o755)) }},
		{"mode 0000", true, func(t *testing.T, name string) { require.NoError(t, os.Chmod(name, 0)) }},
		{"second name", false, func(t *testing.T, name string) { require.NoError(t, os.Link(name, name+".mine")) }},
		{"same size, other content", true, func(t *testing.T, name string) { require.NoError(t, os.WriteFile(name, []byte("CSS"), 0o644)) }},
		{"link to the same content", true, func(t *testing.T, name string) {
			require.NoError(t, os.Rename(name, name+".mine"))
			require.NoError(t, os.Symlink("a.css.mine", name))
		}},
		{"pipe", true, func(t *testing.T, name string) {
			require.NoError(t, os.Remove(name))
			require.NoError(t, syscall.Mkfifo(name, 0o644))
		}},
	}
	for _, tc := range cases {
		for _, full := range []bool{false, true} {
			if tc.full && !full {
				continue
			}
			t.Run(fmt.Sprintf("%s/full=%t", tc.name, full), func(t *testing.T) {
				home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
				tc.live(t, inVersion(home, 1, "a.css"))
				archive := deltaFile(t, rid(1), "a.css", "css")
				if full {
					archive = archiveFile(t, tarGzOf(t, file("index.html", "next"), file("a.css", "css")))
				}
				_, err := extract2(t, home, archive)
				require.NoError(t, err)
				requireOwnFile(t, home, "a.css", "css")
				assert.Equal(t, keyOf("a.css", "css"), manifestOf(t, home, 2).Entries[0].Key)
			})
		}
	}
}

// A key belongs to a path: a link under another path would end up shared
// between the live version and an object.
func TestLinkOnlyAtTheSamePath(t *testing.T) {
	home := liveSite(t, map[string]string{"docs/a.css": "css", "docs/index.html": "docs", "index.html": "old"})
	// One folder holds everything, so it is removed from the paths.
	f := deltaOf(t, rid(1), map[string]string{"docs/index.html": "next"}, map[string]string{"docs/a.css": "css"})
	_, err := extract2(t, home, f)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"index.html": "next", "a.css": "css"}, tree(t, filepath.Join(releasesDir(home), rid(2))))
	assert.EqualValues(t, 1, linksOf(t, inVersion(home, 1, "docs/a.css")))
	assert.Equal(t, keyOf("a.css", "css"), manifestOf(t, home, 2).Entries[0].Key)
}

func TestLinkedVersionNeedsOnlyChanges(t *testing.T) {
	big := strings.Repeat("0123456789abcdef", 40<<20/16)
	home := liveSite(t, map[string]string{"a.css": big, "index.html": "old"})
	spare := uint64(1 << 20)
	deploy := func() error {
		_, err := extractLinked(openHome(t, home), deltaFile(t, rid(1), "a.css", big), testDomain, rid(2), Limits{}, &spare, nil, deployTime)
		return err
	}
	// A file that has to be copied needs its room.
	require.NoError(t, os.Chmod(inVersion(home, 1, "a.css"), 0o600))
	require.ErrorIs(t, deploy(), syscall.ENOSPC)
	requireNothingLeft(t, home)

	require.NoError(t, os.Chmod(inVersion(home, 1, "a.css"), 0o644))
	require.NoError(t, deploy())
	assert.True(t, shared(t, home, "a.css"))
}

func TestLinkVerifiesReference(t *testing.T) {
	for _, edited := range []string{"CSS", "longer", ""} {
		t.Run(edited, func(t *testing.T) {
			home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
			require.NoError(t, os.WriteFile(inVersion(home, 1, "a.css"), []byte(edited), 0o644))
			// A manifest without its version is what a killed run leaves.
			require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), rid(2)+manifestSuffix), []byte("old"), 0o644))
			_, err := extract2(t, home, deltaFile(t, rid(1), "a.css", "css"))
			requireCode(t, err, CodeChecksumMismatch)
			requireNothingLeft(t, home)
			assert.Equal(t, map[string]string{"a.css": edited, "index.html": "old"}, snapshotFiles(t, home, 1))
		})
	}
}

// The tenant can change the live version between the check of a file and its
// link. A delta is refused; a full archive has the right file already.
func TestLinkOfAFileThatChanges(t *testing.T) {
	const other = "CSS"
	cases := []struct {
		name   string
		change func(t *testing.T, name string)
	}{
		{"replaced", func(t *testing.T, name string) {
			require.NoError(t, os.WriteFile(name+".new", []byte(other), 0o644))
			require.NoError(t, os.Rename(name+".new", name))
		}},
		{"replaced by a link", func(t *testing.T, name string) {
			require.NoError(t, os.Remove(name))
			require.NoError(t, os.Symlink("index.html", name))
		}},
		{"edited in place", func(t *testing.T, name string) { require.NoError(t, os.WriteFile(name, []byte(other), 0o644)) }},
		{"grown", func(t *testing.T, name string) { require.NoError(t, os.WriteFile(name, []byte("css and more"), 0o644)) }},
		{"removed", func(t *testing.T, name string) { require.NoError(t, os.Remove(name)) }},
	}
	for _, tc := range cases {
		for _, full := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/full=%t", tc.name, full), func(t *testing.T) {
				home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
				live := inVersion(home, 1, "a.css")
				called := false
				onLink(t, func(*os.Root, string, string) error {
					called = true
					tc.change(t, live)
					return nil
				})
				archive := deltaFile(t, rid(1), "a.css", "css")
				if full {
					archive = archiveFile(t, zipOf(t, file("index.html", "next"), file("a.css", "css")))
				}
				_, err := extract2(t, home, archive)
				require.True(t, called)
				if !full {
					requireCode(t, err, CodeChecksumMismatch)
					assert.Equal(t, []string{rid(1)}, entries(t, releasesDir(home)))
					return
				}
				require.NoError(t, err)
				assert.Equal(t, map[string]string{"index.html": "next", "a.css": "css"}, tree(t, filepath.Join(releasesDir(home), rid(2))))
				assert.EqualValues(t, 1, linksOf(t, inVersion(home, 2, "a.css")))
			})
		}
	}
}

func TestRefusedLinkIsACopy(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EPERM, syscall.EMLINK, syscall.EXDEV} {
		for _, full := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/full=%t", errno, full), func(t *testing.T) {
				home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
				onLink(t, func(_ *os.Root, from, to string) error {
					return &os.LinkError{Op: "linkat", Old: from, New: to, Err: errno}
				})
				archive := deltaFile(t, rid(1), "a.css", "css")
				if full {
					archive = archiveFile(t, zipOf(t, file("index.html", "next"), file("a.css", "css")))
				}
				_, err := extract2(t, home, archive)
				require.NoError(t, err)
				requireOwnFile(t, home, "a.css", "css")
			})
		}
	}
}

// The copy reads the live file once more, so what it wrote is checked too.
func TestCopyInsteadOfALinkIsVerified(t *testing.T) {
	home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
	onLink(t, func(*os.Root, string, string) error {
		require.NoError(t, os.WriteFile(inVersion(home, 1, "a.css"), []byte("CSS"), 0o644))
		return syscall.EXDEV
	})
	_, err := extract2(t, home, deltaFile(t, rid(1), "a.css", "css"))
	requireCode(t, err, CodeChecksumMismatch)
	requireNothingLeft(t, home)
}

// What the check of the disk left out because it would be a link must not be
// copied past the room there is.
func TestCopyInsteadOfALinkNeedsRoom(t *testing.T) {
	const block = 4096
	big := strings.Repeat("x", 3*block+1) // four blocks, and one for index.html
	refused := func(errno syscall.Errno) func(*testing.T, string) {
		return func(t *testing.T, _ string) {
			onLink(t, func(*os.Root, string, string) error { return errno })
		}
	}
	// index.html is written after the references, so the change has to come
	// while a.css is linked: b.css passed the check of the disk by then.
	chmod := func(t *testing.T, home string) {
		onLink(t, func(_ *os.Root, from, _ string) error {
			require.True(t, strings.HasSuffix(from, "/a.css"))
			return os.Chmod(inVersion(home, 1, "b.css"), 0o600)
		})
	}
	both := map[string]string{"a.css": big, "b.css": big}
	for _, tc := range []struct {
		name   string
		reused map[string]string
		stop   func(t *testing.T, home string)
		spare  uint64
		fits   bool
	}{
		{"EXDEV", map[string]string{"a.css": big}, refused(syscall.EXDEV), 5*block - 1, false},
		{"EPERM", map[string]string{"a.css": big}, refused(syscall.EPERM), 5*block - 1, false},
		{"enough room", map[string]string{"a.css": big}, refused(syscall.EXDEV), 5 * block, true},
		{"room for one of two", both, refused(syscall.EXDEV), 9*block - 1, false},
		{"room for two", both, refused(syscall.EXDEV), 9 * block, true},
		{"counted before", map[string]string{"a.css": big}, func(t *testing.T, home string) {
			require.NoError(t, os.Chmod(inVersion(home, 1, "a.css"), 0o600))
		}, 5 * block, true},
		{"chmod after the check", both, chmod, 5*block - 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := liveSite(t, map[string]string{"a.css": big, "b.css": big, "index.html": "old"})
			tc.stop(t, home)
			copied := int64(0)
			copyBody = func(dst io.Writer, src io.Reader) (int64, error) {
				n, err := io.Copy(dst, src)
				copied += n
				return n, err
			}
			t.Cleanup(func() { copyBody = io.Copy })
			archive := deltaOf(t, rid(1), map[string]string{"index.html": "next"}, tc.reused)
			_, err := extractLinked(openHome(t, home), archive, testDomain, rid(2), Limits{}, &tc.spare, nil, deployTime)
			assert.LessOrEqual(t, copied, int64(tc.spare))
			if !tc.fits {
				require.ErrorIs(t, err, syscall.ENOSPC)
				requireNothingLeft(t, home)
				return
			}
			require.NoError(t, err)
			for name, body := range tc.reused {
				requireOwnFile(t, home, name, body)
			}
		})
	}
}

// A clone takes the place of the copy, and is checked like one.
func TestRefusedLinkIsAClone(t *testing.T) {
	original := cloneRange
	t.Cleanup(func() { cloneRange = original })
	copyBody = func(dst io.Writer, src io.Reader) (int64, error) {
		b, err := io.ReadAll(src)
		require.NoError(t, err)
		assert.NotEqual(t, "css", string(b), "cloned, not copied")
		n, err := dst.Write(b)
		return int64(n), err
	}
	t.Cleanup(func() { copyBody = io.Copy })
	for _, body := range []string{"css", "bad"} {
		t.Run(body, func(t *testing.T) {
			home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
			onLink(t, func(*os.Root, string, string) error { return syscall.EXDEV })
			cloneRange = func(dst, _ *os.File, n int64) bool {
				assert.EqualValues(t, 3, n)
				_, err := dst.WriteAt([]byte(body), 0)
				require.NoError(t, err)
				return true
			}
			_, err := extract2(t, home, deltaFile(t, rid(1), "a.css", "css"))
			if body == "css" {
				require.NoError(t, err)
				requireOwnFile(t, home, "a.css", "css")
				return
			}
			requireCode(t, err, CodeChecksumMismatch)
			requireNothingLeft(t, home)
		})
	}
}

func TestFailedLinkLeavesNothing(t *testing.T) {
	broken := errors.New("broken disk")
	for _, tc := range []struct {
		name string
		stop func(t *testing.T, home string)
		want func(t *testing.T, err error)
	}{
		{"link", func(t *testing.T, _ string) {
			onLink(t, func(*os.Root, string, string) error { return broken })
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, broken) }},
		{"quota while copying", func(t *testing.T, home string) {
			require.NoError(t, os.Chmod(inVersion(home, 1, "a.css"), 0o600))
			copyBody = func(io.Writer, io.Reader) (int64, error) { return 0, syscall.EDQUOT }
			t.Cleanup(func() { copyBody = io.Copy })
		}, func(t *testing.T, err error) { requireCode(t, err, CodeQuotaExceeded) }},
		// The manifest is written by then.
		{"name of the version taken", func(t *testing.T, home string) {
			onLink(t, func(*os.Root, string, string) error {
				return os.WriteFile(filepath.Join(releasesDir(home), rid(2)), nil, 0o644)
			})
		}, requireFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
			tc.stop(t, home)
			_, err := extract2(t, home, deltaFile(t, rid(1), "a.css", "css"))
			tc.want(t, err)
			// What the tenant put under the name is not ours to remove.
			_ = os.Remove(filepath.Join(releasesDir(home), rid(2)))
			requireNothingLeft(t, home)
		})
	}
}

// linkOrCopy also reaches from the objects into a version.
func TestLinkOrCopyFromAnObject(t *testing.T) {
	home := liveSite(t, map[string]string{"index.html": "old"})
	s := openTestSite(t, home)
	require.NoError(t, s.ensureRevisions())
	object := filepath.Join(objectsDir(home), keyOf("a.css", "css"))
	require.NoError(t, os.WriteFile(object, []byte("css"), 0o644))
	src, err := os.Open(object)
	require.NoError(t, err)
	defer src.Close() //nolint:errcheck // read-only
	from := "revisions/objects/" + keyOf("a.css", "css")

	linked, err := linkOrCopy(s.dir, from, "releases/"+rid(1)+"/a.css", src, 3, 1, nil, deployTime)
	require.NoError(t, err)
	assert.True(t, linked)
	assert.True(t, os.SameFile(statOf(t, object), statOf(t, inVersion(home, 1, "a.css"))))

	// It has two names now.
	linked, err = linkOrCopy(s.dir, from, "releases/"+rid(1)+"/b.css", src, 3, 1, nil, deployTime)
	require.NoError(t, err)
	assert.False(t, linked)
	assert.Equal(t, "css", bodyOf(t, inVersion(home, 1, "b.css")))
	assert.EqualValues(t, 1, linksOf(t, inVersion(home, 1, "b.css")))
}

// A file enlarged after it was hashed is not copied at its new size: the disk
// was checked for the old one.
func TestCopyOfAFileThatGrew(t *testing.T) {
	copyBody = func(io.Writer, io.Reader) (int64, error) { return 0, errors.New("nothing is copied") }
	t.Cleanup(func() { copyBody = io.Copy })
	home := liveSite(t, map[string]string{"a.css": "css"})
	live := inVersion(home, 1, "a.css")
	require.NoError(t, os.Chmod(live, 0o600)) // may not be linked
	src, err := os.Open(live)
	require.NoError(t, err)
	defer src.Close() //nolint:errcheck // read-only
	for _, size := range []int64{4, 1 << 40} {
		require.NoError(t, os.Truncate(live, size))
		_, err = linkOrCopy(openTestSite(t, home).dir, "releases/"+rid(1)+"/a.css", "copy", src, 3, 1, nil, deployTime)
		requireCode(t, err, CodeChecksumMismatch)
		assert.NoFileExists(t, filepath.Join(siteDir(home), "copy"))
	}
}

func TestExtractWithoutLinksIsUnchanged(t *testing.T) {
	for _, full := range []bool{false, true} {
		t.Run(fmt.Sprintf("full=%t", full), func(t *testing.T) {
			home := liveSite(t, map[string]string{"a.css": "css", "index.html": "old"})
			onLink(t, func(*os.Root, string, string) error { return errors.New("no link is made") })
			stale := filepath.Join(releasesDir(home), rid(3)+manifestSuffix)
			require.NoError(t, os.WriteFile(stale, []byte("mine"), 0o644))
			archive := deltaFile(t, rid(1), "a.css", "css")
			if full {
				archive = archiveFile(t, zipOf(t, file("index.html", "next"), file("a.css", "css")))
			}
			root := openHome(t, home)
			_, err := Extract(root, archive, testDomain, rid(2), Limits{}, deployTime)
			require.NoError(t, err)
			requireOwnFile(t, home, "a.css", "css")
			requireOwnFile(t, home, "index.html", "next")

			// A failed one does not touch the name either.
			_, err = Extract(root, archiveFile(t, zipOf(t, file("index.html", "x"), symlink("a", "missing"))), testDomain, rid(3), Limits{}, deployTime)
			requireCode(t, err, CodeBadArchive)
			assert.Equal(t, "mine", bodyOf(t, stale))
			assert.ElementsMatch(t, []string{rid(1), rid(2), rid(3) + manifestSuffix}, entries(t, releasesDir(home)))
		})
	}
}
