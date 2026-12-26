package sitefs

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func restored(t *testing.T, home string, n int, accept bool, now time.Time) *Extracted {
	t.Helper()
	x, err := restore(openHome(t, home), testDomain, rid(n), accept, now, nil)
	require.NoError(t, err)
	require.NotNil(t, x)
	return x
}

// switched makes version n live, settles, and checks the site.
func switched(t *testing.T, home string, n int, now time.Time) {
	t.Helper()
	_, err := Activate(openHome(t, home), testDomain, rid(n))
	require.NoError(t, err)
	settled(t, home, 5, now)
	checkSite(t, home, 5)
}

// refusedRestore checks that a restore is refused with code and changes
// nothing.
func refusedRestore(t *testing.T, home string, n int, accept bool, code Code) Error {
	t.Helper()
	before := snapshot(t, siteDir(home))
	_, err := restore(openHome(t, home), testDomain, rid(n), accept, at(9), nil)
	requireCode(t, err, code)
	assert.Equal(t, before, snapshot(t, siteDir(home)))
	var e *Error
	require.ErrorAs(t, err, &e)
	return *e
}

// withoutVersion is a snapshot of the site without version n and its files.
func withoutVersion(t *testing.T, home string, n int) map[string]string {
	t.Helper()
	got := snapshot(t, siteDir(home))
	maps.DeleteFunc(got, func(p, _ string) bool { return strings.HasPrefix(p, "releases/"+rid(n)) })
	return got
}

// twoVersions is a site with revision 1 and version 2 live, that share
// b.css and index.html.
func twoVersions(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1", "b.css": "b", "d/e/gone.css": "g", "l": "-> a.css"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2", "b.css": "b", "new.css": "n"})
	return home
}

func TestRestoreExact(t *testing.T) {
	const config = "not_found = \"index.html\"\n"
	home := t.TempDir()
	_, err := extractLinked(openHome(t, home), archiveFile(t, zipOf(t,
		file("index.html", "index"), file("pidgin.toml", config), file("a.css", "a1"), file("b.css", "b"),
		file("d/e/f.js", "f"), file(hashedJS, "js"), dir("empty"), symlink("l", "d/e/f.js"))), testDomain, rid(1), Limits{}, nil, nil, at(1))
	require.NoError(t, err)
	_, err = Activate(openHome(t, home), testDomain, rid(1))
	require.NoError(t, err)
	settled(t, home, 5, at(1))
	// Links the site had by hand come back too, also one to nothing.
	require.NoError(t, os.Symlink("nowhere", inVersion(home, 1, "dangling")))
	want := snapshot(t, inVersion(home, 1, ""))
	published(t, home, 5, 2, map[string]string{"a.css": "a2", "b.css": "b", "new.css": "n"})
	require.Equal(t, "assets/"+rid(1), linkOf(t, home, "previous"))

	before := withoutVersion(t, home, 1)
	x := restored(t, home, 1, false, at(3))
	assert.Equal(t, &Extracted{Files: 5, Bytes: 11, HTMLFiles: 1}, x)
	assert.Equal(t, before, withoutVersion(t, home, 1), "nothing else changes")
	assert.Equal(t, want, snapshot(t, inVersion(home, 1, "")))
	assert.Equal(t, config, bodyOf(t, inVersion(home, 1, "")+".toml"))
	assert.Equal(t, fs.FileMode(0o644), statOf(t, inVersion(home, 1, "")+".toml").Mode())
	for name, body := range want {
		info := statOf(t, inVersion(home, 1, name))
		switch {
		case body == "/":
			assert.Equal(t, fs.ModeDir|0o755, info.Mode(), name)
			assert.True(t, at(3).Equal(info.ModTime()), "time of %s is %v", name, info.ModTime())
		case !strings.HasPrefix(body, "-> "):
			assert.Equal(t, fs.FileMode(0o644), info.Mode(), name)
			assert.True(t, at(1).Equal(info.ModTime()), "time of %s is %v", name, info.ModTime())
		}
	}
	assert.True(t, os.SameFile(statOf(t, objectPath(home, "a.css", "a1")), statOf(t, inVersion(home, 1, "a.css"))))
	assert.True(t, os.SameFile(statOf(t, objectPath(home, hashedJS, "js")), statOf(t, inVersion(home, 1, hashedJS))), "though it is a kept asset")
	assert.True(t, shared(t, home, "b.css"))

	m, was := manifestOf(t, home, 1), revisionOf(t, home, 1)
	assert.Equal(t, was.Entries, m.Entries)
	assert.Equal(t, config, string(m.Config))
	assert.True(t, at(3).Equal(m.Created), m.Created)
	assert.True(t, m.Replaced.IsZero())
	assert.False(t, m.Incomplete)

	switched(t, home, 1, at(3))
	assert.Equal(t, want, snapshot(t, inVersion(home, 1, "")))
	assert.Equal(t, []string{rid(2)}, revisionIDs(t, home))
	assert.False(t, revisionOf(t, home, 2).Incomplete)
}

func TestRestoreBackAndForth(t *testing.T) {
	home := t.TempDir()
	want := map[int]map[string]string{}
	for n, files := range []map[string]string{
		{"a.css": "a1", "same.css": "s", "b.css": "b", hashedJS: "js"},
		{"a.css": "a2", "same.css": "s", "c.css": "c"},
		{"a.css": "a1", "same.css": "s", "b.css": "b", "c.css": "C"},
	} {
		published(t, home, 5, n+1, files)
		want[n+1] = snapshot(t, inVersion(home, n+1, ""))
	}
	stored := map[int]int{}
	for i := range 10 {
		n := i%3 + 1
		now := at(4 + i)
		restored(t, home, n, false, now)
		switched(t, home, n, now)
		assert.Equal(t, want[n], snapshot(t, inVersion(home, n, "")), "switch %d", i)
		for _, id := range revisionIDs(t, home) {
			assert.NotEqual(t, rid(n), id)
		}
		assert.Len(t, revisionIDs(t, home), 2)
		size := 0
		for _, key := range objectNames(t, home) {
			size += len(bodyOf(t, filepath.Join(objectsDir(home), key)))
		}
		if was, ok := stored[n]; ok {
			assert.Equal(t, was, size, "switch %d", i)
		}
		stored[n] = size
	}
}

func TestRestoreIncomplete(t *testing.T) {
	home := t.TempDir()
	files := map[string]string{"gone.css": "g"}
	for i := range 26 {
		files[fmt.Sprintf("f%02d.css", i)] = "x"
	}
	published(t, home, 5, 1, files)
	published(t, home, 5, 2, files)
	for i := range 24 {
		edit(t, home, 2, fmt.Sprintf("f%02d.css", i), "y")
	}
	require.NoError(t, os.Remove(inVersion(home, 2, "gone.css")))

	e := refusedRestore(t, home, 1, false, CodeRevisionIncomplete)
	assert.Equal(t, 25, e.Count)
	assert.Len(t, e.Paths, 20)
	assert.True(t, slices.IsSorted(e.Paths))
	assert.Equal(t, "f00.css", e.Paths[0])
	require.NoError(t, e.CheckPaths())
}

func TestRestoreAccepted(t *testing.T) {
	home := t.TempDir()
	files := map[string]string{"a.css": "a", "b.css": "b", "d/gone.css": "g", "dir.css": "x"}
	published(t, home, 5, 1, files)
	files["b.css"], files["new.css"] = "b2", "n"
	published(t, home, 5, 2, files)
	edit(t, home, 2, "a.css", "a by hand")
	require.NoError(t, os.Remove(inVersion(home, 2, "d/gone.css")))
	require.NoError(t, os.Remove(inVersion(home, 2, "dir.css")))
	require.NoError(t, os.Mkdir(inVersion(home, 2, "dir.css"), 0o755))
	e := refusedRestore(t, home, 1, false, CodeRevisionIncomplete)
	assert.Equal(t, []string{"a.css", "d/gone.css", "dir.css"}, e.Paths)

	assert.Equal(t, &Extracted{Files: 3, Bytes: 15, HTMLFiles: 1}, restored(t, home, 1, true, at(3)))
	assert.Equal(t, map[string]string{"a.css": "a by hand", "b.css": "b", "index.html": "index", "d": "/"}, snapshotFiles(t, home, 1))
	m := manifestOf(t, home, 1)
	assert.Equal(t, []ManifestEntry{
		{Path: "a.css", Size: 9, Key: keyOf("a.css", "a by hand")},
		{Path: "b.css", Size: 1, Key: keyOf("b.css", "b")},
		{Path: "d", Dir: true},
		{Path: "index.html", Size: 5, Key: keyOf("index.html", "index")},
	}, m.Entries)
	assert.False(t, m.Incomplete)
	switched(t, home, 1, at(3))
	assert.False(t, revisionOf(t, home, 2).Incomplete)
}

// A live file nobody can read is there, so accepting must not leave it out.
func TestRestoreAcceptedOfAnUnreadableFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	home := twoVersions(t)
	require.NoError(t, os.Chmod(inVersion(home, 2, "b.css"), 0))
	_, err := restore(openHome(t, home), testDomain, rid(1), false, at(3), nil)
	requireCode(t, err, CodeRevisionIncomplete)
	_, err = restore(openHome(t, home), testDomain, rid(1), true, at(3), nil)
	requireCode(t, err, CodePathConflict)
	assert.Equal(t, []string{rid(2), rid(2) + manifestSuffix}, entries(t, releasesDir(home)))
}

func TestRestoreVerifiesObjects(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, object string){
		"same size": func(t *testing.T, object string) { require.NoError(t, os.WriteFile(object, []byte("XX"), 0o644)) },
		// Reading it would take longer than the request.
		"enlarged": func(t *testing.T, object string) { require.NoError(t, os.Truncate(object, 1<<40)) },
		"removed":  func(t *testing.T, object string) { require.NoError(t, os.Remove(object)) },
		"a folder": func(t *testing.T, object string) {
			require.NoError(t, os.Remove(object))
			require.NoError(t, os.Mkdir(object, 0o755))
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := twoVersions(t)
			change(t, objectPath(home, "a.css", "a1"))
			_, err := restore(openHome(t, home), testDomain, rid(1), false, at(3), nil)
			var e *Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, CodeRevisionIncomplete, e.Code)
			assert.Equal(t, []string{"a.css"}, e.Paths)
			assert.Equal(t, 1, e.Count)

			// The live version may have the content again.
			edit(t, home, 2, "a.css", "a1")
			restored(t, home, 1, false, at(3))
			assert.Equal(t, "a1", bodyOf(t, inVersion(home, 1, "a.css")))
			assert.True(t, shared(t, home, "a.css"))
		})
	}
}

// A second name of the customer's own would stay after the switch.
func TestRestoreCopiesFilesWithOtherNames(t *testing.T) {
	home := twoVersions(t)
	mine := filepath.Join(home, "mine")
	require.NoError(t, os.Mkdir(mine, 0o755))
	require.NoError(t, os.Link(inVersion(home, 2, "b.css"), filepath.Join(mine, "b.css")))
	require.NoError(t, os.Link(objectPath(home, "a.css", "a1"), filepath.Join(mine, "a.css")))
	require.NoError(t, os.Chmod(inVersion(home, 2, "index.html"), 0o600))
	want := snapshotOfRevision(t, home, 1)
	restored(t, home, 1, false, at(3))
	assert.Equal(t, want, filesOf(t, home, 1))
	for _, name := range []string{"a.css", "b.css", "index.html"} {
		info := statOf(t, inVersion(home, 1, name))
		assert.EqualValues(t, 1, linksOf(t, inVersion(home, 1, name)), name)
		assert.Equal(t, fs.FileMode(0o644), info.Mode(), name)
		assert.True(t, at(3).Equal(info.ModTime()), name)
	}
	switched(t, home, 1, at(3))
}

// filesOf maps the files of version n to their keys.
func filesOf(t *testing.T, home string, n int) map[string]string {
	t.Helper()
	got := map[string]string{}
	for p, body := range snapshotFiles(t, home, n) {
		if body != "/" && !strings.HasPrefix(body, "-> ") {
			got[p] = keyOf(p, body)
		}
	}
	return got
}

func snapshotOfRevision(t *testing.T, home string, n int) map[string]string {
	t.Helper()
	got := map[string]string{}
	for _, e := range revisionOf(t, home, n).Entries {
		if e.Key != "" {
			got[e.Path] = e.Key
		}
	}
	return got
}

func TestRestoreFailureKeepsRevision(t *testing.T) {
	broken := errors.New("broken disk")
	for _, tc := range []struct {
		name string
		stop func(t *testing.T, home string)
		want func(t *testing.T, err error)
	}{
		{"copy", func(t *testing.T, home string) {
			onLink(t, func(*os.Root, string, string) error { return syscall.EXDEV })
			copies := 0
			copyBody = func(dst io.Writer, src io.Reader) (int64, error) {
				if copies++; copies == 2 {
					_, _ = dst.Write([]byte("h"))
					return 1, broken
				}
				return io.Copy(dst, src)
			}
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, broken) }},
		{"quota", func(t *testing.T, home string) {
			onLink(t, func(*os.Root, string, string) error { return syscall.EXDEV })
			copyBody = func(io.Writer, io.Reader) (int64, error) { return 0, syscall.EDQUOT }
		}, func(t *testing.T, err error) { requireCode(t, err, CodeQuotaExceeded) }},
		{"link", func(t *testing.T, home string) {
			onLink(t, func(*os.Root, string, string) error { return broken })
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, broken) }},
	} {
		for _, leftover := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/leftover=%t", tc.name, leftover), func(t *testing.T) {
				home := twoVersions(t)
				if leftover {
					addVersionFiles(t, home, rid(1), at(2), "spa = true\n", map[string]string{"index.html": "leftover"})
				}
				before := snapshot(t, siteDir(home))
				link := hardLink
				tc.stop(t, home)
				_, err := restore(openHome(t, home), testDomain, rid(1), false, at(3), nil)
				hardLink, copyBody = link, io.Copy
				tc.want(t, err)
				assert.Equal(t, before, snapshot(t, siteDir(home)))

				restored(t, home, 1, false, at(3))
				assert.Equal(t, snapshotOfRevision(t, home, 1), filesOf(t, home, 1))
				assert.NoFileExists(t, inVersion(home, 1, "")+".toml")
				switched(t, home, 1, at(3))
			})
		}
	}
}

// What the tenant changes between the check of the files and their links must
// not end up in the version, also when the file keeps its size and time.
func TestRestoreOfAFileThatChanges(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, name string){
		"edited, time put back": func(t *testing.T, name string) {
			made := statOf(t, name).ModTime()
			require.NoError(t, os.WriteFile(name, []byte("B"), 0o644))
			require.NoError(t, os.Chtimes(name, made, made))
		},
		"replaced": func(t *testing.T, name string) {
			require.NoError(t, os.WriteFile(name+".new", []byte("B"), 0o644))
			require.NoError(t, os.Rename(name+".new", name))
		},
		"grown":   func(t *testing.T, name string) { require.NoError(t, os.Truncate(name, 1<<40)) },
		"removed": func(t *testing.T, name string) { require.NoError(t, os.Remove(name)) },
	} {
		for _, copied := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/copied=%t", name, copied), func(t *testing.T) {
				home := twoVersions(t)
				// a.css is made first; b.css was checked by then. When it is
				// copied, the change comes while its own link is refused.
				onLink(t, func(_ *os.Root, from, _ string) error {
					switch {
					case !copied && strings.HasSuffix(from, keyOf("a.css", "a1")):
						change(t, inVersion(home, 2, "b.css"))
					case copied && strings.HasSuffix(from, "/b.css"):
						change(t, inVersion(home, 2, "b.css"))
						return syscall.EXDEV
					}
					return nil
				})
				_, err := restore(openHome(t, home), testDomain, rid(1), false, at(3), nil)
				if copied && (name == "replaced" || name == "removed") {
					// The file that was checked is still open.
					require.NoError(t, err)
					assert.Equal(t, "b", bodyOf(t, inVersion(home, 1, "b.css")))
					return
				}
				requireFailure(t, err)
				assert.Equal(t, []string{rid(2), rid(2) + manifestSuffix}, entries(t, releasesDir(home)))
			})
		}
	}
}

func TestRestoreExistingVersion(t *testing.T) {
	t.Run("live", func(t *testing.T) {
		home := twoVersions(t)
		before := snapshot(t, siteDir(home))
		assert.Equal(t, &Extracted{Files: 4, Bytes: 9, HTMLFiles: 1}, restored(t, home, 2, false, at(3)))
		assert.Equal(t, before, snapshot(t, siteDir(home)))
	})
	// A stopped settling has written its manifest already.
	t.Run("not settled", func(t *testing.T) {
		home := resumeSite(t)
		stopBefore(t, home, 5, at(3), "aside")
		require.Contains(t, revisionIDs(t, home), rid(2))
		edit(t, home, 2, "c.css", "by hand")
		before := snapshot(t, siteDir(home))
		restored(t, home, 2, false, at(3))
		assert.Equal(t, before, snapshot(t, siteDir(home)))
	})
	t.Run("candidate", func(t *testing.T) {
		home := twoVersions(t)
		candidate(t, home, 3, map[string]string{"a.css": "a3"})
		before := snapshot(t, siteDir(home))
		assert.Equal(t, &Extracted{Files: 2, Bytes: 7, HTMLFiles: 1}, restored(t, home, 3, false, at(3)))
		assert.Equal(t, before, snapshot(t, siteDir(home)))
	})
	t.Run("missing", func(t *testing.T) {
		refusedRestore(t, twoVersions(t), 7, true, CodeReleaseMissing)
		_, err := restore(openHome(t, t.TempDir()), testDomain, rid(1), false, at(1), nil)
		requireCode(t, err, CodeReleaseMissing)
	})
}

// A version restored and never switched to shares its files with the live one
// and the objects, and both may have been edited since.
func TestRestoreReplacesALeftover(t *testing.T) {
	home := twoVersions(t)
	restored(t, home, 1, false, at(3))
	copyBody = func(io.Writer, io.Reader) (int64, error) { return 0, errors.New("nothing is copied") }
	t.Cleanup(func() { copyBody = io.Copy })
	require.NoError(t, os.WriteFile(inVersion(home, 1, "stray.css"), []byte("x"), 0o644))
	restored(t, home, 1, false, at(4))
	copyBody = io.Copy
	assert.NoFileExists(t, inVersion(home, 1, "stray.css"))
	assert.Equal(t, snapshotOfRevision(t, home, 1), filesOf(t, home, 1))
	assert.True(t, shared(t, home, "b.css"))

	edit(t, home, 2, "b.css", "edited")
	require.Equal(t, "edited", bodyOf(t, inVersion(home, 1, "b.css")))
	before := snapshot(t, siteDir(home))
	_, err := restore(openHome(t, home), testDomain, rid(1), false, at(5), nil)
	requireCode(t, err, CodeRevisionIncomplete)
	assert.Equal(t, before, snapshot(t, siteDir(home)), "a refusal leaves the leftover")
	restored(t, home, 1, true, at(5))
	switched(t, home, 1, at(5))
}

// closeFolder sets the mode of a folder, and opens it again after the test.
func closeFolder(t *testing.T, name string, mode fs.FileMode) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root may use any folder")
	}
	require.NoError(t, os.Chmod(name, mode))
	t.Cleanup(func() {
		if _, err := os.Lstat(name); err == nil {
			require.NoError(t, os.Chmod(name, 0o755))
		}
	})
}

// The customer can take the right to list a folder. A leftover with one is
// replaced all the same, and the files of kept assets are copied.
func TestRestoreBesideFoldersThatCannotBeListed(t *testing.T) {
	old, assets := "releases/"+rid(1), "assets/"+rid(1)
	for closed, mode := range map[string]fs.FileMode{
		old: 0, old + "/d": 0, old + "/d/e": 0, assets: 0, assets + "/assets": 0,
		// These can be listed and not emptied.
		old + "/.": 0o555, old + "/d/.": 0o555, assets + "/assets/.": 0o555,
	} {
		t.Run(closed, func(t *testing.T) {
			home := t.TempDir()
			published(t, home, 5, 1, map[string]string{hashedJS: "js", "d/e/f.css": "f", "a.css": "a1"})
			published(t, home, 5, 2, map[string]string{"a.css": "a2"})
			want := snapshotOfRevision(t, home, 1)
			restored(t, home, 1, false, at(3))
			p := filepath.Join(siteDir(home), closed)
			closeFolder(t, p, mode)
			resp := finished(t, home, 5, at(4), Request{Op: OpRestore, ReleaseID: rid(1)})
			assert.Equal(t, mode == 0, strings.Contains(resp.Unfinished, "permission denied"), "%q", resp.Unfinished)
			assert.Equal(t, want, filesOf(t, home, 1))
			switched(t, home, 1, at(4))
		})
	}
}

func TestRestoreClearsTemporaryNames(t *testing.T) {
	home := twoVersions(t)
	for _, suffix := range []string{"", ".toml", manifestSuffix} {
		p := filepath.Join(releasesDir(home), tmpPrefix+rid(1)+suffix, "x")
		require.NoError(t, os.MkdirAll(p, 0o755))
	}
	settled(t, copyOfSite(t, home), 5, at(3)) // clears them too
	require.NoError(t, os.WriteFile(inVersion(home, 1, "")+".toml", []byte("stale"), 0o644))
	restored(t, home, 1, false, at(3))
	assert.Equal(t, []string{rid(1), rid(1) + manifestSuffix, rid(2), rid(2) + manifestSuffix}, entries(t, releasesDir(home)))
	switched(t, home, 1, at(3))
}

// writeAnyManifest writes m as it is, also when no run of ours would.
func writeAnyManifest(t *testing.T, name string, m *Manifest) {
	t.Helper()
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(name, gzipped(t, raw, gzip.BestSpeed), 0o644))
}

// A killed run leaves second names of the very files a restore takes.
// Removing them must not look like a change of these files.
func TestRestoreAfterAKill(t *testing.T) {
	for name, c := range map[string]struct {
		id    int
		build func(t *testing.T) string
	}{
		"while building": {1, func(t *testing.T) string {
			home := twoVersions(t)
			restored(t, home, 1, false, at(3))
			require.NoError(t, os.Rename(inVersion(home, 1, ""), filepath.Join(releasesDir(home), tmpPrefix+rid(1))))
			return home
		}},
		"with the leftover set aside": {1, func(t *testing.T) string {
			home := twoVersions(t)
			restored(t, home, 1, false, at(3))
			tmp := filepath.Join(releasesDir(home), tmpPrefix+rid(1))
			require.NoError(t, os.Rename(inVersion(home, 1, ""), tmp+manifestSuffix))
			require.NoError(t, os.Mkdir(tmp, 0o755))
			for _, file := range []string{"a.css", "b.css"} {
				require.NoError(t, os.Link(filepath.Join(tmp+manifestSuffix, file), filepath.Join(tmp, file)))
			}
			return home
		}},
		"settling stopped after aside": {2, func(t *testing.T) string {
			home := resumeSite(t)
			stopBefore(t, home, 5, at(3), "link")
			require.DirExists(t, filepath.Join(releasesDir(home), tmpPrefix+rid(2)))
			return home
		}},
	} {
		t.Run(name, func(t *testing.T) {
			home := c.build(t)
			want := snapshotOfRevision(t, home, c.id)
			restored(t, home, c.id, false, at(4))
			assert.Equal(t, want, filesOf(t, home, c.id))
			switched(t, home, c.id, at(4))
		})
	}
}

// The bound is on what is there, not on what the manifest claims.
func TestRestoreIsBounded(t *testing.T) {
	was := maxRestoredBytes
	t.Cleanup(func() { maxRestoredBytes = was })
	// index.html takes 5 bytes, b.css comes from an object.
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a", "b.css": "b1", "c.css": "c"})
	published(t, home, 5, 2, map[string]string{"a.css": "a", "b.css": "b2", "c.css": "c"})
	maxRestoredBytes = 9
	assert.Equal(t, &Extracted{Files: 4, Bytes: 9, HTMLFiles: 1}, restored(t, home, 1, false, at(3)))
	maxRestoredBytes = 8
	refusedRestore(t, home, 1, false, CodeLimitExceeded)

	// Accepted live files count with the size they have now, also when they
	// alone are over the limit.
	edit(t, home, 2, "a.css", strings.Repeat("a", 19))
	edit(t, home, 2, "c.css", strings.Repeat("c", 30))
	for _, limit := range []uint64{18, 20, 21, 55} {
		maxRestoredBytes = limit
		refusedRestore(t, home, 1, true, CodeLimitExceeded)
	}
	maxRestoredBytes = 56
	assert.Equal(t, &Extracted{Files: 4, Bytes: 56, HTMLFiles: 1}, restored(t, home, 1, true, at(3)))
}

// A broken object and the live file in its place are one file of the version.
func TestRestoreCountsAFileOnce(t *testing.T) {
	was := maxRestoredBytes
	t.Cleanup(func() { maxRestoredBytes = was })
	home := twoVersions(t)
	require.NoError(t, os.WriteFile(objectPath(home, "a.css", "a1"), []byte("XX"), 0o644))
	edit(t, home, 2, "a.css", "a1")
	maxRestoredBytes = 9
	assert.Equal(t, &Extracted{Files: 4, Bytes: 9, HTMLFiles: 1}, restored(t, home, 1, false, at(3)))
}

// No manifest can hold a pipe, so what is listed is not all the site had.
func TestRestoreOfASiteThatHadAPipe(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1"})
	require.NoError(t, syscall.Mkfifo(inVersion(home, 1, "pipe"), 0o644))
	published(t, home, 5, 2, map[string]string{"a.css": "a2"})
	require.True(t, revisionOf(t, home, 1).Incomplete)
	e := refusedRestore(t, home, 1, false, CodeRevisionIncomplete)
	assert.Zero(t, e.Count)
	assert.Empty(t, e.Paths)
	require.NoError(t, e.CheckPaths())
	restored(t, home, 1, true, at(3))
	assert.Equal(t, map[string]string{"a.css": "a1", "index.html": "index"}, snapshotFiles(t, home, 1))
	switched(t, home, 1, at(3))
}

// A leftover may lead to the live files through a link, which gives them no
// name of their own there.
func TestRestoreCountsNoNamesThroughLinks(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"d/b.css": "b", "a.css": "a1"})
	published(t, home, 5, 2, map[string]string{"d/b.css": "b", "a.css": "a2"})
	require.NoError(t, os.Mkdir(inVersion(home, 1, ""), 0o755))
	require.NoError(t, os.Symlink("../"+rid(2)+"/d", inVersion(home, 1, "d")))
	require.NoError(t, os.Link(inVersion(home, 2, "d/b.css"), filepath.Join(home, "mine")))
	restored(t, home, 1, false, at(3))
	switched(t, home, 1, at(3))
}

func TestRestoreRefusesACraftedManifest(t *testing.T) {
	key := keyOf("a.css", "a1")
	for name, c := range map[string]struct {
		entries []ManifestEntry
		code    Code
	}{
		"no folder":       {[]ManifestEntry{{Path: "d/a.css", Size: 2, Key: key}}, CodeReleaseMissing},
		"below a file":    {[]ManifestEntry{{Path: "a.css", Size: 2, Key: key}, {Path: "a.css/b", Dir: true}}, CodeReleaseMissing},
		"below a link":    {[]ManifestEntry{{Path: "a", Target: "."}, {Path: "a/b", Dir: true}}, CodeReleaseMissing},
		"out of the site": {[]ManifestEntry{{Path: "../a.css", Size: 2, Key: key}}, CodeReleaseMissing},
		"another size":    {[]ManifestEntry{{Path: "a.css", Size: 2 << 30, Key: key}}, CodeRevisionIncomplete},
		"another path":    {[]ManifestEntry{{Path: "other.css", Size: 2, Key: key}}, CodeRevisionIncomplete},
	} {
		t.Run(name, func(t *testing.T) {
			home := twoVersions(t)
			writeAnyManifest(t, filepath.Join(revisionsDir(home), rid(1)+manifestSuffix), &Manifest{Format: 1, ID: rid(1), Entries: c.entries})
			refusedRestore(t, home, 1, false, c.code)
		})
	}
	t.Run("junk", func(t *testing.T) {
		home := twoVersions(t)
		candidate(t, home, 1, nil)
		require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(1)+manifestSuffix), []byte("junk"), 0o644))
		refusedRestore(t, home, 1, true, CodeReleaseMissing)
		_, err := restore(openHome(t, home), testDomain, rid(1), true, at(3), nil)
		require.ErrorIs(t, err, errManifestDamaged, "for the log")
	})
}

func TestRestoreWithoutALiveVersion(t *testing.T) {
	home := twoVersions(t)
	require.NoError(t, os.RemoveAll(releasesDir(home)))
	e := refusedRestore(t, home, 1, false, CodeRevisionIncomplete)
	assert.Equal(t, []string{"b.css", "index.html"}, e.Paths)
	restored(t, home, 1, true, at(3))
	assert.Equal(t, map[string]string{"a.css": "a1", "d": "/", "d/e": "/", "d/e/gone.css": "g", "l": "-> a.css"}, snapshotFiles(t, home, 1))
}

// Without a version to replace, settling keeps the assets of the one before,
// so the restored version must not share them.
func TestRestoreAssetsWithoutALiveVersion(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{hashedJS: "js"})
	published(t, home, 5, 2, nil)
	require.NoError(t, os.RemoveAll(releasesDir(home)))
	restored(t, home, 1, true, at(3))
	switched(t, home, 1, at(3))
	assert.Equal(t, "js", bodyOf(t, filepath.Join(siteDir(home), "previous", hashedJS)))
}

// The last steps fail too, and the customer's own folder stays.
func TestRestoreFailsAtTheEnd(t *testing.T) {
	for _, leftover := range []bool{false, true} {
		home := twoVersions(t)
		if leftover {
			addVersionFiles(t, home, rid(1), at(2), "spa = true\n", map[string]string{"index.html": "leftover"})
		}
		require.NoError(t, os.MkdirAll(filepath.Join(inVersion(home, 1, "")+manifestSuffix, "mine"), 0o755))
		before := snapshot(t, siteDir(home))
		_, err := restore(openHome(t, home), testDomain, rid(1), false, at(3), nil)
		requireFailure(t, err)
		assert.NotContains(t, err.Error(), "extraction")
		assert.Equal(t, before, snapshot(t, siteDir(home)))
	}
	home := twoVersions(t)
	require.NoError(t, os.RemoveAll(releasesDir(home)))
	link := hardLink
	onLink(t, func(*os.Root, string, string) error { return syscall.EDQUOT })
	refusedRestore(t, home, 1, true, CodeQuotaExceeded)
	hardLink = link
}

func TestCheckPaths(t *testing.T) {
	many := make([]string, 21)
	for i := range many {
		many[i] = fmt.Sprintf("%02d", i)
	}
	for _, c := range []struct {
		name string
		e    Error
		ok   bool
	}{
		{"one", Error{Code: CodeRevisionIncomplete, Paths: []string{"a"}, Count: 1}, true},
		{"many", Error{Code: CodeRevisionIncomplete, Paths: many[:20], Count: MaxEntries}, true},
		{"no paths with another code", Error{Code: CodeReleaseMissing}, true},
		{"none", Error{Code: CodeRevisionIncomplete}, true},
		{"count without paths", Error{Code: CodeRevisionIncomplete, Count: 1}, false},
		{"another code", Error{Code: CodeReleaseMissing, Paths: []string{"a"}, Count: 1}, false},
		{"count with another code", Error{Code: CodeReleaseMissing, Count: 1}, false},
		{"too many", Error{Code: CodeRevisionIncomplete, Paths: many, Count: 21}, false},
		{"some left out", Error{Code: CodeRevisionIncomplete, Paths: []string{"a"}, Count: 2}, false},
		{"fewer than paths", Error{Code: CodeRevisionIncomplete, Paths: []string{"a", "b"}, Count: 1}, false},
		{"count too large", Error{Code: CodeRevisionIncomplete, Paths: many[:20], Count: MaxEntries + 1}, false},
		{"negative", Error{Code: CodeRevisionIncomplete, Count: -1}, false},
		{"not sorted", Error{Code: CodeRevisionIncomplete, Paths: []string{"b", "a"}, Count: 2}, false},
		{"twice", Error{Code: CodeRevisionIncomplete, Paths: []string{"a", "a"}, Count: 2}, false},
		{"empty", Error{Code: CodeRevisionIncomplete, Paths: []string{""}, Count: 1}, false},
		{"out of the site", Error{Code: CodeRevisionIncomplete, Paths: []string{"../a"}, Count: 1}, false},
		{"not clean", Error{Code: CodeRevisionIncomplete, Paths: []string{"a//b"}, Count: 1}, false},
		{"control character", Error{Code: CodeRevisionIncomplete, Paths: []string{"a\nb"}, Count: 1}, false},
	} {
		err := c.e.CheckPaths()
		assert.Equal(t, c.ok, err == nil, "%s: %v", c.name, err)
	}
}
