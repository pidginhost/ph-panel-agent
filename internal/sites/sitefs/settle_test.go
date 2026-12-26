package sitefs

import (
	"errors"
	"io/fs"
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

const hashedJS = "assets/app-3f9a1c2b.js"

// at is when version n of these tests is published, an hour after the one
// before.
func at(n int) time.Time { return deployTime.Add(time.Duration(n) * time.Hour) }

func withIndex(files map[string]string) []entry {
	members := []entry{file("index.html", "index")}
	for name, body := range files {
		if target, ok := strings.CutPrefix(body, "-> "); ok {
			members = append(members, symlink(name, target))
			continue
		}
		members = append(members, file(name, body))
	}
	return members
}

// deployed builds version n from files and an index.html, and switches to it.
func deployed(t *testing.T, home string, n int, files map[string]string) {
	t.Helper()
	candidate(t, home, n, files)
	_, err := Activate(openHome(t, home), testDomain, rid(n))
	require.NoError(t, err)
}

func candidate(t *testing.T, home string, n int, files map[string]string) {
	t.Helper()
	_, err := extractLinked(openHome(t, home), archiveFile(t, zipOf(t, withIndex(files)...)), testDomain, rid(n), Limits{}, nil, at(n))
	require.NoError(t, err)
}

func settled(t *testing.T, home string, keep int, now time.Time) *Settled {
	t.Helper()
	r, err := settle(openHome(t, home), testDomain, keep, now)
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Empty(t, r.Unfinished)
	return r
}

// published is deployed and settled.
func published(t *testing.T, home string, keep, n int, files map[string]string) *Settled {
	t.Helper()
	deployed(t, home, n, files)
	r := settled(t, home, keep, at(n))
	checkSite(t, home, keep)
	return r
}

// edit writes in place, as an SFTP client does, a minute after version n was
// published.
func edit(t *testing.T, home string, n int, name, body string) {
	t.Helper()
	p := inVersion(home, n, name)
	require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	require.NoError(t, os.Chtimes(p, at(n).Add(time.Minute), at(n).Add(time.Minute)))
}

func revisionOf(t *testing.T, home string, n int) *Manifest {
	t.Helper()
	s := openTestSite(t, home)
	require.NotNil(t, s.revisions)
	m, err := readManifest(s.revisions, rid(n)+manifestSuffix, rid(n))
	require.NoError(t, err)
	return m
}

func revisionIDs(t *testing.T, home string) []string {
	t.Helper()
	var ids []string
	for _, name := range entries(t, revisionsDir(home)) {
		if id, ok := strings.CutSuffix(name, manifestSuffix); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

func objectNames(t *testing.T, home string) []string {
	t.Helper()
	return entries(t, objectsDir(home))
}

func objectPath(home, name, body string) string {
	return filepath.Join(objectsDir(home), keyOf(name, body))
}

func folders(t *testing.T, dir string) []string {
	t.Helper()
	return slices.DeleteFunc(entries(t, dir), func(name string) bool {
		return !statOf(t, filepath.Join(dir, name)).IsDir()
	})
}

// checkSite asserts the two rules of a settled site: a live file shares its
// inode with nothing, and what a revision needs is there with its content or
// the revision says it is not. candidates may still share live files.
func checkSite(t *testing.T, home string, keep int, candidates ...int) {
	t.Helper()
	live := filepath.Join(siteDir(home), linkOf(t, home, "current"))
	require.NoError(t, filepath.WalkDir(live, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(live, p)
		require.NoError(t, err)
		want := uint64(1)
		for _, n := range candidates {
			if info, err := os.Lstat(inVersion(home, n, rel)); err == nil && os.SameFile(info, statOf(t, p)) {
				want++
			}
		}
		assert.Equal(t, want, linksOf(t, p), "live %s has other names", rel)
		return nil
	}))
	require.NoError(t, filepath.WalkDir(siteDir(home), func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		assert.False(t, strings.HasPrefix(d.Name(), tmpPrefix), "%s is left", p)
		return nil
	}))
	if keep == 0 {
		assert.NoDirExists(t, revisionsDir(home))
		return
	}
	ids := revisionIDs(t, home)
	assert.LessOrEqual(t, len(ids), keep)
	s := openTestSite(t, home)
	for _, id := range ids {
		m, err := readManifest(s.revisions, id+manifestSuffix, id)
		require.NoError(t, err)
		if m.Incomplete {
			continue
		}
		for _, e := range m.Entries {
			if e.Key == "" {
				continue
			}
			held := false
			for _, p := range []string{filepath.Join(objectsDir(home), e.Key), filepath.Join(live, e.Path)} {
				body, err := os.ReadFile(p)
				held = held || err == nil && keyOf(e.Path, string(body)) == e.Key
			}
			assert.True(t, held, "revision %s lost %s", id, e.Path)
		}
	}
}

// stopAt makes the n-th named point of a settling fail, counted from 0, and
// returns the names seen.
func stopAt(t *testing.T, n int) *[]string {
	t.Helper()
	seen := &[]string{}
	settleStep = func(name string) error {
		*seen = append(*seen, name)
		if len(*seen) == n+1 {
			return errStopped
		}
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
	return seen
}

var errStopped = errors.New("stopped by the test")

// stopBefore fails the settling at the first point called name.
func stopBefore(t *testing.T, home string, keep int, now time.Time, name string) {
	t.Helper()
	settleStep = func(step string) error {
		if step == name {
			return errStopped
		}
		return nil
	}
	defer func() { settleStep = func(string) error { return nil } }()
	_, err := settle(openHome(t, home), testDomain, keep, now)
	require.ErrorIs(t, err, errStopped)
}

func TestSettleKeepsOnlyWhatChanged(t *testing.T) {
	home := t.TempDir()
	first := map[string]string{"a.css": "a1", "b.css": "b1", "c.css": "c1", "l": "-> a.css"}
	published(t, home, 5, 1, first)
	r := published(t, home, 5, 2, map[string]string{"a.css": "a2", "c.css": "c1"})

	assert.Empty(t, r.Removed)
	assert.ElementsMatch(t, []string{keyOf("a.css", "a1"), keyOf("b.css", "b1")}, objectNames(t, home))
	assert.Equal(t, []string{rid(2)}, folders(t, releasesDir(home)))
	assert.Empty(t, linkOf(t, home, "previous"), "no hashed assets")
	assert.NoDirExists(t, filepath.Join(siteDir(home), "assets"))

	m := revisionOf(t, home, 1)
	assert.False(t, m.Incomplete)
	assert.True(t, at(1).Equal(m.Created), m.Created)
	assert.True(t, at(2).Equal(m.Replaced), m.Replaced)
	assert.Equal(t, []ManifestEntry{
		{Path: "a.css", Size: 2, Key: keyOf("a.css", "a1")},
		{Path: "b.css", Size: 2, Key: keyOf("b.css", "b1")},
		{Path: "c.css", Size: 2, Key: keyOf("c.css", "c1")},
		{Path: "index.html", Size: 5, Key: keyOf("index.html", "index")},
		{Path: "l", Target: "a.css"},
	}, m.Entries)

	before := snapshot(t, siteDir(home))
	settled(t, home, 5, at(2))
	assert.Equal(t, before, snapshot(t, siteDir(home)), "a repeat changes nothing")
}

func TestSettleKeepsSettings(t *testing.T) {
	home := t.TempDir()
	_, err := extractLinked(openHome(t, home), archiveFile(t, zipOf(t, file("index.html", "x"), file("pidgin.toml", "not_found = \"index.html\"\n"))), testDomain, rid(1), Limits{}, nil, at(1))
	require.NoError(t, err)
	_, err = Activate(openHome(t, home), testDomain, rid(1))
	require.NoError(t, err)
	published(t, home, 5, 2, nil)
	assert.Equal(t, "not_found = \"index.html\"\n", string(revisionOf(t, home, 1).Config))
	assert.NoFileExists(t, inVersion(home, 1, "")+".toml")
	assert.Equal(t, []string{rid(2), rid(2) + ".manifest"}, entries(t, releasesDir(home)))
}

func TestSettleOff(t *testing.T) {
	home := t.TempDir()
	published(t, home, 0, 1, map[string]string{hashedJS: "js1", "assets/both-3f9a1c2b.js": "b1", "assets/plain.js": "p", "a.css": "a1"})
	published(t, home, 0, 2, map[string]string{"assets/both-3f9a1c2b.js": "b2", "a.css": "a2"})

	assert.Equal(t, "assets/"+rid(1), linkOf(t, home, "previous"))
	assert.Equal(t, map[string]string{".": "/", rid(1): "/", rid(1) + "/assets": "/", rid(1) + "/" + hashedJS: "js1"},
		snapshot(t, filepath.Join(siteDir(home), "assets")))
	assert.Equal(t, []string{rid(2)}, folders(t, releasesDir(home)))

	published(t, home, 0, 3, map[string]string{"a.css": "a2"})
	assert.Equal(t, []string{rid(2)}, entries(t, filepath.Join(siteDir(home), "assets")))
}

func TestSettleTurnedOff(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1", hashedJS: "js"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2"})
	published(t, home, 5, 3, map[string]string{"a.css": "a3"})
	r := settled(t, home, 0, at(3))
	assert.Equal(t, []string{rid(1), rid(2)}, r.Removed, "oldest first")
	checkSite(t, home, 0)
}

func TestAssetsExpire(t *testing.T) {
	for _, c := range []struct {
		keep  int
		after time.Duration
		there bool
	}{{0, 59 * time.Minute, true}, {0, 61 * time.Minute, false}, {5, 48 * time.Hour, true}} {
		home := t.TempDir()
		published(t, home, c.keep, 1, map[string]string{hashedJS: "js"})
		published(t, home, c.keep, 2, nil)
		settled(t, home, c.keep, at(2).Add(c.after))
		checkSite(t, home, c.keep)
		if c.there {
			assert.Equal(t, "assets/"+rid(1), linkOf(t, home, "previous"))
			assert.Equal(t, "js", bodyOf(t, filepath.Join(siteDir(home), "previous", hashedJS)))
			continue
		}
		assert.Empty(t, linkOf(t, home, "previous"))
		assert.NoDirExists(t, filepath.Join(siteDir(home), "assets"))
	}
}

func TestSettleTakesInHandEdits(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1", "gone.css": "g", "same.css": "s"})
	edit(t, home, 1, "a.css", "a1 by hand")
	edit(t, home, 1, "new.css", "new")
	require.NoError(t, os.Remove(inVersion(home, 1, "gone.css")))
	published(t, home, 5, 2, map[string]string{"a.css": "a2", "gone.css": "g", "same.css": "s"})

	got := map[string]string{}
	for _, e := range revisionOf(t, home, 1).Entries {
		got[e.Path] = e.Key
	}
	assert.Equal(t, map[string]string{
		"a.css": keyOf("a.css", "a1 by hand"), "index.html": keyOf("index.html", "index"),
		"new.css": keyOf("new.css", "new"), "same.css": keyOf("same.css", "s"),
	}, got)
}

func TestEditMarksOlderRevisionIncomplete(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a", "b.css": "1"})
	published(t, home, 5, 2, map[string]string{"a.css": "a", "b.css": "2"})
	edit(t, home, 2, "a.css", "A")
	published(t, home, 5, 3, map[string]string{"a.css": "3", "b.css": "2"})
	assert.True(t, revisionOf(t, home, 1).Incomplete)
	assert.False(t, revisionOf(t, home, 2).Incomplete)
}

// An edit between the build and the settling is in both versions. The
// manifest of the new one still has the old key, which nobody holds.
func TestEditBeforeSettling(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a", "b.css": "1"})
	published(t, home, 5, 2, map[string]string{"a.css": "a", "b.css": "2"})
	deployed(t, home, 3, map[string]string{"a.css": "a", "b.css": "3"})
	edit(t, home, 3, "a.css", "A")
	settled(t, home, 5, at(3))
	checkSite(t, home, 5)
	assert.True(t, revisionOf(t, home, 1).Incomplete)
	assert.False(t, revisionOf(t, home, 2).Incomplete)
}

func TestEditAfterPublishTouchesNoObject(t *testing.T) {
	home := t.TempDir()
	files := map[string]string{"a.css": "a1", "b.css": "b", hashedJS: "js"}
	published(t, home, 5, 1, files)
	published(t, home, 5, 2, map[string]string{"a.css": "a2", "b.css": "b"})
	before := snapshot(t, objectsDir(home))
	require.Len(t, before, 3)
	for _, name := range []string{"a.css", "b.css", "index.html"} {
		edit(t, home, 2, name, "edited")
	}
	assert.Equal(t, before, snapshot(t, objectsDir(home)))
}

func TestSettleTrims(t *testing.T) {
	home := t.TempDir()
	var removed []string
	for n := 1; n <= 8; n++ {
		body := string(rune('0' + n))
		removed = append(removed, published(t, home, 5, n, map[string]string{"a.css": body}).Removed...)
	}
	assert.Equal(t, []string{rid(1), rid(2)}, removed)
	assert.Equal(t, []string{rid(3), rid(4), rid(5), rid(6), rid(7)}, revisionIDs(t, home))
	assert.Len(t, objectNames(t, home), 5)
}

func TestSettleConvertsKeptVersion(t *testing.T) {
	home := liveSite(t, map[string]string{"index.html": "i", "a.css": "a1", "same.css": "s"})
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	addVersionFiles(t, home, rid(2), deployTime, "", map[string]string{"index.html": "i", "a.css": "a2", "same.css": "s"})
	setLink(t, home, "current", "releases/"+rid(2))
	setLink(t, home, "previous", "releases/"+rid(1))

	settled(t, home, 5, at(1))
	checkSite(t, home, 5)
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
	assert.Equal(t, []string{keyOf("a.css", "a1")}, objectNames(t, home))
	assert.Equal(t, []string{rid(2), rid(2) + ".manifest"}, entries(t, releasesDir(home)))
	assert.True(t, liveTime.Equal(revisionOf(t, home, 1).Created))
}

func TestCandidateIsNeverARevision(t *testing.T) {
	for _, keep := range []int{0, 5} {
		home := t.TempDir()
		published(t, home, keep, 1, map[string]string{"a.css": "a"})
		candidate(t, home, 2, map[string]string{"a.css": "a"})
		require.NoError(t, os.WriteFile(inVersion(home, 2, "")+".toml", nil, 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), tmpPrefix+rid(3)+manifestSuffix), nil, 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), "notes.manifest"), nil, 0o644))

		settled(t, home, keep, at(2).Add(119*time.Minute))
		checkSite(t, home, keep, 2)
		assert.True(t, shared(t, home, "a.css"))
		assert.Contains(t, entries(t, releasesDir(home)), rid(2)+manifestSuffix)

		settled(t, home, keep, at(2).Add(121*time.Minute))
		checkSite(t, home, keep)
		assert.Equal(t, []string{rid(1), rid(1) + ".manifest", "notes.manifest"}, entries(t, releasesDir(home)))
		assert.Empty(t, revisionIDs(t, home))
	}
}

// goBack does by hand what a restore does: version n is built from objects
// and live files, as links, and made live.
func goBack(t *testing.T, home string, n int, now time.Time) {
	t.Helper()
	m := revisionOf(t, home, n)
	live := filepath.Join(siteDir(home), linkOf(t, home, "current"))
	for _, e := range m.Entries {
		p := inVersion(home, n, e.Path)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		if os.Link(filepath.Join(objectsDir(home), e.Key), p) != nil {
			require.NoError(t, os.Link(filepath.Join(live, e.Path), p))
		}
	}
	m.Created, m.Replaced = now, time.Time{}
	releases, err := os.OpenRoot(releasesDir(home))
	require.NoError(t, err)
	defer releases.Close() //nolint:errcheck // a handle of the test
	require.NoError(t, writeManifest(releases, rid(n)+manifestSuffix, m))
	require.NoError(t, os.Chtimes(inVersion(home, n, ""), now, now))
	_, err = Activate(openHome(t, home), testDomain, rid(n))
	require.NoError(t, err)
}

// resumeSite is a site whose version 3 replaced version 2 and is not settled:
// revision 1 is there, version 2 changed, dropped and shared files, and has
// assets of its own.
func resumeSite(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1", "b.css": "b", "assets/old-3f9a1c2b.js": "js1"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2", "b.css": "b", "c.css": "c", hashedJS: "js2"})
	deployed(t, home, 3, map[string]string{"a.css": "a3", "b.css": "b"})
	return home
}

// restoredSite went back to revision 1 and is not settled: live files share
// objects, and nothing is left for assets.
func restoredSite(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1", "b.css": "b"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2", "b.css": "b", "c.css": "c"})
	published(t, home, 5, 3, map[string]string{"a.css": "a3", "b.css": "b"})
	goBack(t, home, 1, at(4))
	return home
}

// copyOfSite copies a home with its times and with the files that share an
// inode still sharing one, which is quicker than building it again.
func copyOfSite(t *testing.T, from string) string {
	t.Helper()
	to := t.TempDir()
	made := map[node]string{}
	var dirs []string
	require.NoError(t, filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		rel, err := filepath.Rel(from, p)
		require.NoError(t, err)
		dst, info := filepath.Join(to, rel), statOf(t, p)
		switch {
		case d.IsDir():
			dirs = append(dirs, rel)
			return os.MkdirAll(dst, 0o755)
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			require.NoError(t, err)
			return os.Symlink(target, dst)
		}
		n, err := nodeOf(info)
		require.NoError(t, err)
		if first, ok := made[n]; ok {
			return os.Link(first, dst)
		}
		made[n] = dst
		require.NoError(t, os.WriteFile(dst, []byte(bodyOf(t, p)), 0o644))
		return os.Chtimes(dst, info.ModTime(), info.ModTime())
	}))
	for _, rel := range slices.Backward(dirs) {
		made := statOf(t, filepath.Join(from, rel)).ModTime()
		require.NoError(t, os.Chtimes(filepath.Join(to, rel), made, made))
	}
	return to
}

func TestSettleResumes(t *testing.T) {
	sites := map[string]func(*testing.T) string{"published": resumeSite, "restored": restoredSite}
	for name, build := range sites {
		site := build(t)
		undisturbed := map[int]map[string]string{}
		points := map[int][]string{}
		for _, keep := range []int{0, 5} {
			home := copyOfSite(t, site)
			seen := stopAt(t, -1)
			settled(t, home, keep, at(4))
			checkSite(t, home, keep)
			undisturbed[keep], points[keep] = snapshot(t, siteDir(home)), *seen
			for _, step := range settleSteps {
				assert.Contains(t, *seen, step.name)
			}
		}
		for _, first := range []int{0, 5} {
			for _, second := range []int{0, 5} {
				for i, point := range points[first] {
					t.Run(name+"/"+strings.Join([]string{point, string(rune('0' + first)), string(rune('0' + second))}, "-"), func(t *testing.T) {
						home := copyOfSite(t, site)
						served := snapshot(t, filepath.Join(siteDir(home), linkOf(t, home, "current")))
						stopAt(t, i)
						_, err := settle(openHome(t, home), testDomain, first, at(4))
						require.ErrorIs(t, err, errStopped)
						assert.Equal(t, served, snapshot(t, filepath.Join(siteDir(home), linkOf(t, home, "current"))))
						settleStep = func(string) error { return nil }
						if name == "published" && i <= slices.Index(points[first], "aside") {
							// Pages opened before the switch still load.
							assert.Equal(t, "js2", readable(filepath.Join(siteDir(home), "previous", hashedJS)))
						}

						settled(t, home, second, at(4))
						checkSite(t, home, second)
						want := undisturbed[second]
						// Once the old version is set aside with keep 0, no
						// revision can be made of it any more.
						if first == 0 && second == 5 && slices.Index(points[0], point) > slices.Index(points[0], "aside") {
							assert.NotContains(t, revisionIDs(t, home), strings.TrimPrefix(linkOf(t, home, "previous"), "assets/"))
							assert.Equal(t, served, snapshot(t, filepath.Join(siteDir(home), linkOf(t, home, "current"))))
							return
						}
						assert.Equal(t, want, snapshot(t, siteDir(home)))
					})
				}
			}
		}
	}
}

// readable is the content of a file, or why there is none.
func readable(name string) string {
	body, err := os.ReadFile(name)
	if err != nil {
		return err.Error()
	}
	return string(body)
}

// Until it is set aside, the version replaced is listed and may be made live
// again. It must still be whole, whatever a stopped settling did before.
func TestSettleStoppedThenBack(t *testing.T) {
	site := resumeSite(t)
	want := snapshot(t, inVersion(site, 2, ""))
	for _, keep := range []int{0, 5} {
		seen := stopAt(t, -1)
		settled(t, copyOfSite(t, site), keep, at(4))
		points := *seen
		for i, point := range points {
			t.Run(point+"-"+string(rune('0'+keep)), func(t *testing.T) {
				home := copyOfSite(t, site)
				stopAt(t, i)
				_, err := settle(openHome(t, home), testDomain, keep, at(4))
				require.ErrorIs(t, err, errStopped)
				settleStep = func(string) error { return nil }

				_, err = Activate(openHome(t, home), testDomain, rid(2))
				back := i <= slices.Index(points, "aside")
				if back {
					require.NoError(t, err)
				} else {
					requireCode(t, err, CodeReleaseMissing)
				}
				settled(t, home, keep, at(5))
				checkSite(t, home, keep)
				if !back {
					return
				}
				assert.Equal(t, want, snapshot(t, inVersion(home, 2, "")))
				if keep > 0 {
					assert.Equal(t, []string{rid(1), rid(3)}, revisionIDs(t, home))
					assert.False(t, revisionOf(t, home, 1).Incomplete)
					assert.False(t, revisionOf(t, home, 3).Incomplete)
				}
			})
		}
	}
}

// The customer removes what a stopped run stored. The repeat makes it again
// from the version replaced, and does not call the rest of it complete.
func TestSettleStoredFilesDeletedByHand(t *testing.T) {
	for _, name := range []string{"revisions", "revisions/" + rid(2) + manifestSuffix} {
		home := resumeSite(t)
		want := map[string]string{}
		for p, body := range snapshot(t, inVersion(home, 2, "")) {
			if body != "/" {
				want[p] = keyOf(p, body)
			}
		}
		stopBefore(t, home, 5, at(3), "assets")
		require.NoError(t, os.RemoveAll(filepath.Join(siteDir(home), name)))
		settled(t, home, 5, at(3))
		checkSite(t, home, 5)
		m := revisionOf(t, home, 2)
		assert.False(t, m.Incomplete)
		got := map[string]string{}
		for _, e := range m.Entries {
			if !e.Dir {
				got[e.Path] = e.Key
			}
		}
		assert.Equal(t, want, got, name)
	}
}

// A kept asset is a second name of its object, so an edit under previous/
// changes the object too. The next version that has the file repairs it.
func TestSettleRepairsAnEditedObject(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{hashedJS: "js", "a.css": "a"})
	published(t, home, 5, 2, nil)
	good := statOf(t, objectPath(home, "a.css", "a"))
	require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), "previous", hashedJS), []byte("XX"), 0o644))
	require.Equal(t, "XX", bodyOf(t, objectPath(home, hashedJS, "js")))
	published(t, home, 5, 3, map[string]string{hashedJS: "js", "a.css": "a"})
	published(t, home, 5, 4, nil)
	assert.Equal(t, "js", bodyOf(t, objectPath(home, hashedJS, "js")))
	assert.Equal(t, "js", bodyOf(t, filepath.Join(siteDir(home), "previous", hashedJS)))
	assert.True(t, os.SameFile(good, statOf(t, objectPath(home, "a.css", "a"))), "a good object stays")
	for _, n := range []int{1, 3} {
		assert.False(t, revisionOf(t, home, n).Incomplete, n)
	}
}

// Version 1 went back live and its settling fails from the first step on, so
// the manifest of its earlier life is still there when it is replaced again.
func TestSettleReplacesAStaleManifest(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2"})
	goBack(t, home, 1, at(3))
	stopBefore(t, home, 5, at(3), "begin")
	// Editors that write a new file and rename it leave the object alone.
	require.NoError(t, os.Remove(inVersion(home, 1, "a.css")))
	edit(t, home, 1, "a.css", "by hand")
	require.NoError(t, os.Chtimes(inVersion(home, 1, "a.css"), at(3).Add(time.Minute), at(3).Add(time.Minute)))
	deployed(t, home, 4, map[string]string{"a.css": "a4"})
	stopBefore(t, home, 5, at(4), "begin")
	settled(t, home, 5, at(4))
	checkSite(t, home, 5)
	m := revisionOf(t, home, 1)
	assert.Equal(t, keyOf("a.css", "by hand"), m.Entries[0].Key)
	assert.True(t, at(3).Equal(m.Created), m.Created)
	assert.True(t, at(4).Equal(m.Replaced), m.Replaced)
	assert.False(t, m.Incomplete)
}

// The objects a stopped run made are second names of the files of the version
// replaced, so an edit there changes both and the first manifest is wrong.
func TestSettleSeesAnEditBeforeItsRepeat(t *testing.T) {
	home := resumeSite(t)
	stopBefore(t, home, 5, at(3), "assets")
	require.True(t, os.SameFile(statOf(t, objectPath(home, "a.css", "a2")), statOf(t, inVersion(home, 2, "a.css"))))
	edit(t, home, 2, "a.css", "A2")
	settled(t, home, 5, at(3))
	checkSite(t, home, 5)
	assert.Equal(t, keyOf("a.css", "A2"), revisionOf(t, home, 2).Entries[0].Key)
	assert.Equal(t, "A2", bodyOf(t, objectPath(home, "a.css", "A2")))
	assert.NoFileExists(t, objectPath(home, "a.css", "a2"))
	assert.False(t, revisionOf(t, home, 2).Incomplete)
}

// Case A: nothing but previous says which folder was replaced, and without
// assets that link goes. Settling must have set the folder aside by then.
func TestSettleStoppedAfterLink(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a"})
	deployed(t, home, 2, map[string]string{"a.css": "a"})
	stopBefore(t, home, 5, at(2), "old")
	assert.Empty(t, linkOf(t, home, "previous"))
	settled(t, home, 5, at(2))
	checkSite(t, home, 5)
	assert.Equal(t, []string{rid(2)}, folders(t, releasesDir(home)))
}

// Case A again: a version built anew to go back to is not the one replaced,
// though previous still leads to its assets.
func TestSettleLeavesAVersionBuiltAgain(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{hashedJS: "js"})
	published(t, home, 5, 2, nil)
	addVersionFiles(t, home, rid(1), at(2), "", map[string]string{"index.html": "index"})
	settled(t, home, 5, at(2))
	assert.DirExists(t, inVersion(home, 1, ""))
	assert.Equal(t, "assets/"+rid(1), linkOf(t, home, "previous"))
}

// Case B: revisions are turned on between a stopped run and its repeat. The
// first run must not have taken files out of the old folder.
func TestSettleTurnedOnMeanwhile(t *testing.T) {
	home := t.TempDir()
	published(t, home, 0, 1, map[string]string{hashedJS: "js", "a.css": "a"})
	deployed(t, home, 2, nil)
	stopBefore(t, home, 0, at(2), "aside")
	settled(t, home, 5, at(2))
	checkSite(t, home, 5)
	var paths []string
	for _, e := range revisionOf(t, home, 1).Entries {
		paths = append(paths, e.Path)
	}
	assert.Equal(t, []string{"a.css", "assets", hashedJS, "index.html"}, paths)
	assert.False(t, revisionOf(t, home, 1).Incomplete)
}

// Case C: version 1 is live again and its settling fails for good. The next
// publish must not take its first manifest for the current one.
func TestSettleDropsTheManifestOfTheLiveVersion(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2"})
	goBack(t, home, 1, at(3))
	stopBefore(t, home, 5, at(3), "history")
	// Editors that write a new file and rename it leave the object alone.
	require.NoError(t, os.Remove(inVersion(home, 1, "a.css")))
	edit(t, home, 1, "a.css", "by hand")
	require.NoError(t, os.Chtimes(inVersion(home, 1, "a.css"), at(3).Add(time.Minute), at(3).Add(time.Minute)))
	deployed(t, home, 4, map[string]string{"a.css": "a4"})
	settled(t, home, 5, at(4))
	checkSite(t, home, 5)
	assert.Equal(t, keyOf("a.css", "by hand"), revisionOf(t, home, 1).Entries[0].Key)
	assert.Equal(t, "by hand", bodyOf(t, objectPath(home, "a.css", "by hand")))
}

// A settling that never finished does not stop the next publish. The version
// it was about is then a candidate, and what only it held is missing.
func TestSettleAfterAnUnsettledVersion(t *testing.T) {
	for _, c := range []struct {
		third string
		lost  bool
	}{{"b", false}, {"B", true}} {
		home := t.TempDir()
		published(t, home, 5, 1, map[string]string{"a.css": "a1", "b.css": "b"})
		published(t, home, 5, 2, map[string]string{"a.css": "a2", "b.css": "b"})
		deployed(t, home, 3, map[string]string{"a.css": "a3", "b.css": c.third})
		stopBefore(t, home, 5, at(3), "manifest")
		fourth := map[string]string{"a.css": "a4", "b.css": c.third}
		deployed(t, home, 4, fourth)
		served := snapshot(t, inVersion(home, 4, ""))
		settled(t, home, 5, at(4))

		checkSite(t, home, 5)
		assert.Equal(t, served, snapshot(t, inVersion(home, 4, "")))
		assert.Equal(t, []string{rid(1), rid(3)}, revisionIDs(t, home), "version 2 was not kept")
		assert.Equal(t, c.lost, revisionOf(t, home, 1).Incomplete, c.third)
		assert.False(t, revisionOf(t, home, 3).Incomplete)

		settled(t, home, 5, at(6))
		assert.Equal(t, []string{rid(4)}, folders(t, releasesDir(home)))
	}
}

func TestSettleOldVersionDeletedByHand(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1", "b.css": "b1"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2"})
	deployed(t, home, 3, map[string]string{"a.css": "a3"})
	require.NoError(t, os.RemoveAll(inVersion(home, 2, "")))
	objects := objectNames(t, home)
	settled(t, home, 5, at(3))
	checkSite(t, home, 5)
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home), "no revision is made up")
	assert.Equal(t, objects, objectNames(t, home))
	assert.False(t, revisionOf(t, home, 1).Incomplete)
	assert.Empty(t, linkOf(t, home, "previous"))

	// The same with its manifest already written and nothing moved yet.
	deployed(t, home, 4, map[string]string{"a.css": "a4"})
	stopBefore(t, home, 5, at(4), "promote")
	require.NoError(t, os.RemoveAll(inVersion(home, 3, "")))
	settled(t, home, 5, at(4))
	checkSite(t, home, 5)
	assert.Equal(t, []string{rid(1), rid(3)}, revisionIDs(t, home))
	assert.True(t, revisionOf(t, home, 3).Incomplete)
	assert.False(t, revisionOf(t, home, 1).Incomplete)
}

func TestSettleWithoutALiveVersion(t *testing.T) {
	home := resumeSite(t)
	require.NoError(t, os.RemoveAll(inVersion(home, 3, "")))
	before := snapshot(t, siteDir(home))
	settled(t, home, 0, at(9))
	assert.Equal(t, before, snapshot(t, siteDir(home)))

	empty := t.TempDir()
	settled(t, empty, 5, at(1))
	assert.Empty(t, entries(t, empty))
}

// The live file has the key by its manifest, but was replaced since, with the
// same size and time. The old copy is the last one.
func TestSettleDoesNotTrustTheLiveManifest(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "good"})
	deployed(t, home, 2, map[string]string{"a.css": "good"})
	p := inVersion(home, 2, "a.css")
	require.NoError(t, os.Remove(p))
	require.NoError(t, os.WriteFile(p, []byte("evil"), 0o644))
	require.NoError(t, os.Chtimes(p, at(1), at(1)))
	settled(t, home, 5, at(2))
	checkSite(t, home, 5)
	assert.Equal(t, "good", bodyOf(t, objectPath(home, "a.css", "good")))
}

// The customer gave a live file a second name in the version replaced.
func TestSettleCopiesALiveFileOfAnotherName(t *testing.T) {
	for _, keep := range []int{0, 5} {
		home := t.TempDir()
		published(t, home, keep, 1, map[string]string{"a.css": "a"})
		deployed(t, home, 2, map[string]string{"a.css": "a"})
		require.NoError(t, os.MkdirAll(inVersion(home, 1, "assets"), 0o755))
		require.NoError(t, os.Link(inVersion(home, 1, "a.css"), inVersion(home, 1, hashedJS)))
		settled(t, home, keep, at(2))
		checkSite(t, home, keep)
		assert.Equal(t, "a", bodyOf(t, filepath.Join(siteDir(home), "previous", hashedJS)))
	}
}

func TestSettleReplacesABrokenObject(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1", "b.css": "b1"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2", "b.css": "b2"})
	require.NoError(t, os.WriteFile(objectPath(home, "a.css", "a2"), []byte("short of it"), 0o644))
	require.NoError(t, os.Mkdir(objectPath(home, "b.css", "b2"), 0o755))
	published(t, home, 5, 3, map[string]string{"a.css": "a3", "b.css": "b3"})
	assert.Equal(t, "a2", bodyOf(t, objectPath(home, "a.css", "a2")))
	assert.Equal(t, "b2", bodyOf(t, objectPath(home, "b.css", "b2")))
}

// Reading an object the customer enlarged would take longer than the request.
func TestSettleReplacesAnEnlargedObjectUnread(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{"a.css": "a1"})
	published(t, home, 5, 2, map[string]string{"a.css": "a2"})
	published(t, home, 5, 3, map[string]string{"a.css": "a1"})
	object := objectPath(home, "a.css", "a1")
	require.NoError(t, os.WriteFile(object, []byte("a1"), 0o644))
	require.NoError(t, os.Truncate(object, 1<<40)) // a hole
	deployed(t, home, 4, map[string]string{"a.css": "a4"})
	root := openHome(t, home)
	done := make(chan error, 1)
	go func() {
		_, err := settle(root, testDomain, 5, at(4))
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("the object is being read")
	}
	checkSite(t, home, 5)
	assert.Equal(t, "a1", bodyOf(t, object))
}

// The version replaced is whole until it is set aside, so a manifest the
// customer damaged is written again from it.
func TestSettleDamagedManifest(t *testing.T) {
	home := resumeSite(t)
	stopBefore(t, home, 5, at(3), "assets")
	require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(2)+manifestSuffix), []byte("junk"), 0o644))
	settled(t, home, 5, at(3))
	checkSite(t, home, 5)
	assert.False(t, revisionOf(t, home, 2).Incomplete)
	assert.Equal(t, "a2", bodyOf(t, objectPath(home, "a.css", "a2")))
	assert.Equal(t, "js2", bodyOf(t, objectPath(home, hashedJS, "js2")))
}

func TestSettleRefusesForeignFolders(t *testing.T) {
	for _, name := range []string{"revisions", "assets", ".history"} {
		home := resumeSite(t)
		p := filepath.Join(siteDir(home), name)
		require.NoError(t, os.RemoveAll(p))
		require.NoError(t, os.Symlink("/", p))
		_, err := settle(openHome(t, home), testDomain, 5, at(3))
		requireCode(t, err, CodePathConflict)
		assert.Equal(t, "/", linkOf(t, home, name))
		assert.Equal(t, "a3", bodyOf(t, inVersion(home, 3, "a.css")))
		assert.DirExists(t, inVersion(home, 2, ""))
	}
}

func TestSettleReportsWhatItRemoved(t *testing.T) {
	home := t.TempDir()
	for n := 1; n <= 3; n++ {
		published(t, home, 5, n, nil)
	}
	settleStep = func(name string) error {
		if name == "expire" {
			return errStopped
		}
		return nil
	}
	defer func() { settleStep = func(string) error { return nil } }()
	r, err := settle(openHome(t, home), testDomain, 1, at(3))
	require.ErrorIs(t, err, errStopped)
	assert.Equal(t, []string{rid(1)}, r.Removed)
	assert.Contains(t, r.Unfinished, errStopped.Error())

	_, err = settle(openHome(t, home), testDomain, -1, at(3))
	requireFailure(t, err)
}

func TestUndoRestoresAssetsLink(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{hashedJS: "js"})
	published(t, home, 5, 2, nil)
	candidate(t, home, 3, nil)
	before, err := Activate(openHome(t, home), testDomain, rid(3))
	require.NoError(t, err)
	assert.Equal(t, Links{Current: rid(2), PreviousAssets: rid(1)}, before)
	assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "previous"))

	require.NoError(t, SetLinks(openHome(t, home), testDomain, before))
	assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "current"))
	assert.Equal(t, "assets/"+rid(1), linkOf(t, home, "previous"))

	// Assets that are gone do not stop an undo.
	_, err = Activate(openHome(t, home), testDomain, rid(3))
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(filepath.Join(siteDir(home), "assets")))
	require.NoError(t, SetLinks(openHome(t, home), testDomain, before))
	assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "current"))
	assert.Empty(t, linkOf(t, home, "previous"))

	for _, l := range []Links{{PreviousAssets: "../x"}, {Previous: rid(2), PreviousAssets: rid(1)}} {
		requireFailure(t, SetLinks(openHome(t, home), testDomain, l))
	}
}

// Previous leading to assets is not a previous version.
func TestAssetsLinkIsNoVersion(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{hashedJS: "js"})
	published(t, home, 5, 2, nil)
	addVersion(t, home, rid(1), at(2), "")
	list, err := List(openHome(t, home), testDomain)
	require.NoError(t, err)
	require.Len(t, list, 2)
	for _, r := range list {
		assert.False(t, r.Previous, r.ID)
	}
	require.NoError(t, SetLinks(openHome(t, home), testDomain, Links{Current: rid(2)}))
	assert.Empty(t, linkOf(t, home, "previous"))

	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	setLink(t, home, "current", "assets/"+rid(1))
	_, err = List(openHome(t, home), testDomain)
	requireCode(t, err, CodePathConflict)
}

func TestWasLive(t *testing.T) {
	home := t.TempDir()
	published(t, home, 0, 1, nil)
	deployed(t, home, 2, nil)
	settled(t, home, 0, at(2))
	s := openTestSite(t, home)
	for _, c := range []struct {
		n    int
		want bool
	}{{1, true}, {2, false}} {
		was, err := s.wasLive(rid(c.n))
		require.NoError(t, err)
		assert.Equal(t, c.want, was, c.n)
	}
	for n := 2; n <= 51; n++ {
		require.NoError(t, s.remember(rid(n)))
	}
	require.NoError(t, s.remember(rid(51)))
	for n := 1; n <= 52; n++ {
		was, err := s.wasLive(rid(n))
		require.NoError(t, err)
		assert.Equal(t, n > 1 && n < 52, was, n)
	}
}

// Linux refuses links to files the worker may not write.
func TestSettleWithoutLinks(t *testing.T) {
	home := t.TempDir()
	published(t, home, 5, 1, map[string]string{hashedJS: "js"})
	deployed(t, home, 2, nil)
	onLink(t, func(*os.Root, string, string) error { return syscall.EPERM })
	stopBefore(t, home, 5, at(2), "aside")
	assert.EqualValues(t, 1, linksOf(t, objectPath(home, hashedJS, "js")), "a copy")
	assert.Equal(t, "js", readable(inVersion(home, 1, hashedJS)))
	settled(t, home, 5, at(2))
	checkSite(t, home, 5)
	assert.Equal(t, "js", bodyOf(t, filepath.Join(siteDir(home), "previous", hashedJS)))
	assert.EqualValues(t, 1, linksOf(t, objectPath(home, hashedJS, "js")))
}
