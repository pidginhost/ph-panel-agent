package sitefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rid returns the n-th release id of a test; ids sort as their numbers do.
func rid(n int) string { return fmt.Sprintf("%08x-0000-4000-8000-00000000abcd", n) }

func siteDir(home string) string { return filepath.Join(home, "sites", testDomain) }

func openHome(t *testing.T, home string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(home)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	return root
}

// addVersion writes a version as an extraction leaves it: index.html holds
// the id, a settings file when config is not empty, and the folder carries
// the time it was made.
func addVersion(t *testing.T, home, id string, made time.Time, config string) {
	t.Helper()
	addVersionFiles(t, home, id, made, config, map[string]string{"index.html": id})
}

// addVersionFiles is addVersion with the files given: a body, or "-> target"
// for a link.
func addVersionFiles(t *testing.T, home, id string, made time.Time, config string, files map[string]string) {
	t.Helper()
	dir := filepath.Join(releasesDir(home), id)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	for name, body := range files {
		p := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		if target, ok := strings.CutPrefix(body, "-> "); ok {
			require.NoError(t, os.Symlink(target, p))
			continue
		}
		require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	}
	if config != "" {
		require.NoError(t, os.WriteFile(dir+".toml", []byte(config), 0o644))
	}
	require.NoError(t, os.Chtimes(dir, made, made))
}

// linkOf returns the text of a link of the site, "" when there is none.
func linkOf(t *testing.T, home, name string) string {
	t.Helper()
	target, err := os.Readlink(filepath.Join(siteDir(home), name))
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	require.NoError(t, err)
	return target
}

func setLink(t *testing.T, home, name, target string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
	require.NoError(t, os.Symlink(target, filepath.Join(siteDir(home), name)))
}

// snapshot describes everything below dir without following links: a file
// by its content, a folder by "/", a link by "-> target".
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	got := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		require.NoError(t, err)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			require.NoError(t, err)
			got[rel] = "-> " + target
		case d.IsDir():
			got[rel] = "/"
		default:
			body, err := os.ReadFile(p)
			require.NoError(t, err)
			got[rel] = string(body)
		}
		return nil
	})
	require.NoError(t, err)
	return got
}

func requireCode(t *testing.T, err error, code Code) {
	t.Helper()
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, code, e.Code, e.Message)
	assert.NotEmpty(t, e.Message)
}

func requireFailure(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	var e *Error
	assert.False(t, errors.As(err, &e), "a bad request is not the customer's mistake: %v", err)
}

func TestActivate(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	a, b := rid(1), rid(2)
	addVersion(t, home, a, deployTime, "")
	addVersion(t, home, b, deployTime.Add(time.Hour), "")

	before, err := Activate(root, testDomain, a)
	require.NoError(t, err)
	assert.Equal(t, Links{}, before)
	assert.Equal(t, "releases/"+a, linkOf(t, home, "current"), "a relative link, so nginx sees one owner")
	assert.Empty(t, linkOf(t, home, "previous"))

	before, err = Activate(root, testDomain, b)
	require.NoError(t, err)
	assert.Equal(t, Links{Current: a}, before)
	assert.Equal(t, "releases/"+b, linkOf(t, home, "current"))
	assert.Equal(t, "releases/"+a, linkOf(t, home, "previous"))

	// The live version again: neither link is touched.
	current, err := os.Lstat(filepath.Join(siteDir(home), "current"))
	require.NoError(t, err)
	previous, err := os.Lstat(filepath.Join(siteDir(home), "previous"))
	require.NoError(t, err)
	before, err = Activate(root, testDomain, b)
	require.NoError(t, err)
	assert.Equal(t, Links{Current: b, Previous: a}, before)
	for name, old := range map[string]fs.FileInfo{"current": current, "previous": previous} {
		now, err := os.Lstat(filepath.Join(siteDir(home), name))
		require.NoError(t, err)
		assert.True(t, os.SameFile(old, now), "%s was replaced", name)
	}

	// Going back swaps the two.
	before, err = Activate(root, testDomain, a)
	require.NoError(t, err)
	assert.Equal(t, Links{Current: b, Previous: a}, before)
	assert.Equal(t, "releases/"+a, linkOf(t, home, "current"))
	assert.Equal(t, "releases/"+b, linkOf(t, home, "previous"))
	body, err := os.ReadFile(filepath.Join(siteDir(home), "current", "index.html"))
	require.NoError(t, err)
	assert.Equal(t, a, string(body))
	assert.ElementsMatch(t, []string{"current", "previous", "releases"}, entries(t, siteDir(home)), "no temporary link is left")
}

func TestActivateMissingVersion(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)

	_, err := Activate(root, testDomain, rid(1))
	requireCode(t, err, CodeReleaseMissing)
	assert.Empty(t, entries(t, home), "nothing is created for a site that has no version")

	addVersion(t, home, rid(1), deployTime, "")
	_, err = Activate(root, testDomain, rid(1))
	require.NoError(t, err)
	before := snapshot(t, home)
	_, err = Activate(root, testDomain, rid(2))
	requireCode(t, err, CodeReleaseMissing)
	assert.Equal(t, before, snapshot(t, home))

	for _, tc := range []struct{ domain, id string }{{"../x", rid(1)}, {testDomain, "../x"}, {testDomain, strings.ToUpper(rid(10))}, {testDomain, ""}} {
		_, err := Activate(root, tc.domain, tc.id)
		requireFailure(t, err)
	}
	assert.Equal(t, before, snapshot(t, home))
}

// nginx reads the site through current while versions switch: every read
// must find a whole version.
func TestActivateNeverLeavesTheSiteWithoutCurrent(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	a, b := rid(1), rid(2)
	addVersion(t, home, a, deployTime, "")
	addVersion(t, home, b, deployTime, "")
	_, err := Activate(root, testDomain, a)
	require.NoError(t, err)

	stop := make(chan struct{})
	done := make(chan struct{})
	var reads, failures atomic.Int64
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			body, err := os.ReadFile(filepath.Join(siteDir(home), "current", "index.html"))
			reads.Add(1)
			if err != nil || string(body) != a && string(body) != b {
				failures.Add(1)
			}
		}
	}()
	for i := range 200 {
		id := a
		if i%2 == 0 {
			id = b
		}
		_, err := Activate(root, testDomain, id)
		require.NoError(t, err)
	}
	close(stop)
	<-done
	assert.Positive(t, reads.Load())
	assert.Zero(t, failures.Load(), "reads that found no version during %d", reads.Load())
}

func TestSetLinksRestores(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	a, b, c := rid(1), rid(2), rid(3)
	for _, id := range []string{a, b, c} {
		addVersion(t, home, id, deployTime, "")
	}

	// The first activation is undone by removing what it made.
	before, err := Activate(root, testDomain, a)
	require.NoError(t, err)
	require.NoError(t, SetLinks(root, testDomain, before))
	assert.Empty(t, linkOf(t, home, "current"))
	assert.Empty(t, linkOf(t, home, "previous"))

	// previous did not exist before: it goes again.
	_, err = Activate(root, testDomain, a)
	require.NoError(t, err)
	before, err = Activate(root, testDomain, b)
	require.NoError(t, err)
	require.NoError(t, SetLinks(root, testDomain, before))
	assert.Equal(t, "releases/"+a, linkOf(t, home, "current"))
	assert.Empty(t, linkOf(t, home, "previous"))

	// Both existed: both come back.
	_, err = Activate(root, testDomain, b)
	require.NoError(t, err)
	before, err = Activate(root, testDomain, c)
	require.NoError(t, err)
	assert.Equal(t, Links{Current: b, Previous: a}, before)
	require.NoError(t, SetLinks(root, testDomain, before))
	assert.Equal(t, "releases/"+b, linkOf(t, home, "current"))
	assert.Equal(t, "releases/"+a, linkOf(t, home, "previous"))

	state := snapshot(t, home)
	err = SetLinks(root, testDomain, Links{Current: c, Previous: rid(9)})
	requireCode(t, err, CodeReleaseMissing)
	assert.Equal(t, state, snapshot(t, home), "a missing version changes nothing")
	requireFailure(t, SetLinks(root, testDomain, Links{Current: "../../x"}))
	requireFailure(t, SetLinks(root, "../x", Links{Current: a}))
	assert.Equal(t, state, snapshot(t, home))
}

// A worker killed between the two links leaves previous moved and current
// as it was, with a temporary link beside them. The site stays up; a retry
// or SetLinks repairs it.
func TestActivateAfterAnInterruptedSwitch(t *testing.T) {
	interrupted := func(t *testing.T) (string, *os.Root) {
		home := t.TempDir()
		for i := 1; i <= 3; i++ {
			addVersion(t, home, rid(i), deployTime.Add(time.Duration(i)*time.Hour), "")
		}
		setLink(t, home, "current", "releases/"+rid(2))
		setLink(t, home, "previous", "releases/"+rid(2))
		setLink(t, home, ".tmp-current", "releases/"+rid(3))
		return home, openHome(t, home)
	}

	t.Run("live version still served", func(t *testing.T) {
		home, root := interrupted(t)
		r, err := Inspect(root, testDomain, "")
		require.NoError(t, err)
		require.NotNil(t, r)
		assert.Equal(t, rid(2), r.ID)
		assert.True(t, r.Live)
		assert.True(t, r.Previous)
		assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "current"))
	})
	t.Run("retry", func(t *testing.T) {
		home, root := interrupted(t)
		before, err := Activate(root, testDomain, rid(3))
		require.NoError(t, err)
		assert.Equal(t, Links{Current: rid(2), Previous: rid(2)}, before)
		assert.Equal(t, "releases/"+rid(3), linkOf(t, home, "current"))
		assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "previous"))
		assert.ElementsMatch(t, []string{"current", "previous", "releases"}, entries(t, siteDir(home)))
	})
	t.Run("undo", func(t *testing.T) {
		home, root := interrupted(t)
		require.NoError(t, SetLinks(root, testDomain, Links{Current: rid(2), Previous: rid(1)}))
		assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "current"))
		assert.Equal(t, "releases/"+rid(1), linkOf(t, home, "previous"))
		assert.ElementsMatch(t, []string{"current", "previous", "releases"}, entries(t, siteDir(home)))
	})
}

func TestInspect(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	r, err := Inspect(root, testDomain, "")
	require.NoError(t, err)
	assert.Nil(t, r, "no site, no live version")
	assert.Empty(t, entries(t, home))

	a, b := rid(1), rid(2)
	config := "spa = false\n# a comment\n"
	addVersionFiles(t, home, a, deployTime, config, map[string]string{
		"index.html":    "<h1>home</h1>",
		"about.htm":     "about",
		"blog/x.HTML":   "x",
		"assets/app.js": "js",
		"latest.html":   "-> index.html",
	})
	addVersion(t, home, b, deployTime.Add(time.Hour), "")

	r, err = Inspect(root, testDomain, "")
	require.NoError(t, err)
	assert.Nil(t, r, "versions, but none live")

	r, err = Inspect(root, testDomain, a)
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Equal(t, a, r.ID)
	assert.True(t, r.CreatedAt.Equal(deployTime), "created %v", r.CreatedAt)
	assert.Equal(t, 4, r.Files, "links are not files")
	assert.Equal(t, uint64(len("<h1>home</h1>")+len("about")+len("x")+len("js")), r.Bytes)
	assert.Equal(t, config, string(r.Config))
	assert.Equal(t, 2, r.HTMLFiles, "the count stops at 2")
	assert.False(t, r.Live)
	assert.False(t, r.Previous)

	_, err = Activate(root, testDomain, a)
	require.NoError(t, err)
	_, err = Activate(root, testDomain, b)
	require.NoError(t, err)
	r, err = Inspect(root, testDomain, "")
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Equal(t, b, r.ID)
	assert.Nil(t, r.Config, "a version without a settings file")
	assert.Equal(t, 1, r.HTMLFiles)
	assert.True(t, r.Live)
	assert.False(t, r.Previous)
	r, err = Inspect(root, testDomain, a)
	require.NoError(t, err)
	assert.True(t, r.Previous)

	_, err = Inspect(root, testDomain, rid(3))
	requireCode(t, err, CodeReleaseMissing)
	_, err = Inspect(root, testDomain, "x")
	requireFailure(t, err)

	// A version the tenant removed: current leads nowhere.
	require.NoError(t, os.RemoveAll(filepath.Join(releasesDir(home), b)))
	r, err = Inspect(root, testDomain, "")
	require.NoError(t, err)
	assert.Nil(t, r)
}

func TestInspectSettingsFile(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	a := rid(1)

	// A settings file over the limit reaches the parser with one byte more
	// than allowed, so the customer is told.
	addVersion(t, home, a, deployTime, strings.Repeat("#", 100<<10))
	r, err := Inspect(root, testDomain, a)
	require.NoError(t, err)
	assert.Len(t, r.Config, maxSettingsBytes+1)

	settings := filepath.Join(releasesDir(home), a+".toml")
	require.NoError(t, os.Remove(settings))
	require.NoError(t, syscall.Mkfifo(settings, 0o644))
	_, err = Inspect(root, testDomain, a)
	requireCode(t, err, CodePathConflict)

	require.NoError(t, os.Remove(settings))
	require.NoError(t, os.Symlink("/etc/passwd", settings))
	_, err = Inspect(root, testDomain, a)
	requireCode(t, err, CodePathConflict)
}

// A version the tenant filled by hand is counted only up to the entry limit
// of an archive, here and where an extraction finds the version in place.
func TestCountStopsAtTheEntryLimit(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	root := openHome(t, home)
	dir := filepath.Join(releasesDir(home), testRelease)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("home"), 0o644))
	for i := range MaxEntries + 10 {
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("p%05d.html", i)), []byte("x"), 0o644))
	}

	r, err := Inspect(root, testDomain, testRelease)
	require.NoError(t, err)
	assert.Equal(t, MaxEntries, r.Files)
	assert.Equal(t, 2, r.HTMLFiles)

	x, err := Extract(root, archiveFile(t, zipOf(t, file("index.html", "home"))), testDomain, testRelease, Limits{}, deployTime)
	require.NoError(t, err)
	assert.Equal(t, MaxEntries, x.Files)
}

func TestList(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	list, err := List(root, testDomain)
	require.NoError(t, err)
	assert.Empty(t, list)

	v1, v2, v3, v4, v5 := rid(1), rid(2), rid(3), rid(4), rid(5)
	addVersion(t, home, v1, deployTime, "spa = true\n")
	addVersion(t, home, v2, deployTime.Add(time.Hour), "")
	addVersion(t, home, v3, deployTime.Add(time.Hour), "") // same time as v2
	addVersion(t, home, v4, deployTime.Add(2*time.Hour), "")
	addVersion(t, home, v5, deployTime.Add(3*time.Hour), "")
	setLink(t, home, "current", "releases/"+v4)
	setLink(t, home, "previous", "releases/"+v1)
	releases := releasesDir(home)
	require.NoError(t, os.WriteFile(filepath.Join(releases, "notes.txt"), []byte("mine"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(releases, rid(6)+".toml"), []byte("spa = true\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(releases, ".tmp-"+rid(7)), 0o755))
	require.NoError(t, os.Symlink(v5, filepath.Join(releases, rid(8))))
	require.NoError(t, os.MkdirAll(filepath.Join(releases, strings.ToUpper(rid(9))), 0o755))

	list, err = List(root, testDomain)
	require.NoError(t, err)
	var ids []string
	for _, r := range list {
		ids = append(ids, r.ID)
		assert.Equal(t, 1, r.Files, r.ID)
		assert.Equal(t, uint64(len(r.ID)), r.Bytes, r.ID)
		assert.Nil(t, r.Config, "a list carries no settings")
		assert.Zero(t, r.HTMLFiles)
		assert.Equal(t, r.ID == v4, r.Live, r.ID)
		assert.Equal(t, r.ID == v1, r.Previous, r.ID)
	}
	assert.Equal(t, []string{v5, v4, v3, v2, v1}, ids, "newest first; the same time sorts by id")
	assert.True(t, list[0].CreatedAt.Equal(deployTime.Add(3*time.Hour)))
}

// The tenant can fill the folder of versions: the answer stays small.
func TestListIsBounded(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	const n = maxListed + 70
	for i := 1; i <= n; i++ {
		require.NoError(t, os.MkdirAll(filepath.Join(releasesDir(home), rid(i)), 0o755))
		made := deployTime.Add(time.Duration(i) * time.Minute)
		require.NoError(t, os.Chtimes(filepath.Join(releasesDir(home), rid(i)), made, made))
	}
	setLink(t, home, "current", "releases/"+rid(1))
	setLink(t, home, "previous", "releases/"+rid(2))

	list, err := List(root, testDomain)
	require.NoError(t, err)
	require.Len(t, list, maxListed)
	assert.Equal(t, rid(n), list[0].ID)
	assert.True(t, list[len(list)-2].Previous, "previous is listed however old")
	assert.True(t, list[len(list)-1].Live, "the live version is listed however old")
	assert.True(t, slices.IsSortedFunc(list, func(x, y Release) int { return y.CreatedAt.Compare(x.CreatedAt) }))
}

func TestPrune(t *testing.T) {
	for _, tc := range []struct {
		name           string
		live, previous int
		kept, removed  []int
	}{
		{"previous is the oldest", 5, 1, []int{1, 5}, []int{2, 3, 4, 6, 7, 8, 9, 10}},
		{"previous among the newest", 5, 9, []int{5, 9}, []int{1, 2, 3, 4, 6, 7, 8, 10}},
		{"live is the newest", 10, 9, []int{9, 10}, []int{1, 2, 3, 4, 5, 6, 7, 8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			root := openHome(t, home)
			for i := 1; i <= 10; i++ {
				addVersion(t, home, rid(i), deployTime.Add(time.Duration(i)*time.Hour), "spa = true\n")
			}
			setLink(t, home, "current", "releases/"+rid(tc.live))
			setLink(t, home, "previous", "releases/"+rid(tc.previous))

			removed, err := Prune(root, testDomain, KeepOthers)
			require.NoError(t, err)
			var want, kept []string
			for _, i := range tc.removed {
				want = append(want, rid(i))
			}
			for _, i := range tc.kept {
				kept = append(kept, rid(i), rid(i)+".toml")
			}
			assert.Equal(t, want, removed, "oldest first")
			assert.ElementsMatch(t, kept, entries(t, releasesDir(home)))
			assert.Equal(t, "releases/"+rid(tc.live), linkOf(t, home, "current"))
			assert.Equal(t, "releases/"+rid(tc.previous), linkOf(t, home, "previous"))

			removed, err = Prune(root, testDomain, KeepOthers)
			require.NoError(t, err)
			assert.Empty(t, removed)
		})
	}
}

func TestPruneSweepsLeftovers(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	releases := releasesDir(home)
	addVersion(t, home, rid(1), deployTime, "")
	setLink(t, home, "current", "releases/"+rid(1))
	old := time.Now().Add(-2 * time.Hour)
	fresh := time.Now().Add(-10 * time.Minute)
	put := func(name string, folder bool, at time.Time) {
		p := filepath.Join(releases, name)
		if folder {
			require.NoError(t, os.MkdirAll(filepath.Join(p, "assets"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(p, "assets", "a.js"), []byte("a"), 0o644))
		} else {
			require.NoError(t, os.WriteFile(p, []byte("spa = true\n"), 0o644))
		}
		require.NoError(t, os.Chtimes(p, at, at))
	}
	// What killed runs left.
	put(".tmp-"+rid(2), true, old)
	put(".tmp-"+rid(2)+".toml", false, old)
	put(rid(3)+".toml", false, old)
	// What a running extraction may still be writing.
	put(".tmp-"+rid(4), true, fresh)
	put(".tmp-"+rid(4)+".toml", false, fresh)
	put(rid(5)+".toml", false, fresh)
	// Names that are not ours.
	put(".tmp-notes", true, old)
	put(".tmp-x.toml", false, old)
	put(strings.ToUpper(rid(6)), true, old)
	put(rid(7)+".bak", false, old)
	put("notes.txt", false, old)

	removed, err := Prune(root, testDomain, KeepOthers)
	require.NoError(t, err)
	assert.Empty(t, removed, "leftovers are not versions")
	assert.ElementsMatch(t, []string{
		rid(1),
		".tmp-" + rid(4), ".tmp-" + rid(4) + ".toml", rid(5) + ".toml",
		".tmp-notes", ".tmp-x.toml", strings.ToUpper(rid(6)), rid(7) + ".bak", "notes.txt",
	}, entries(t, releases))
}

func TestPruneWithoutSite(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	removed, err := Prune(root, testDomain, KeepOthers)
	require.NoError(t, err)
	assert.Empty(t, removed)
	assert.Empty(t, entries(t, home))
	_, err = Prune(root, testDomain, -1)
	requireFailure(t, err)
}

func TestDeleteRelease(t *testing.T) {
	setup := func(t *testing.T) (string, *os.Root) {
		home := t.TempDir()
		for i := 1; i <= 3; i++ {
			addVersion(t, home, rid(i), deployTime.Add(time.Duration(i)*time.Hour), "spa = true\n")
		}
		setLink(t, home, "current", "releases/"+rid(3))
		setLink(t, home, "previous", "releases/"+rid(2))
		return home, openHome(t, home)
	}

	t.Run("live", func(t *testing.T) {
		home, root := setup(t)
		before := snapshot(t, home)
		err := DeleteRelease(root, testDomain, rid(3))
		requireCode(t, err, CodeReleaseLive)
		assert.Equal(t, before, snapshot(t, home))
	})
	t.Run("previous", func(t *testing.T) {
		home, root := setup(t)
		require.NoError(t, DeleteRelease(root, testDomain, rid(2)))
		assert.Empty(t, linkOf(t, home, "previous"), "the link goes with the version")
		assert.Equal(t, "releases/"+rid(3), linkOf(t, home, "current"))
		assert.ElementsMatch(t, []string{rid(1), rid(1) + ".toml", rid(3), rid(3) + ".toml"}, entries(t, releasesDir(home)))
	})
	t.Run("kept", func(t *testing.T) {
		home, root := setup(t)
		require.NoError(t, DeleteRelease(root, testDomain, rid(1)))
		assert.ElementsMatch(t, []string{rid(2), rid(2) + ".toml", rid(3), rid(3) + ".toml"}, entries(t, releasesDir(home)))
		assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "previous"))
	})
	t.Run("gone", func(t *testing.T) {
		home, root := setup(t)
		require.NoError(t, DeleteRelease(root, testDomain, rid(9)))
		// Only the settings file is left of this one.
		require.NoError(t, os.RemoveAll(filepath.Join(releasesDir(home), rid(1))))
		require.NoError(t, DeleteRelease(root, testDomain, rid(1)))
		assert.ElementsMatch(t, []string{rid(2), rid(2) + ".toml", rid(3), rid(3) + ".toml"}, entries(t, releasesDir(home)))
	})
	t.Run("previous already gone", func(t *testing.T) {
		home, root := setup(t)
		require.NoError(t, os.RemoveAll(filepath.Join(releasesDir(home), rid(2))))
		require.NoError(t, DeleteRelease(root, testDomain, rid(2)))
		assert.Empty(t, linkOf(t, home, "previous"))
	})
	t.Run("live already gone", func(t *testing.T) {
		home, root := setup(t)
		require.NoError(t, os.RemoveAll(filepath.Join(releasesDir(home), rid(3))))
		require.NoError(t, DeleteRelease(root, testDomain, rid(3)))
		assert.Equal(t, "releases/"+rid(3), linkOf(t, home, "current"), "current is the panel's to repair")
	})
	t.Run("no site", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, DeleteRelease(openHome(t, home), testDomain, rid(1)))
		assert.Empty(t, entries(t, home))
	})
	t.Run("bad id", func(t *testing.T) {
		home, root := setup(t)
		before := snapshot(t, home)
		requireFailure(t, DeleteRelease(root, testDomain, "../releases"))
		assert.Equal(t, before, snapshot(t, home))
	})
}

func TestRemove(t *testing.T) {
	full := func(t *testing.T) (string, *os.Root) {
		home := t.TempDir()
		for i := 1; i <= 3; i++ {
			addVersion(t, home, rid(i), deployTime, "spa = true\n")
		}
		setLink(t, home, "current", "releases/"+rid(3))
		setLink(t, home, "previous", "releases/"+rid(2))
		setLink(t, home, ".tmp-current", "releases/"+rid(1))
		require.NoError(t, os.MkdirAll(filepath.Join(releasesDir(home), ".tmp-"+rid(4), "half"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), ".tmp-"+rid(4)+".toml"), nil, 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), rid(5)+".toml"), nil, 0o644))
		return home, openHome(t, home)
	}

	t.Run("whole site", func(t *testing.T) {
		home, root := full(t)
		require.NoError(t, os.WriteFile(filepath.Join(home, "sites", "other.txt"), nil, 0o644))
		require.NoError(t, Remove(root, testDomain))
		assert.Equal(t, []string{"other.txt"}, entries(t, filepath.Join(home, "sites")))
		require.NoError(t, Remove(root, testDomain), "removing it again succeeds")
	})
	t.Run("files the customer put there stay", func(t *testing.T) {
		home, root := full(t)
		require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), "notes.txt"), []byte("mine"), 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), "readme.txt"), []byte("mine"), 0o644))
		require.NoError(t, Remove(root, testDomain))
		assert.Equal(t, map[string]string{
			".":                   "/",
			"notes.txt":           "mine",
			"releases":            "/",
			"releases/readme.txt": "mine",
		}, snapshot(t, siteDir(home)))
	})
	t.Run("no site", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, Remove(openHome(t, home), testDomain))
		assert.Empty(t, entries(t, home))
	})
	// A tenant who keeps making versions keeps the run going.
	t.Run("gives up after a few rounds, and the next run goes on", func(t *testing.T) {
		home := t.TempDir()
		for i := range removeRounds + 2 {
			addVersion(t, home, rid(i+1), deployTime, "")
		}
		root := openHome(t, home)
		maxScanned = 1
		t.Cleanup(func() { maxScanned = MaxEntries })
		requireFailure(t, Remove(root, testDomain))
		assert.Len(t, entries(t, releasesDir(home)), 2)
		require.NoError(t, Remove(root, testDomain))
		assert.NoDirExists(t, siteDir(home))
	})
	t.Run("bad domain", func(t *testing.T) {
		home, root := full(t)
		before := snapshot(t, home)
		requireFailure(t, Remove(root, "sites/"+testDomain))
		requireFailure(t, Remove(root, ".."))
		assert.Equal(t, before, snapshot(t, home))
	})
}

// What a tenant put in place of the folders and links of a site is refused
// by every operation, and nothing changes, in the home or outside it.
func TestReleasesRefuseReplacedPaths(t *testing.T) {
	v, w := rid(1), rid(2)
	normal := func(t *testing.T, home string) {
		addVersion(t, home, v, deployTime, "spa = true\n")
	}
	cases := []struct {
		name string
		// onlyID runs only the operations that name w, the replaced version.
		onlyID bool
		setup  func(t *testing.T, home, outside string)
		// only, when set, names the operations the case applies to.
		only []string
	}{
		{"current is a folder", false, func(t *testing.T, home, _ string) {
			normal(t, home)
			require.NoError(t, os.MkdirAll(filepath.Join(siteDir(home), "current"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), "current", "index.html"), []byte("mine"), 0o644))
		}, nil},
		{"current is a file", false, func(t *testing.T, home, _ string) {
			normal(t, home)
			require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), "current"), []byte("mine"), 0o644))
		}, nil},
		{"previous is a folder", false, func(t *testing.T, home, _ string) {
			normal(t, home)
			setLink(t, home, "current", "releases/"+v)
			require.NoError(t, os.MkdirAll(filepath.Join(siteDir(home), "previous"), 0o755))
		}, nil},
		{"temporary link is a folder", false, func(t *testing.T, home, _ string) {
			normal(t, home)
			addVersion(t, home, w, deployTime, "")
			setLink(t, home, "current", "releases/"+w)
			require.NoError(t, os.MkdirAll(filepath.Join(siteDir(home), ".tmp-current", "x"), 0o755))
		}, []string{"activate", "set links"}},
		{"sites is a link out of the home", false, func(t *testing.T, home, outside string) {
			normal(t, outside)
			setLink(t, outside, "current", "releases/"+v)
			require.NoError(t, os.Symlink(filepath.Join(outside, "sites"), filepath.Join(home, "sites")))
		}, nil},
		{"site folder is a link", false, func(t *testing.T, home, outside string) {
			normal(t, outside)
			require.NoError(t, os.MkdirAll(filepath.Join(home, "sites"), 0o755))
			require.NoError(t, os.Symlink(siteDir(outside), siteDir(home)))
		}, nil},
		{"releases is a link", false, func(t *testing.T, home, outside string) {
			normal(t, outside)
			require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
			require.NoError(t, os.Symlink(releasesDir(outside), releasesDir(home)))
		}, nil},
		{"current points out of the home", false, func(t *testing.T, home, outside string) {
			normal(t, home)
			normal(t, outside)
			setLink(t, home, "current", releasesDir(outside)+"/"+v)
		}, nil},
		{"current climbs out of the site", false, func(t *testing.T, home, _ string) {
			normal(t, home)
			require.NoError(t, os.MkdirAll(filepath.Join(home, "public_html"), 0o755))
			setLink(t, home, "current", "../../public_html")
		}, nil},
		{"current points into a version", false, func(t *testing.T, home, _ string) {
			addVersionFiles(t, home, v, deployTime, "", map[string]string{"index.html": "home", "assets/a.js": "a"})
			setLink(t, home, "current", "releases/"+v+"/assets")
		}, nil},
		{"current names a version that is a link", false, func(t *testing.T, home, outside string) {
			normal(t, home)
			normal(t, outside)
			require.NoError(t, os.Symlink(filepath.Join(releasesDir(outside), v), filepath.Join(releasesDir(home), w)))
			setLink(t, home, "current", "releases/"+w)
		}, nil},
		{"version is a link", true, func(t *testing.T, home, outside string) {
			normal(t, home)
			normal(t, outside)
			setLink(t, home, "current", "releases/"+v)
			require.NoError(t, os.Symlink(filepath.Join(releasesDir(outside), v), filepath.Join(releasesDir(home), w)))
		}, nil},
		{"version is a file", true, func(t *testing.T, home, _ string) {
			normal(t, home)
			require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), w), []byte("mine"), 0o644))
		}, nil},
	}
	ops := []struct {
		name  string
		named bool
		run   func(root *os.Root, id string) error
	}{
		{"inspect live", false, func(root *os.Root, _ string) error { _, err := Inspect(root, testDomain, ""); return err }},
		{"inspect", true, func(root *os.Root, id string) error { _, err := Inspect(root, testDomain, id); return err }},
		{"activate", true, func(root *os.Root, id string) error { _, err := Activate(root, testDomain, id); return err }},
		{"set links", true, func(root *os.Root, id string) error { return SetLinks(root, testDomain, Links{Current: id}) }},
		{"list", false, func(root *os.Root, _ string) error { _, err := List(root, testDomain); return err }},
		{"prune", false, func(root *os.Root, _ string) error { _, err := Prune(root, testDomain, 0); return err }},
		{"delete", true, func(root *os.Root, id string) error { return DeleteRelease(root, testDomain, id) }},
		{"remove", false, func(root *os.Root, _ string) error { return Remove(root, testDomain) }},
	}
	for _, tc := range cases {
		for _, op := range ops {
			if tc.onlyID && !op.named || tc.only != nil && !slices.Contains(tc.only, op.name) {
				continue
			}
			t.Run(tc.name+"/"+op.name, func(t *testing.T) {
				home, outside := t.TempDir(), t.TempDir()
				tc.setup(t, home, outside)
				id := v
				if tc.onlyID {
					id = w
				}
				before, beforeOutside := snapshot(t, home), snapshot(t, outside)
				err := op.run(openHome(t, home), id)
				requireCode(t, err, CodePathConflict)
				assert.Equal(t, before, snapshot(t, home))
				assert.Equal(t, beforeOutside, snapshot(t, outside))
			})
		}
	}
}

// versionsIn lists the versions in releases, oldest id first.
func versionsIn(t *testing.T, home string) []string {
	t.Helper()
	var ids []string
	for _, name := range entries(t, releasesDir(home)) {
		if ValidReleaseID(name) {
			ids = append(ids, name)
		}
	}
	slices.Sort(ids)
	return ids
}

// An extraction that runs out of space removes kept versions, oldest
// first, one at a time, and starts again on the same archive. The live
// version and previous are never removed.
func TestExtractFreesKeptVersions(t *testing.T) {
	// Times are not in id order, so the order of removal shows that age
	// decides: previous is the oldest, then live, then o1 and o2.
	p, l, o1, o2 := rid(4), rid(3), rid(2), rid(1)
	setup := func(t *testing.T) (string, *os.Root) {
		home := t.TempDir()
		for i, id := range []string{p, l, o1, o2} {
			addVersion(t, home, id, deployTime.Add(time.Duration(i)*time.Hour), "spa = true\n")
		}
		setLink(t, home, "current", "releases/"+l)
		setLink(t, home, "previous", "releases/"+p)
		return home, openHome(t, home)
	}
	// failing makes every write fail with errno while fails says so, and
	// records the versions present at each attempt.
	failing := func(t *testing.T, home string, errno syscall.Errno, fails func(present []string) bool) *[][]string {
		var attempts [][]string
		copyBody = func(dst io.Writer, src io.Reader) (int64, error) {
			present := versionsIn(t, home)
			attempts = append(attempts, present)
			if fails(present) {
				return 0, &fs.PathError{Op: "write", Path: "index.html", Err: errno}
			}
			return io.Copy(dst, src)
		}
		t.Cleanup(func() { copyBody = io.Copy })
		return &attempts
	}
	request := Request{Op: OpExtract, Domain: testDomain, ReleaseID: testRelease}
	archive := func(t *testing.T) *os.File {
		return archiveFile(t, zipOf(t, file("index.html", "home"), file("pidgin.toml", "spa = true\n")))
	}
	all := []string{o2, o1, l, p}

	t.Run("two old versions make room", func(t *testing.T) {
		home, root := setup(t)
		attempts := failing(t, home, syscall.EDQUOT, func(present []string) bool {
			return slices.Contains(present, o1) || slices.Contains(present, o2)
		})
		resp, err := Run(root, request, archive(t), deployTime)
		require.NoError(t, err)
		require.Nil(t, resp.Error)
		assert.True(t, resp.Done)
		assert.Equal(t, 1, resp.Extracted.Files)
		assert.Equal(t, [][]string{all, {o2, l, p}, {l, p}}, *attempts, "o1, the oldest of the two, went first")
		assert.ElementsMatch(t, []string{l, l + ".toml", p, p + ".toml", testRelease, testRelease + ".toml"}, entries(t, releasesDir(home)))
		assert.Equal(t, "releases/"+l, linkOf(t, home, "current"))
		assert.Equal(t, "releases/"+p, linkOf(t, home, "previous"))
	})
	t.Run("only live and previous left", func(t *testing.T) {
		home, root := setup(t)
		attempts := failing(t, home, syscall.EDQUOT, func([]string) bool { return true })
		resp, err := Run(root, request, archive(t), deployTime)
		require.NoError(t, err)
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
		assert.False(t, resp.Done)
		assert.Nil(t, resp.Extracted)
		assert.Equal(t, [][]string{all, {o2, l, p}, {l, p}}, *attempts)
		assert.ElementsMatch(t, []string{l, l + ".toml", p, p + ".toml"}, entries(t, releasesDir(home)))
	})
	t.Run("many versions to remove", func(t *testing.T) {
		home, root := setup(t)
		// Folders the tenant made by hand, all older than live and previous.
		for i := 100; i < 120; i++ {
			addVersion(t, home, rid(i), deployTime.Add(-time.Duration(i)*time.Hour), "")
		}
		attempts := failing(t, home, syscall.EDQUOT, func([]string) bool { return true })
		resp, err := Run(root, request, archive(t), deployTime)
		require.NoError(t, err)
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
		assert.Equal(t, maxRoomRemovals+1, len(*attempts), "one extraction, then one more per version removed")
		left := versionsIn(t, home)
		assert.Len(t, left, 24-maxRoomRemovals)
		assert.Contains(t, left, l)
		assert.Contains(t, left, p)
	})
	// The customer's old versions do not pay for the node's full disk.
	t.Run("a full node", func(t *testing.T) {
		home, root := setup(t)
		attempts := failing(t, home, syscall.ENOSPC, func([]string) bool { return true })
		resp, err := Run(root, request, archive(t), deployTime)
		require.NoError(t, err)
		assert.Equal(t, &Response{NodeFull: true}, resp)
		assert.Len(t, *attempts, 1)
		assert.Equal(t, all, versionsIn(t, home))
	})
	t.Run("a failure that is not about space", func(t *testing.T) {
		home, root := setup(t)
		attempts := failing(t, home, syscall.EIO, func([]string) bool { return true })
		_, err := Run(root, request, archive(t), deployTime)
		requireFailure(t, err)
		assert.Len(t, *attempts, 1)
		assert.Equal(t, all, versionsIn(t, home))
	})
	t.Run("a customer mistake", func(t *testing.T) {
		home, root := setup(t)
		resp, err := Run(root, request, archiveFile(t, zipOf(t, file("about.html", "x"))), deployTime)
		require.NoError(t, err)
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeMissingIndex, resp.Error.Code)
		assert.Equal(t, all, versionsIn(t, home))
	})
}

func TestRun(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	a := rid(1)
	addVersion(t, home, a, deployTime, "spa = true\n")
	run := func(req Request) *Response {
		t.Helper()
		req.Domain = testDomain
		resp, err := Run(root, req, nil, deployTime)
		require.NoError(t, err)
		require.Nil(t, resp.Error)
		assert.True(t, resp.Done, req.Op)
		return resp
	}

	assert.Nil(t, run(Request{Op: OpInspect}).Release, "no live version")
	assert.Equal(t, &Links{}, run(Request{Op: OpActivate, ReleaseID: a}).Links)
	live := run(Request{Op: OpInspect}).Release
	require.NotNil(t, live)
	assert.Equal(t, "spa = true\n", string(live.Config))
	assert.Equal(t, a, run(Request{Op: OpInspect, ReleaseID: a}).Release.ID)
	list := run(Request{Op: OpList}).Releases
	require.Len(t, list, 1)
	assert.True(t, list[0].Live)
	run(Request{Op: OpSetLinks, Links: &Links{}})
	assert.Empty(t, linkOf(t, home, "current"))
	assert.Empty(t, run(Request{Op: OpPrune}).Removed)
	run(Request{Op: OpDeleteRelease, ReleaseID: a})
	assert.Empty(t, versionsIn(t, home))
	run(Request{Op: OpRemove})
	assert.Empty(t, entries(t, filepath.Join(home, "sites")))

	resp, err := Run(root, Request{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: a}, nil, deployTime)
	require.NoError(t, err)
	assert.True(t, resp.Done, "deleting a version that is gone succeeds")

	addVersion(t, home, a, deployTime, "")
	run(Request{Op: OpActivate, ReleaseID: a})
	resp, err = Run(root, Request{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: a}, nil, deployTime)
	require.NoError(t, err)
	require.NotNil(t, resp.Error)
	assert.Equal(t, CodeReleaseLive, resp.Error.Code)
	assert.False(t, resp.Done)

	for _, req := range []Request{
		{Op: "format-disk", Domain: testDomain},
		{Op: OpSetLinks, Domain: testDomain},
		{Op: OpExtract, Domain: testDomain, ReleaseID: testRelease},
	} {
		_, err := Run(root, req, nil, deployTime)
		requireFailure(t, err)
	}
}

// The sweep of settings files whose version is gone looks at the folder
// itself and never at the settings of the live version or previous: a
// bounded scan may see a settings file without its version.
func TestPruneKeepsSettingsOfKeptVersions(t *testing.T) {
	setup := func(t *testing.T) string {
		home := t.TempDir()
		old := time.Now().Add(-2 * time.Hour)
		for i := 1; i <= 3; i++ {
			addVersion(t, home, rid(i), old, "spa = true\n")
			require.NoError(t, os.Chtimes(filepath.Join(releasesDir(home), rid(i)+".toml"), old, old))
		}
		setLink(t, home, "current", "releases/"+rid(3))
		setLink(t, home, "previous", "releases/"+rid(2))
		// A settings file whose version is gone, and one whose live
		// version is gone too.
		for _, id := range []string{rid(8), rid(9)} {
			require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), id+".toml"), nil, 0o644))
			require.NoError(t, os.Chtimes(filepath.Join(releasesDir(home), id+".toml"), old, old))
		}
		return home
	}

	t.Run("sweep sees settings without their folders", func(t *testing.T) {
		home := setup(t)
		require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
		setLink(t, home, "current", "releases/"+rid(9))
		s, err := openSite(openHome(t, home), testDomain)
		require.NoError(t, err)
		defer s.close()
		c := &contents{}
		for _, id := range []string{rid(1), rid(2), rid(3), rid(8), rid(9)} {
			c.settings = append(c.settings, kept{name: id + ".toml", made: time.Now().Add(-2 * time.Hour)})
		}
		assert.Empty(t, s.sweep(c, time.Now().Add(-leftoverAge)))
		assert.ElementsMatch(t, []string{
			rid(1), rid(1) + ".toml", rid(2), rid(2) + ".toml", rid(3), rid(3) + ".toml", rid(9) + ".toml",
		}, entries(t, releasesDir(home)), "only the settings file of nothing is gone")
	})
	t.Run("every scan limit", func(t *testing.T) {
		for limit := 1; limit <= 9; limit++ {
			home := setup(t)
			maxScanned = limit
			_, err := Prune(openHome(t, home), testDomain, KeepOthers)
			maxScanned = MaxEntries
			require.NoError(t, err)
			for i := 1; i <= 3; i++ {
				if i == 1 {
					_, err := os.Stat(filepath.Join(releasesDir(home), rid(i)))
					if errors.Is(err, os.ErrNotExist) {
						assert.NoFileExists(t, filepath.Join(releasesDir(home), rid(i)+".toml"))
						continue
					}
					require.NoError(t, err)
				}
				assert.FileExists(t, filepath.Join(releasesDir(home), rid(i)+".toml"), "limit %d", limit)
			}
		}
	})
}

// A folder named like a settings file is the tenant's: it is refused like a
// settings file that is not a file, and a prune goes on with the others.
func TestSettingsFolderIsAConflict(t *testing.T) {
	setup := func(t *testing.T) (string, *os.Root) {
		home := t.TempDir()
		for i := 1; i <= 10; i++ {
			addVersion(t, home, rid(i), deployTime.Add(time.Duration(i)*time.Hour), "")
		}
		require.NoError(t, os.MkdirAll(filepath.Join(releasesDir(home), rid(1)+".toml", "mine"), 0o755))
		setLink(t, home, "current", "releases/"+rid(10))
		return home, openHome(t, home)
	}
	conflict := func(t *testing.T, err error) {
		t.Helper()
		requireCode(t, err, CodePathConflict)
		assert.Contains(t, err.Error(), "is not a file")
	}

	t.Run("delete", func(t *testing.T) {
		home, root := setup(t)
		before := snapshot(t, home)
		conflict(t, DeleteRelease(root, testDomain, rid(1)))
		assert.Equal(t, before, snapshot(t, home))
	})
	t.Run("remove", func(t *testing.T) {
		home, root := setup(t)
		before := snapshot(t, home)
		conflict(t, Remove(root, testDomain))
		assert.Equal(t, before, snapshot(t, home))
	})
	t.Run("prune", func(t *testing.T) {
		home, root := setup(t)
		removed, err := Prune(root, testDomain, KeepOthers)
		conflict(t, err)
		assert.Equal(t, []string{rid(2), rid(3), rid(4), rid(5), rid(6), rid(7), rid(8)}, removed, "the others go")
		assert.DirExists(t, filepath.Join(releasesDir(home), rid(1)), "the version stays whole")
		assert.DirExists(t, filepath.Join(releasesDir(home), rid(1)+".toml", "mine"))
	})
}

// A prune that could not remove everything still tells what it removed.
func TestRunPruneReportsWhatItRemoved(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	for i := 1; i <= 80; i++ {
		addVersion(t, home, rid(i), deployTime.Add(time.Duration(i)*time.Hour), "")
		if i%2 == 1 && i < 70 {
			require.NoError(t, os.MkdirAll(filepath.Join(releasesDir(home), rid(i)+".toml", "mine"), 0o755))
		}
	}
	setLink(t, home, "current", "releases/"+rid(80))

	resp, err := Run(root, Request{Op: OpPrune, Domain: testDomain}, nil, deployTime)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
	assert.True(t, resp.Done)
	assert.Len(t, resp.Removed, 78-35, "all but the live version, one rollback and the conflicts")
	assert.Contains(t, resp.Unfinished, "is not a file")
	assert.LessOrEqual(t, len(resp.Unfinished), MaxUnfinishedBytes, "35 conflicts are cut short")
	assert.True(t, utf8.ValidString(resp.Unfinished))
	for _, id := range resp.Removed {
		assert.NoDirExists(t, filepath.Join(releasesDir(home), id))
	}

	// Nothing left to do: a plain answer.
	resp, err = Run(root, Request{Op: OpPrune, Domain: testDomain}, nil, deployTime)
	require.NoError(t, err)
	assert.Empty(t, resp.Removed)
	assert.Contains(t, resp.Unfinished, "is not a file", "the conflicts are still there")

	// A site the prune cannot even open is a plain mistake.
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	require.NoError(t, os.Mkdir(filepath.Join(siteDir(home), "current"), 0o755))
	resp, err = Run(root, Request{Op: OpPrune, Domain: testDomain}, nil, deployTime)
	require.NoError(t, err)
	require.NotNil(t, resp.Error)
	assert.Equal(t, CodePathConflict, resp.Error.Code)
	assert.False(t, resp.Done)
	assert.Empty(t, resp.Unfinished)
}

// A full account cannot make a link either. That is the customer's to solve,
// also when they go back to a version and upload nothing. A full node is not.
func TestActivateWithoutRoomForALink(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EDQUOT, syscall.ENOSPC} {
		for failing, want := range map[string]string{".tmp-previous": "", ".tmp-current": "releases/" + rid(1)} {
			t.Run(errno.Error()+"/"+failing, func(t *testing.T) {
				home := t.TempDir()
				addVersion(t, home, rid(1), deployTime, "")
				addVersion(t, home, rid(2), deployTime, "")
				setLink(t, home, "current", "releases/"+rid(1))
				makeLink = func(dir *os.Root, target, name string) error {
					if name == failing {
						return &os.LinkError{Op: "symlink", Old: target, New: name, Err: errno}
					}
					return dir.Symlink(target, name)
				}
				t.Cleanup(func() { makeLink = (*os.Root).Symlink })

				resp, err := Run(openHome(t, home), Request{Op: OpActivate, Domain: testDomain, ReleaseID: rid(2)}, nil, deployTime)
				require.NoError(t, err)
				if errno == syscall.EDQUOT {
					require.NotNil(t, resp.Error)
					assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
					assert.False(t, resp.Done)
				} else {
					assert.Equal(t, &Response{NodeFull: true}, resp)
				}
				assert.Equal(t, "releases/"+rid(1), linkOf(t, home, "current"))
				assert.Equal(t, want, linkOf(t, home, "previous"))
			})
		}
	}
}
