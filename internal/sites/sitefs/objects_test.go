package sitefs

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func revisionsDir(home string) string { return filepath.Join(siteDir(home), "revisions") }

func objectsDir(home string) string { return filepath.Join(revisionsDir(home), "objects") }

func openTestSite(t *testing.T, home string) *site {
	t.Helper()
	s, err := openSite(openHome(t, home), testDomain)
	require.NoError(t, err)
	t.Cleanup(s.close)
	require.NoError(t, s.openRevisions())
	return s
}

// revisionSite is a site with revisions 1 to 3, the higher the newer. An
// object is named after what it holds; "all" is in each, "ab" in 1 and 2,
// and each has one of its own.
func revisionSite(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
	s := openTestSite(t, home)
	require.NoError(t, s.ensureRevisions())
	names := map[int][]string{1: {"ab", "all", "one"}, 2: {"ab", "all", "two!"}, 3: {"all", "three"}}
	for n, files := range names {
		m := &Manifest{Format: 1, ID: rid(n), Replaced: deployTime.Add(time.Duration(n) * time.Hour)}
		for _, name := range files {
			m.Entries = append(m.Entries, ManifestEntry{Path: name, Size: int64(len(name)), Key: keyOf(name, name)})
			require.NoError(t, os.WriteFile(filepath.Join(objectsDir(home), keyOf(name, name)), []byte(name), 0o644))
		}
		require.NoError(t, writeManifest(s.revisions, rid(n)+".manifest", m))
	}
	return home
}

func objectKeys(names ...string) []string {
	keys := make([]string, 0, len(names))
	for _, n := range names {
		keys = append(keys, keyOf(n, n))
	}
	return keys
}

func TestEnsureRevisions(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
	s := openTestSite(t, home)
	assert.Nil(t, s.revisions)
	assert.Nil(t, s.objects)
	for range 2 {
		require.NoError(t, s.ensureRevisions())
	}
	assert.NotNil(t, s.revisions)
	assert.NotNil(t, s.objects)
	for _, dir := range []string{revisionsDir(home), objectsDir(home)} {
		info, err := os.Stat(dir)
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o755), info.Mode().Perm())
	}
	again := openTestSite(t, home)
	assert.NotNil(t, again.revisions)
	assert.NotNil(t, again.objects)
}

func TestEnsureRevisionsWithoutSite(t *testing.T) {
	home := t.TempDir()
	require.Error(t, openTestSite(t, home).ensureRevisions())
	assert.Empty(t, entries(t, home))
}

func TestReadRevisions(t *testing.T) {
	home := revisionSite(t)
	require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(4)+".manifest"), []byte("junk"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), "notes.manifest"), []byte("mine"), 0o644))

	list, err := openTestSite(t, home).readRevisions()
	require.NoError(t, err)
	require.Len(t, list, 4)
	for i, want := range []struct {
		id      string
		damaged bool
		stored  uint64
	}{
		{id: rid(3), stored: uint64(len("three"))},
		{id: rid(2), stored: uint64(len("two!"))},
		{id: rid(1), stored: uint64(len("one"))},
		{id: rid(4), damaged: true},
	} {
		assert.Equal(t, want.id, list[i].ID, i)
		assert.Equal(t, want.damaged, list[i].damaged, i)
		assert.Equal(t, want.stored, list[i].stored, i)
	}
}

func TestReadRevisionsCounts(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
	s := openTestSite(t, home)
	require.NoError(t, s.ensureRevisions())
	entry := func(path string, size int64) ManifestEntry {
		return ManifestEntry{Path: path, Size: size, Key: keyOf(path, "")}
	}
	many := &Manifest{
		Format: 1, ID: rid(2), Created: deployTime, Replaced: deployTime.Add(time.Hour),
		Incomplete: true,
		Entries: []ManifestEntry{
			entry("a.html", 1), entry("b.HTM", 2), entry("c.htm", 4),
			{Path: "d.html", Dir: true},
			{Path: "e.html", Target: "a.html"},
			entry("f.css", 8),
		},
	}
	one := &Manifest{Format: 1, ID: rid(1), Entries: []ManifestEntry{entry("index.html", 16)}}
	for _, m := range []*Manifest{many, one} {
		require.NoError(t, writeManifest(s.revisions, m.ID+".manifest", m))
	}

	list, err := s.readRevisions()
	require.NoError(t, err)
	assert.Equal(t, []revision{
		{ID: rid(2), Created: deployTime, Replaced: deployTime.Add(time.Hour), Incomplete: true, Files: 4, Bytes: 15, HTMLFiles: 2},
		{ID: rid(1), Files: 1, Bytes: 16, HTMLFiles: 1},
	}, list)
}

// Each manifest takes memory and time to decode, so their number is bounded
// before any is read.
func TestTooManyManifests(t *testing.T) {
	home := revisionSite(t)
	s := openTestSite(t, home)
	for n := 4; n <= maxManifests; n++ {
		require.NoError(t, writeManifest(s.revisions, rid(n)+".manifest", &Manifest{Format: 1, ID: rid(n)}))
	}
	list, err := s.readRevisions()
	require.NoError(t, err)
	assert.Len(t, list, maxManifests)

	require.NoError(t, writeManifest(s.revisions, rid(99)+".manifest", &Manifest{Format: 1, ID: rid(99)}))
	require.NoError(t, os.Remove(filepath.Join(revisionsDir(home), rid(1)+".manifest")))
	require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(1)+".manifest"), []byte("junk"), 0o644))
	before := snapshot(t, revisionsDir(home))

	_, err = s.readRevisions()
	requireCode(t, err, CodeLimitExceeded)
	assert.ErrorContains(t, err, "sites/"+testDomain+"/revisions")
	removed, freed, err := s.collectObjects()
	requireCode(t, err, CodeLimitExceeded)
	assert.Zero(t, removed)
	assert.Zero(t, freed)
	assert.Equal(t, before, snapshot(t, revisionsDir(home)))
}

// What is listed must not grow with what the manifests hold: the worker runs
// outside the memory limits of the account.
func TestReadRevisionsKeepsNoEntries(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
	s := openTestSite(t, home)
	require.NoError(t, s.ensureRevisions())
	const manifests, files = 8, 5000
	deep := strings.Repeat(strings.Repeat("d", 200)+"/", 4)
	// Each manifest holds some 4 MiB of names.
	for n := range manifests {
		m := &Manifest{Format: 1, ID: rid(n), Entries: make([]ManifestEntry, files)}
		for i := range m.Entries {
			m.Entries[i] = ManifestEntry{Path: fmt.Sprintf("%s%06d", deep, i), Dir: true}
		}
		require.NoError(t, writeManifest(s.revisions, rid(n)+".manifest", m))
	}
	heap := func() int64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc) // #nosec G115 -- a test heap is small
	}

	before := heap()
	list, err := s.readRevisions()
	require.NoError(t, err)
	grown := heap() - before
	require.Len(t, list, manifests)
	assert.Less(t, grown, int64(4<<20), "bytes still held after listing")
	runtime.KeepAlive(list)
}

func TestCollectObjects(t *testing.T) {
	tests := []struct {
		drop  int
		freed []string
		left  []string
	}{
		{drop: 0, left: []string{"ab", "all", "one", "two!", "three"}},
		{drop: 1, freed: []string{"one"}, left: []string{"ab", "all", "two!", "three"}},
		{drop: 2, freed: []string{"two!"}, left: []string{"ab", "all", "one", "three"}},
		{drop: 3, freed: []string{"three"}, left: []string{"ab", "all", "one", "two!"}},
	}
	for _, tc := range tests {
		t.Run(rid(tc.drop), func(t *testing.T) {
			home := revisionSite(t)
			// Names that are not ours are the customer's.
			require.NoError(t, os.WriteFile(filepath.Join(objectsDir(home), "notes.txt"), []byte("mine"), 0o644))
			require.NoError(t, os.Mkdir(filepath.Join(objectsDir(home), keyOf("dir", "")), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), "notes.txt"), []byte("mine"), 0o644))
			if tc.drop != 0 {
				require.NoError(t, os.Remove(filepath.Join(revisionsDir(home), rid(tc.drop)+".manifest")))
			}
			var bytes uint64
			for _, key := range objectKeys(tc.freed...) {
				bytes += blocksOf(t, filepath.Join(objectsDir(home), key))
			}

			removed, freed, err := openTestSite(t, home).collectObjects()
			require.NoError(t, err)
			assert.Equal(t, len(tc.freed), removed)
			assert.Equal(t, bytes, freed)
			assert.ElementsMatch(t, append(objectKeys(tc.left...), "notes.txt", keyOf("dir", "")), entries(t, objectsDir(home)))
		})
	}
}

func TestCollectObjectsOfTheLastRevision(t *testing.T) {
	home := revisionSite(t)
	for n := 1; n <= 3; n++ {
		require.NoError(t, os.Remove(filepath.Join(revisionsDir(home), rid(n)+".manifest")))
	}
	removed, _, err := openTestSite(t, home).collectObjects()
	require.NoError(t, err)
	assert.Equal(t, 5, removed)
	assert.Empty(t, entries(t, objectsDir(home)))
}

func TestCollectObjectsWithoutRevisions(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
	s := openTestSite(t, home)
	removed, freed, err := s.collectObjects()
	require.NoError(t, err)
	assert.Zero(t, removed)
	assert.Zero(t, freed)
	list, err := s.readRevisions()
	require.NoError(t, err)
	assert.Empty(t, list)
}

func TestDamagedManifestKeepsItsObjects(t *testing.T) {
	home := revisionSite(t)
	require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(1)+".manifest"), []byte("junk"), 0o644))
	// An object that no manifest names at all stays too.
	require.NoError(t, os.Remove(filepath.Join(revisionsDir(home), rid(3)+".manifest")))

	removed, freed, err := openTestSite(t, home).collectObjects()
	require.NoError(t, err)
	assert.Zero(t, removed)
	assert.Zero(t, freed)
	assert.ElementsMatch(t, objectKeys("ab", "all", "one", "two!", "three"), entries(t, objectsDir(home)))
}

// A manifest past the names a scan reads may name any object.
func TestPartlyReadFolderKeepsItsObjects(t *testing.T) {
	home := revisionSite(t)
	require.NoError(t, os.Remove(filepath.Join(revisionsDir(home), rid(1)+".manifest")))
	s := openTestSite(t, home)
	was := maxScanned
	maxScanned = 2 // two manifests and objects/ are there
	t.Cleanup(func() { maxScanned = was })

	removed, _, err := s.collectObjects()
	requireCode(t, err, CodeLimitExceeded)
	assert.Zero(t, removed)
	assert.Len(t, entries(t, objectsDir(home)), 5)
}

func TestRevisionFoldersReplaced(t *testing.T) {
	tests := map[string]struct {
		name string
		link bool
	}{
		"revisions is a link": {name: "revisions", link: true},
		"revisions is a file": {name: "revisions"},
		"objects is a link":   {name: "revisions/objects", link: true},
		"objects is a file":   {name: "revisions/objects"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			home, outside := t.TempDir(), t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(outside, "objects"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(outside, "objects", keyOf("x", "x")), []byte("x"), 0o644))
			before := snapshot(t, outside)
			p := filepath.Join(siteDir(home), tc.name)
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
			if tc.link {
				require.NoError(t, os.Symlink(outside, p))
			} else {
				require.NoError(t, os.WriteFile(p, []byte("mine"), 0o644))
			}

			s, err := openSite(openHome(t, home), testDomain)
			require.NoError(t, err)
			defer s.close()
			requireCode(t, s.openRevisions(), CodePathConflict)
			requireCode(t, s.ensureRevisions(), CodePathConflict)
			_, err = s.readRevisions()
			requireCode(t, err, CodePathConflict)
			_, _, err = s.collectObjects()
			requireCode(t, err, CodePathConflict)
			assert.Equal(t, before, snapshot(t, outside))
		})
	}
}

// An account without revisions may have anything under their names: what it
// does today must not change.
func TestOperationsIgnoreRevisionFolders(t *testing.T) {
	// operations runs each on a site with two versions and what put adds, and
	// returns what they answered and left.
	operations := func(t *testing.T, put func(t *testing.T, home string)) []any {
		t.Helper()
		home := t.TempDir()
		root := openHome(t, home)
		addVersion(t, home, rid(1), deployTime.Add(-2*time.Hour), "")
		addVersion(t, home, rid(2), deployTime.Add(-time.Hour), "")
		put(t, home)

		extracted, err := extractInto(t, home, archiveFile(t, zipOf(t, file("index.html", "new"))), Limits{})
		require.NoError(t, err)
		before, err := Activate(root, testDomain, testRelease)
		require.NoError(t, err)
		list, err := List(root, testDomain)
		require.NoError(t, err)
		pruned, err := Prune(root, testDomain, 0)
		require.NoError(t, err)
		kept := versionsIn(t, home)
		require.NoError(t, Remove(root, testDomain))
		left := entries(t, siteDir(home))
		left = slices.DeleteFunc(left, func(n string) bool { return n == "revisions" })
		return []any{extracted, before, list, pruned, kept, strings.Join(left, " ")}
	}
	want := operations(t, func(*testing.T, string) {})

	for name, put := range map[string]func(p, outside string) error{
		"a file": func(p, _ string) error { return os.WriteFile(p, []byte("mine"), 0o644) },
		"a link": func(p, outside string) error { return os.Symlink(outside, p) },
	} {
		t.Run(name, func(t *testing.T) {
			outside := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(outside, "mine"), []byte("x"), 0o644))
			before := snapshot(t, outside)
			var at string
			got := operations(t, func(t *testing.T, home string) {
				at = revisionsDir(home)
				require.NoError(t, put(at, outside))
			})
			assert.Equal(t, want, got)
			_, err := os.Lstat(at)
			assert.NoError(t, err, "the customer's entry stays")
			assert.Equal(t, before, snapshot(t, outside))
		})
	}
}

// The folders may be swapped after the site was opened.
func TestEnsureRevisionsRefusesWhatAppeared(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
	s := openTestSite(t, home)
	require.NoError(t, os.Symlink(outside, revisionsDir(home)))
	requireCode(t, s.ensureRevisions(), CodePathConflict)
	assert.Empty(t, entries(t, outside))
}
