package sitefs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const otherDomain = "other.example"

// blocksOf is what a file takes on disk.
func blocksOf(t *testing.T, name string) uint64 {
	t.Helper()
	st, ok := statOf(t, name).Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return uint64(st.Blocks) * 512
}

// usedBy is what the files below dir take on disk, each counted once.
func usedBy(t *testing.T, dir string) uint64 {
	t.Helper()
	var sum uint64
	seen := map[node]bool{}
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		if !d.Type().IsRegular() {
			return nil
		}
		n, err := nodeOf(statOf(t, p))
		require.NoError(t, err)
		if !seen[n] {
			seen[n] = true
			sum += blocksOf(t, p)
		}
		return nil
	}))
	return sum
}

// big is a version whose a.css takes 64 KiB and differs in each.
func big(n int) map[string]string {
	return map[string]string{"a.css": strings.Repeat(string(rune('a'+n)), 64<<10), "same.css": "same", fmt.Sprintf("assets/v%d-3f9a1c2b.js", n): "js"}
}

// asOther runs do with the folder of the other site in the place of the test
// site, for the helpers that know only that one.
func asOther(t *testing.T, home string, do func()) {
	t.Helper()
	sites := filepath.Join(home, "sites")
	mine, other, aside := filepath.Join(sites, testDomain), filepath.Join(sites, otherDomain), filepath.Join(sites, "aside.example")
	move := func(from, to string) {
		if err := os.Rename(from, to); err != nil {
			require.ErrorIs(t, err, fs.ErrNotExist)
		}
	}
	move(mine, aside)
	move(other, mine)
	do()
	move(mine, other)
	move(aside, mine)
}

// versions publishes the versions from first to last.
func versions(t *testing.T, home string, first, last int) {
	t.Helper()
	for n := first; n <= last; n++ {
		publish(t, home, 5, n, big(n))
	}
}

// twoSites has versions 1 to 4 here and 11 to 14, published later, on the
// other site.
func twoSites(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	versions(t, home, 1, 4)
	asOther(t, home, func() { versions(t, home, 11, 14) })
	return home
}

func checkSites(t *testing.T, home string) {
	t.Helper()
	checkSite(t, home, 5)
	asOther(t, home, func() { checkSite(t, home, 5) })
}

func testRoom(t *testing.T, home string, protect ...string) (*room, *[]string) {
	t.Helper()
	notes := &[]string{}
	r := newRoom(openHome(t, home), testDomain, protect...)
	r.note = func(err error) { *notes = append(*notes, err.Error()) }
	return r, notes
}

// freeAll takes every step and returns what each removed.
func freeAll(t *testing.T, r *room) []string {
	t.Helper()
	var steps []string
	for {
		removed, more, err := r.free()
		require.NoError(t, err)
		if !more {
			return steps
		}
		steps = append(steps, removed)
	}
}

func TestRoomOrder(t *testing.T) {
	home := twoSites(t)
	live := []map[string]string{snapshot(t, releasesDir(home))}
	asOther(t, home, func() { live = append(live, snapshot(t, releasesDir(home))) })

	r, notes := testRoom(t, home)
	var steps []string
	for {
		removed, more, err := r.free()
		require.NoError(t, err)
		if !more {
			break
		}
		if removed == "" {
			for _, domain := range []string{testDomain, otherDomain} {
				dir := filepath.Join(home, "sites", domain)
				if _, err := os.Lstat(filepath.Join(dir, "assets")); err != nil {
					removed += "assets of " + domain + " gone;"
					_, err := os.Lstat(filepath.Join(dir, "previous"))
					assert.ErrorIs(t, err, fs.ErrNotExist)
				}
			}
		}
		steps = append(steps, removed)
		checkSites(t, home)
	}
	require.Equal(t, []string{
		"assets of " + testDomain + " gone;", rid(1), rid(2), rid(3),
		"assets of " + testDomain + " gone;assets of " + otherDomain + " gone;",
		otherDomain + "/" + rid(11), otherDomain + "/" + rid(12), otherDomain + "/" + rid(13),
	}, steps)
	assert.Empty(t, *notes)
	assert.Equal(t, append(slices.Clone(steps[1:4]), steps[5:]...), r.removed)

	assert.Equal(t, live[0], snapshot(t, releasesDir(home)))
	asOther(t, home, func() { assert.Equal(t, live[1], snapshot(t, releasesDir(home))) })
	assert.Empty(t, objectNames(t, home))
}

// Among the other sites the revision replaced first goes first, whatever its
// site.
func TestRoomOrderAcrossSites(t *testing.T) {
	home := t.TempDir()
	for site, ns := range map[string][]int{"b.example": {1, 3, 5}, "a.example": {2, 4, 6}} {
		for _, n := range ns {
			publish(t, home, 5, n, numbered(n))
		}
		require.NoError(t, os.Rename(siteDir(home), filepath.Join(home, "sites", site)))
	}
	r, _ := testRoom(t, home)
	assert.Equal(t, []string{"b.example/" + rid(1), "a.example/" + rid(2), "b.example/" + rid(3), "a.example/" + rid(4)}, freeAll(t, r))
}

func TestReclaimableIsWhatGoes(t *testing.T) {
	home := twoSites(t)
	// A candidate restored from a revision keeps the revision's file.
	finished(t, home, 5, at(20), Request{Op: OpRestore, ReleaseID: rid(2)})
	r, _ := testRoom(t, home)
	gain, err := r.reclaimable()
	require.NoError(t, err)
	before := usedBy(t, home)
	freeAll(t, r)
	assert.Equal(t, before-usedBy(t, home), gain)
	assert.Equal(t, gain, r.freed)
	assert.Greater(t, gain, uint64(5*64<<10))
	assert.Less(t, gain, uint64(6*64<<10), "the candidate has the sixth")
	assert.Equal(t, big(2)["a.css"], bodyOf(t, inVersion(home, 2, "a.css")))
	left, err := r.reclaimable()
	require.NoError(t, err)
	assert.Zero(t, left)
}

func TestRoomLeavesWhatIsNoHistory(t *testing.T) {
	t.Run("a damaged revision", func(t *testing.T) {
		home := twoSites(t)
		asOther(t, home, func() {
			require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(12)+manifestSuffix), []byte("junk"), 0o644))
		})
		r, notes := testRoom(t, home)
		assert.Equal(t, []string{"", rid(1), rid(2), rid(3), ""}, freeAll(t, r))
		require.Len(t, *notes, 1)
		assert.Contains(t, (*notes)[0], rid(12))
		asOther(t, home, func() {
			assert.Len(t, revisionIDs(t, home), 3)
			assert.NotEmpty(t, objectNames(t, home))
		})
	})
	t.Run("a site without a live version", func(t *testing.T) {
		home := twoSites(t)
		var before map[string]string
		asOther(t, home, func() {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
			before = snapshot(t, siteDir(home))
		})
		r, _ := testRoom(t, home)
		assert.Equal(t, []string{"", rid(1), rid(2), rid(3)}, freeAll(t, r))
		asOther(t, home, func() { assert.Equal(t, before, snapshot(t, siteDir(home))) })
	})
	t.Run("a version not settled yet", func(t *testing.T) {
		for _, stop := range []string{"history", "ready", "aside", "link"} {
			home := twoSites(t)
			var before map[string]string
			asOther(t, home, func() {
				deployed(t, home, 15, big(15))
				stopBefore(t, home, 5, at(15), stop)
				before = snapshot(t, releasesDir(home))
			})
			r, _ := testRoom(t, home)
			assert.NotContains(t, freeAll(t, r), otherDomain+"/"+rid(14))
			asOther(t, home, func() {
				assert.Equal(t, before, snapshot(t, releasesDir(home)), stop)
				settled(t, home, 5, at(15))
				checkSite(t, home, 5)
				assert.Equal(t, []string{rid(14)}, revisionIDs(t, home), stop)
				assert.False(t, revisionOf(t, home, 14).Incomplete)
			})
		}
	})
	t.Run("names of the customer", func(t *testing.T) {
		home, outside := t.TempDir(), t.TempDir()
		versions(t, home, 1, 2)
		require.NoError(t, os.WriteFile(filepath.Join(outside, "x"), []byte("x"), 0o644))
		for _, p := range []string{"notes", "assets/notes", "revisions/notes", "revisions/objects/notes"} {
			require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), p), []byte("mine"), 0o644))
		}
		// Another site, whose folders lead elsewhere.
		other := filepath.Join(home, "sites", otherDomain)
		addVersion(t, home, rid(9), at(9), "")
		require.NoError(t, os.MkdirAll(filepath.Join(other, "releases"), 0o755))
		require.NoError(t, os.Rename(inVersion(home, 9, ""), filepath.Join(other, "releases", rid(9))))
		require.NoError(t, os.Symlink("releases/"+rid(9), filepath.Join(other, "current")))
		require.NoError(t, os.Symlink(outside, filepath.Join(other, "revisions")))
		require.NoError(t, os.Symlink(outside, filepath.Join(other, "assets")))
		before := snapshot(t, other)
		r, _ := testRoom(t, home)
		assert.Equal(t, []string{"", rid(1)}, freeAll(t, r))
		for _, p := range []string{"notes", "assets/notes", "revisions/notes", "revisions/objects/notes"} {
			assert.Equal(t, "mine", bodyOf(t, filepath.Join(siteDir(home), p)))
		}
		assert.Equal(t, before, snapshot(t, other))
		assert.Equal(t, []string{"x"}, entries(t, outside))
	})
}

// delta is an incremental upload of version n over version base, which
// changes a.css and names the rest.
func delta(t *testing.T, base, n int) *os.File {
	t.Helper()
	return deltaOf(t, rid(base), map[string]string{"a.css": big(n)["a.css"]}, map[string]string{"index.html": "index", "same.css": "same"})
}

// deltaNeed is what version n of delta needs: a.css and the manifest.
const deltaNeed = 64<<10 + 1<<20

func publishDelta(t *testing.T, home string, base, n int, free uint64) *Response {
	t.Helper()
	return answered(t, home, 5, at(n), Request{Op: OpExtract, ReleaseID: rid(n), QuotaFree: &free}, delta(t, base, n))
}

func TestIncrementalRefusedRemovesNothing(t *testing.T) {
	home := twoSites(t)
	r, _ := testRoom(t, home)
	gain, err := r.reclaimable()
	require.NoError(t, err)
	before := snapshot(t, filepath.Join(home, "sites"))

	resp := publishDelta(t, home, 4, 5, deltaNeed-gain-1)
	require.NotNil(t, resp.Error)
	assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
	assert.Contains(t, resp.Error.Message, " 1 MiB more", "the missing part, rounded up")
	assert.Empty(t, resp.Removed)
	assert.Equal(t, before, snapshot(t, filepath.Join(home, "sites")))

	// With that byte it fits, and takes all there is.
	resp = publishDelta(t, home, 4, 5, deltaNeed-gain)
	require.Nil(t, resp.Error)
	assert.Len(t, resp.Removed, 6)
	activateAndSettle(t, home, 5, 5, at(5))
	checkSites(t, home)
}

func TestQuotaShortMessage(t *testing.T) {
	for missing, want := range map[uint64]string{1: " 1 MiB", 1 << 20: " 1 MiB", 1<<20 + 1: " 2 MiB", 5000 << 20: " 5,000 MiB"} {
		assert.Contains(t, quotaShort(missing).Error(), want)
	}
}

func TestIncrementalFreesOnlyWhatItNeeds(t *testing.T) {
	for _, c := range []struct {
		name    string
		free    uint64
		removed []string
		assets  bool
	}{
		{"enough", deltaNeed, nil, true},
		{"one byte short", deltaNeed - 1, []string{rid(1)}, false},
		{"one revision short", deltaNeed - 64<<10, []string{rid(1)}, false},
		{"two revisions short", deltaNeed - 100<<10, []string{rid(1), rid(2)}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := twoSites(t)
			resp := publishDelta(t, home, 4, 5, c.free)
			require.Nil(t, resp.Error)
			assert.Equal(t, c.removed, resp.Removed)
			assert.Empty(t, resp.Unfinished)
			assert.Len(t, revisionIDs(t, home), 3-len(c.removed))
			_, err := os.Lstat(filepath.Join(siteDir(home), "assets"))
			assert.Equal(t, c.assets, err == nil)
			assert.True(t, os.SameFile(statOf(t, inVersion(home, 4, "same.css")), statOf(t, inVersion(home, 5, "same.css"))))
			activateAndSettle(t, home, 5, 5, at(5))
			checkSites(t, home)
		})
	}
}

// What the first version of a site needs is known too.
func TestFirstVersionRefusedBeforeWriting(t *testing.T) {
	home := twoSites(t)
	require.NoError(t, os.RemoveAll(siteDir(home)))
	free := uint64(0)
	was := copyBody
	copyBody = func(io.Writer, io.Reader) (int64, error) { return 0, errors.New("written") }
	t.Cleanup(func() { copyBody = was })
	resp := answered(t, home, 5, at(1), Request{Op: OpExtract, ReleaseID: rid(1), QuotaFree: &free}, archiveFile(t, zipOf(t, withIndex(big(1))...)))
	require.NotNil(t, resp.Error)
	assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
	assert.Empty(t, resp.Removed)
}

// Settling gave the space of the version before back, so the number the agent
// read before that says nothing.
func TestOldQuotaNumberIsNotBelieved(t *testing.T) {
	home := t.TempDir()
	versions(t, home, 1, 3)
	deployed(t, home, 4, big(4))
	resp := publishDelta(t, home, 4, 5, 0)
	require.Nil(t, resp.Error)
	assert.Empty(t, resp.Removed)
}

// failTimes makes the first n writes of file bodies fail halfway.
func failTimes(t *testing.T, n int) *int {
	t.Helper()
	was := copyBody
	t.Cleanup(func() { copyBody = was })
	calls := 0
	copyBody = func(w io.Writer, r io.Reader) (int64, error) {
		calls++
		if calls <= n {
			done, err := io.CopyN(w, r, 2)
			return done, errors.Join(err, syscall.EDQUOT)
		}
		return was(w, r)
	}
	return &calls
}

func TestFullArchiveFreesWhileWriting(t *testing.T) {
	for _, f := range formats {
		t.Run(f.name, func(t *testing.T) {
			home := twoSites(t)
			failTimes(t, 2)
			free := uint64(0) // says nothing about a full archive
			resp := answered(t, home, 5, at(5), Request{Op: OpExtract, ReleaseID: rid(5), QuotaFree: &free}, archiveFile(t, f.build(t, withIndex(big(5))...)))
			require.Nil(t, resp.Error)
			assert.Equal(t, []string{rid(1)}, resp.Removed, "the assets, then one revision")
			assert.Equal(t, &Extracted{Files: 4, Bytes: 5 + 64<<10 + 4 + 2}, resp.Extracted)
			want := big(5)
			want["index.html"], want["assets"] = "index", "/"
			assert.Equal(t, want, snapshotFiles(t, home, 5))
			activateAndSettle(t, home, 5, 5, at(5))
			checkSites(t, home)
		})
	}
	t.Run("for ever", func(t *testing.T) {
		home := twoSites(t)
		failTimes(t, 1000)
		resp := publishing(t, home, 5, 5, at(5), big(5))
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
		assert.Len(t, resp.Removed, 6)
		assert.Equal(t, []string{rid(4), rid(4) + manifestSuffix}, entries(t, releasesDir(home)))
		checkSites(t, home)
	})
	t.Run("without revisions", func(t *testing.T) {
		home := twoSites(t)
		before := snapshot(t, filepath.Join(home, "sites", otherDomain))
		failTimes(t, 1000)
		resp, err := Run(openHome(t, home), Request{Op: OpExtract, Domain: testDomain, ReleaseID: rid(5)}, archiveFile(t, zipOf(t, withIndex(big(5))...)), at(5))
		require.NoError(t, err)
		assert.Equal(t, &Response{Error: &Error{Code: CodeQuotaExceeded, Message: "The account has no disk space or number of files left for this version."}}, resp)
		assert.Len(t, revisionIDs(t, home), 3)
		assert.Equal(t, before, snapshot(t, filepath.Join(home, "sites", otherDomain)))
	})
}

// everyWrite fails the n-th thing written, counted from 0, with EDQUOT until
// a revision went, whatever kind it is.
func everyWrite(t *testing.T, home string, n int) (failed func() bool) {
	t.Helper()
	revisions := len(revisionIDs(t, home))
	calls, hit := 0, false
	full := func() error {
		calls++
		if calls > n && len(revisionIDs(t, home)) >= revisions {
			hit = true
			return syscall.EDQUOT
		}
		return nil
	}
	onEveryWrite(t, func(bool) error { return full() })
	return func() bool { return hit }
}

// onEveryWrite calls ask before anything is written and tells it whether that
// makes a new file. Files are put on disk several at a time, but ask is called
// once at a time.
func onEveryWrite(t *testing.T, ask func(creates bool) error) {
	t.Helper()
	var mu sync.Mutex
	changed := false
	full := func(creates bool) error {
		mu.Lock()
		defer mu.Unlock()
		err := ask(creates)
		changed = changed || err == nil
		return err
	}
	wasDir, wasBody, wasSmall, wasLink, wasSymlink := makeDir, copyBody, writeBody, hardLink, makeLink
	wasCreate, wasClose, wasFlush, wasRename := createFile, closeFile, flush, rename
	t.Cleanup(func() {
		makeDir, copyBody, writeBody, hardLink, makeLink = wasDir, wasBody, wasSmall, wasLink, wasSymlink
		createFile, closeFile, flush, rename = wasCreate, wasClose, wasFlush, wasRename
	})
	createFile = func(d *os.Root, name string, flag int, mode os.FileMode) (*os.File, error) {
		if err := full(true); err != nil {
			return nil, err
		}
		return wasCreate(d, name, flag, mode)
	}
	closeFile = func(f *os.File) error { return errors.Join(wasClose(f), full(false)) }
	flush = func(f *os.File) error {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		mu.Lock()
		waits := changed || !info.IsDir()
		mu.Unlock()
		if !waits {
			return wasFlush(f) // nothing in it waits for blocks
		}
		if err := full(false); err != nil {
			return err
		}
		return wasFlush(f)
	}
	rename = func(d *os.Root, from, to string) error {
		if err := full(false); err != nil {
			return err
		}
		return wasRename(d, from, to)
	}
	makeDir = func(d *os.Root, name string, mode os.FileMode) error {
		if err := full(true); err != nil {
			return err
		}
		return wasDir(d, name, mode)
	}
	copyBody = func(w io.Writer, r io.Reader) (int64, error) {
		if err := full(false); err != nil {
			return 0, err
		}
		return wasBody(w, r)
	}
	writeBody = func(f *os.File, b []byte) (int, error) {
		if err := full(false); err != nil {
			done, _ := wasSmall(f, b[:len(b)/2])
			return done, err
		}
		return wasSmall(f, b)
	}
	hardLink = func(d *os.Root, from, to string) error {
		if err := full(false); err != nil {
			return err
		}
		return wasLink(d, from, to)
	}
	makeLink = func(d *os.Root, target, name string) error {
		if err := full(true); err != nil {
			return err
		}
		return wasSymlink(d, target, name)
	}
}

// Whatever a publish or a return was writing when the quota was full, it ends
// as if it had not been.
func TestQuotaFullAtEveryWrite(t *testing.T) {
	site := t.TempDir()
	versions(t, site, 1, 4)
	const config = "not_found = \"index.html\"\n"
	files := append(withIndex(big(5)), file("d/e.css", "e"), file("pidgin.toml", config))
	runs := map[string]func(t *testing.T, home string){
		"publish": func(t *testing.T, home string) {
			resp := answered(t, home, 5, at(5), Request{Op: OpExtract, ReleaseID: rid(5)}, archiveFile(t, zipOf(t, files...)))
			require.Nil(t, resp.Error)
		},
		"delta": func(t *testing.T, home string) {
			require.Nil(t, answered(t, home, 5, at(5), Request{Op: OpExtract, ReleaseID: rid(5)}, delta(t, 4, 5)).Error)
		},
		"return": func(t *testing.T, home string) {
			finished(t, home, 5, at(5), Request{Op: OpRestore, ReleaseID: rid(1)})
		},
	}
	for name, run := range runs {
		t.Run(name, func(t *testing.T) {
			target := 5
			if name == "return" {
				target = 1
			}
			finish := func(t *testing.T, home string) {
				run(t, home)
				finished(t, home, 5, at(5), Request{Op: OpActivate, ReleaseID: rid(target)})
				resp := finished(t, home, 5, at(5), Request{Op: OpSettle})
				assert.NotContains(t, resp.Unfinished, "not kept as a revision")
				checkSite(t, home, 5)
			}
			undisturbed := copyOfSite(t, site)
			finish(t, undisturbed)
			want := snapshot(t, inVersion(undisturbed, target, ""))
			for n := 0; ; n++ {
				require.Less(t, n, 200)
				home := copyOfSite(t, site)
				more := true
				t.Run(fmt.Sprint(n), func(t *testing.T) {
					failed := everyWrite(t, home, n)
					finish(t, home)
					more = failed()
					assert.Equal(t, want, snapshot(t, inVersion(home, target, "")))
					assert.Equal(t, "releases/"+rid(target), linkOf(t, home, "current"))
				})
				if !more {
					require.Greater(t, n, 5)
					return
				}
			}
		})
	}
}

// underQuota lets the files of home take limit bytes, as the kernel would.
func underQuota(t *testing.T, home string, limit uint64) {
	t.Helper()
	wasBody, wasSmall := copyBody, writeBody
	t.Cleanup(func() { copyBody, writeBody = wasBody, wasSmall })
	fits := func(n int) bool { return usedBy(t, home)+diskBlocks(uint64(n))*diskBlock <= limit }
	copyBody = func(w io.Writer, r io.Reader) (int64, error) {
		b, err := io.ReadAll(r)
		if err != nil {
			return 0, err
		}
		if !fits(len(b)) {
			n, _ := w.Write(b[:len(b)/2])
			return int64(n), syscall.EDQUOT
		}
		return wasBody(w, bytes.NewReader(b))
	}
	writeBody = func(f *os.File, b []byte) (int, error) {
		if !fits(len(b)) {
			return 0, syscall.EDQUOT
		}
		return wasSmall(f, b)
	}
}

func TestPublishingUnderAQuota(t *testing.T) {
	home := t.TempDir()
	underQuota(t, home, 400<<10)
	removed := 0
	for n := 1; n <= 8; n++ {
		resp := publishing(t, home, 5, n, at(n), big(n))
		require.Nil(t, resp.Error, n)
		finished(t, home, 5, at(n), Request{Op: OpActivate, ReleaseID: rid(n)})
		settling := finished(t, home, 5, at(n), Request{Op: OpSettle})
		checkSite(t, home, 5)
		assert.Equal(t, big(n)["a.css"], bodyOf(t, inVersion(home, n, "a.css")))
		removed += len(resp.Removed) + len(settling.Removed)
		assert.Len(t, revisionIDs(t, home), n-1-removed)
	}
	assert.Positive(t, removed)
	assert.GreaterOrEqual(t, len(revisionIDs(t, home)), 2, "only what was needed went")
}

// filesUnder counts what takes a file of the quota in home.
func filesUnder(t *testing.T, home string) int {
	t.Helper()
	seen := map[node]bool{}
	require.NoError(t, filepath.WalkDir(home, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		n, err := nodeOf(info)
		seen[n] = true
		return err
	}))
	return len(seen)
}

// The limit on the number of files answers EDQUOT too, but only when a file is
// made. Each step gives back at least the file of a manifest, so freeing goes
// on until the version fits or no history is left.
func TestPublishingUnderAFileLimit(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spare   int
		removed int
		fits    bool
	}{
		{"nothing to free", 20, 0, true},
		{"assets", 0, 0, true},
		{"one revision", -3, 1, true},
		{"two revisions", -6, 2, true},
		{"never", -20, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			versions(t, home, 1, 4)
			limit := filesUnder(t, home) + tc.spare
			wasCreate, wasDir, wasSymlink := createFile, makeDir, makeLink
			t.Cleanup(func() { createFile, makeDir, makeLink = wasCreate, wasDir, wasSymlink })
			createFile = func(d *os.Root, name string, flag int, mode os.FileMode) (*os.File, error) {
				if filesUnder(t, home) >= limit {
					return nil, syscall.EDQUOT
				}
				return wasCreate(d, name, flag, mode)
			}
			makeDir = func(d *os.Root, name string, mode os.FileMode) error {
				if filesUnder(t, home) >= limit {
					return syscall.EDQUOT
				}
				return wasDir(d, name, mode)
			}
			resp := answered(t, home, 5, at(5), Request{Op: OpExtract, ReleaseID: rid(5)}, delta(t, 4, 5))
			assert.Len(t, resp.Removed, tc.removed)
			if tc.fits {
				require.Nil(t, resp.Error)
			} else {
				require.NotNil(t, resp.Error)
				assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
				assert.Equal(t, big(4)["a.css"], bodyOf(t, inVersion(home, 4, "a.css")))
			}
		})
	}
}

func TestRestoreNeverRemovesItsTarget(t *testing.T) {
	for _, pending := range []bool{false, true} {
		home := twoSites(t)
		live := 4
		if pending {
			deployed(t, home, 5, big(5))
			live = 5
		}
		wasSmall := writeBody
		writeBody = func(*os.File, []byte) (int, error) { return 0, syscall.EDQUOT }
		t.Cleanup(func() { writeBody = wasSmall })
		resp := answered(t, home, 5, at(6), Request{Op: OpRestore, ReleaseID: rid(1)}, nil)
		writeBody = wasSmall

		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
		assert.NotContains(t, resp.Removed, rid(1))
		assert.Contains(t, resp.Removed, rid(2))
		assert.Contains(t, resp.Removed, otherDomain+"/"+rid(13))
		assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
		assert.Equal(t, "releases/"+rid(live), linkOf(t, home, "current"))
		checkSites(t, home)

		goBackTo(t, home, 5, 1, at(7))
		assert.Equal(t, big(1)["a.css"], bodyOf(t, inVersion(home, 1, "a.css")))
	}
}

// manifestsFail makes writing the list of files of a version fail for ever.
func manifestsFail(t *testing.T) {
	t.Helper()
	was := writeBody
	t.Cleanup(func() { writeBody = was })
	writeBody = func(f *os.File, b []byte) (int, error) {
		if strings.HasSuffix(f.Name(), manifestSuffix) {
			return 0, syscall.EDQUOT
		}
		return was(f, b)
	}
}

func TestSettleOnAFullQuota(t *testing.T) {
	t.Run("the manifest", func(t *testing.T) {
		home := twoSites(t)
		deployed(t, home, 5, big(5))
		manifestsFail(t)
		resp := finished(t, home, 5, at(5), Request{Op: OpSettle})
		assert.Contains(t, resp.Unfinished, rid(4)+" is not kept as a revision")
		assert.Len(t, resp.Removed, 6, "older history went first")
		assert.NotContains(t, resp.Removed, rid(4))
		assert.Equal(t, "releases/"+rid(5), linkOf(t, home, "current"))
		assert.Equal(t, []string{rid(5)}, folders(t, releasesDir(home)))
		assert.Equal(t, big(5)["a.css"], bodyOf(t, inVersion(home, 5, "a.css")))
		assert.Empty(t, revisionIDs(t, home))
		checkSites(t, home)
	})
	t.Run("copies where links are refused", func(t *testing.T) {
		home := twoSites(t)
		deployed(t, home, 5, big(5))
		onLink(t, func(*os.Root, string, string) error { return syscall.EPERM })
		copyBodyFails(t, syscall.EDQUOT)
		resp := finished(t, home, 5, at(5), Request{Op: OpSettle})
		assert.Contains(t, resp.Unfinished, rid(4)+" is not kept as a revision")
		assert.Contains(t, resp.Unfinished, "no assets are kept")
		assert.Empty(t, linkOf(t, home, "previous"))
		assert.Empty(t, objectNames(t, home))
		checkSites(t, home)
	})
	t.Run("a revision that needed its files", func(t *testing.T) {
		home := t.TempDir()
		publish(t, home, 5, 1, map[string]string{"a.css": "a1", "b.css": "b"})
		publish(t, home, 5, 2, map[string]string{"a.css": "a2", "b.css": "b"})
		deployed(t, home, 3, map[string]string{"a.css": "a3"})
		was := writeBody
		t.Cleanup(func() { writeBody = was })
		writeBody = func(f *os.File, b []byte) (int, error) {
			if strings.HasSuffix(f.Name(), rid(2)+manifestSuffix) {
				return 0, syscall.EDQUOT
			}
			return was(f, b)
		}
		done, err := settle(openHome(t, home), testDomain, 5, at(3), rid(1))
		require.NoError(t, err)
		assert.Contains(t, done.Unfinished, rid(2))
		assert.Empty(t, done.Removed)
		assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
		assert.True(t, revisionOf(t, home, 1).Incomplete)
		checkSite(t, home, 5)
	})
	t.Run("nothing to settle", func(t *testing.T) {
		// The hourly pass must not remove history to write a list anew.
		home := t.TempDir()
		versions(t, home, 1, 3)
		require.NoError(t, os.Remove(inVersion(home, 3, "")+manifestSuffix))
		manifestsFail(t)
		resp := finished(t, home, 5, at(4), Request{Op: OpSettle})
		assert.Empty(t, resp.Removed)
		assert.Contains(t, resp.Unfinished, manifestSuffix)
		assert.Len(t, revisionIDs(t, home), 2)
		checkSite(t, home, 5)
	})
}

// A step that goes on failing never leaves the site in a state the next run
// cannot finish, and where there is a way on it is finished at once.
func TestSettleOnAQuotaFullForEver(t *testing.T) {
	site := resumeSite(t)
	for _, keep := range []int{0, 5} {
		seen := stopAt(t, -1)
		settled(t, copyOfSite(t, site), keep, at(4))
		names := slices.Compact(slices.Sorted(slices.Values(*seen)))
		for _, name := range names {
			t.Run(fmt.Sprintf("%d %s", keep, name), func(t *testing.T) {
				home := copyOfSite(t, site)
				settleStep = func(step string) error {
					if step == name {
						return syscall.EDQUOT
					}
					return nil
				}
				t.Cleanup(func() { settleStep = func(string) error { return nil } })
				done, err := settle(openHome(t, home), testDomain, keep, at(4))
				switch name {
				case "history", "manifest", "move", "move file", "assets file", "ready", "link", "mark":
					require.NoError(t, err)
				case "trim revision":
					// Making room left nothing to trim.
					require.NoError(t, err)
				default:
					require.ErrorIs(t, err, syscall.EDQUOT)
					assert.NotEmpty(t, done.Unfinished)
				}
				assert.Equal(t, "a3", bodyOf(t, inVersion(home, 3, "a.css")))
				settleStep = func(string) error { return nil }
				settled(t, home, keep, at(4))
				checkSite(t, home, keep)
				was, err := openTestSite(t, home).wasLive(rid(2))
				require.NoError(t, err)
				assert.True(t, was)
			})
		}
	}
}

func TestHistoryFileOnAFullQuota(t *testing.T) {
	home := t.TempDir()
	publish(t, home, 0, 1, numbered(1))
	deployed(t, home, 2, numbered(2))
	was := writeBody
	t.Cleanup(func() { writeBody = was })
	writeBody = func(f *os.File, b []byte) (int, error) {
		// Full until the version replaced is gone.
		if _, err := os.Lstat(filepath.Join(releasesDir(home), tmpPrefix+rid(1))); err == nil {
			return 0, syscall.EDQUOT
		}
		if _, err := os.Lstat(inVersion(home, 1, "")); err == nil {
			return 0, syscall.EDQUOT
		}
		return was(f, b)
	}
	assert.Empty(t, finished(t, home, 0, at(2), Request{Op: OpSettle}).Unfinished)
	checkSite(t, home, 0)
	assert.True(t, answered(t, home, 0, at(2), Request{Op: OpInspect, ReleaseID: rid(1)}, nil).Retired)
}

// The history is a small file that can wait, so no revision goes for it.
func TestHistoryFileCostsNoRevision(t *testing.T) {
	home := t.TempDir()
	versions(t, home, 1, 3)
	deployed(t, home, 4, big(4))
	was := writeBody
	t.Cleanup(func() { writeBody = was })
	writeBody = func(f *os.File, b []byte) (int, error) {
		if _, err := os.Lstat(inVersion(home, 3, "")); err == nil && strings.HasSuffix(f.Name(), historyName) {
			return 0, syscall.EDQUOT
		}
		return was(f, b)
	}
	resp := finished(t, home, 5, at(4), Request{Op: OpSettle})
	assert.Empty(t, resp.Removed)
	assert.Empty(t, resp.Unfinished)
	assert.Len(t, revisionIDs(t, home), 3)
	checkSite(t, home, 5)
	gone, err := openTestSite(t, home).wasLive(rid(3))
	require.NoError(t, err)
	assert.True(t, gone)
}

// leftover is a file of that many bytes under a name of a killed run.
func leftover(t *testing.T, home, name string, size int) {
	t.Helper()
	p := filepath.Join(siteDir(home), name)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, bytes.Repeat([]byte("x"), size), 0o644))
}

// What a killed run left counts in the number the agent read, and is ours to
// remove: it must neither refuse a publish nor cost a revision.
func TestLeftoversAreNoReasonToRefuse(t *testing.T) {
	t.Run("first publish", func(t *testing.T) {
		home := t.TempDir()
		leftover(t, home, "releases/"+tmpPrefix+rid(1)+"/big.bin", 3<<20)
		underQuota(t, home, 4<<20)
		free := uint64(1 << 20)
		resp := answered(t, home, 5, at(1), Request{Op: OpExtract, ReleaseID: rid(1), QuotaFree: &free}, archiveFile(t, zipOf(t, withIndex(big(1))...)))
		require.Nil(t, resp.Error)
		activateAndSettle(t, home, 5, 1, at(1))
	})
	t.Run("only the folder of the site", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.MkdirAll(siteDir(home), 0o755))
		require.Nil(t, publishing(t, home, 5, 1, at(1), big(1)).Error)
	})
	t.Run("settling fails at once", func(t *testing.T) {
		home := t.TempDir()
		publish(t, home, 5, 4, map[string]string{"a.css": "a", "same.css": "same"})
		require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), "assets"), []byte("mine"), 0o644))
		setLink(t, home, "previous", "assets/"+rid(3))
		leftover(t, home, "releases/"+tmpPrefix+rid(5)+"/big.bin", 2<<20)
		resp := publishDelta(t, home, 4, 5, deltaNeed-1)
		require.Nil(t, resp.Error)
		assert.Contains(t, resp.Unfinished, "assets")
		assert.Equal(t, "mine", bodyOf(t, filepath.Join(siteDir(home), "assets")))
	})
	t.Run("a copy among the objects", func(t *testing.T) {
		home := t.TempDir()
		versions(t, home, 1, 4)
		leftover(t, home, "revisions/objects/"+copyName, 2<<20)
		resp := publishDelta(t, home, 4, 5, deltaNeed-1)
		require.Nil(t, resp.Error)
		assert.Empty(t, resp.Removed)
		assert.Len(t, revisionIDs(t, home), 3)
	})
	t.Run("restore without a live version", func(t *testing.T) {
		home := t.TempDir()
		versions(t, home, 1, 3)
		require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
		leftover(t, home, "releases/"+tmpPrefix+rid(9)+"/big.bin", 2<<20)
		underQuota(t, home, usedBy(t, home)-1<<20)
		resp := answered(t, home, 5, at(4), Request{Op: OpRestore, ReleaseID: rid(1), Accept: true}, nil)
		require.Nil(t, resp.Error)
		assert.Equal(t, big(1)["a.css"], bodyOf(t, inVersion(home, 1, "a.css")))
	})
}

// Without a live version a version set aside may be all the site has.
func TestLeftoversKeepTheVersionSetAside(t *testing.T) {
	home := t.TempDir()
	versions(t, home, 1, 1)
	deployed(t, home, 2, big(2))
	stopBefore(t, home, 5, at(2), "link")
	aside := filepath.Join(releasesDir(home), tmpPrefix+rid(1))
	require.DirExists(t, aside)
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	require.Nil(t, publishing(t, home, 5, 3, at(3), big(3)).Error)
	assert.Equal(t, big(1)["a.css"], bodyOf(t, filepath.Join(aside, "a.css")))
}

func TestSettlingTellsThatItRemoved(t *testing.T) {
	for name, put := range map[string]func(t *testing.T, home string){
		"history":       func(t *testing.T, home string) { leftover(t, home, tmpPrefix+historyName, 9) },
		"link":          func(t *testing.T, home string) { setLink(t, home, tmpPrefix+linkCurrent, "releases/"+rid(2)) },
		"version":       func(t *testing.T, home string) { leftover(t, home, "releases/"+tmpPrefix+rid(9)+"/x", 9) },
		"manifest":      func(t *testing.T, home string) { leftover(t, home, "revisions/"+tmpPrefix+rid(9)+manifestSuffix, 9) },
		"live manifest": func(t *testing.T, home string) { leftover(t, home, "revisions/"+rid(2)+manifestSuffix, 9) },
		"object copy":   func(t *testing.T, home string) { leftover(t, home, "revisions/objects/"+copyName, 9) },
		"asset copy":    func(t *testing.T, home string) { leftover(t, home, "assets/"+copyName, 9) },
		"copies made together": func(t *testing.T, home string) {
			for _, name := range copyNames {
				leftover(t, home, "revisions/objects/"+name, 9)
				leftover(t, home, "assets/"+name, 9)
			}
		},
		"old assets": func(t *testing.T, home string) { leftover(t, home, "assets/"+rid(9)+"/x", 9) },
		"orphan":     func(t *testing.T, home string) { leftover(t, home, "releases/"+rid(9)+".toml", 9) },
		"live object": func(t *testing.T, home string) {
			require.NoError(t, os.Link(inVersion(home, 2, "a.css"), objectPath(home, "a.css", big(2)["a.css"])))
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			versions(t, home, 1, 2)
			assert.False(t, settled(t, home, 5, at(2)).cleared)
			put(t, home)
			assert.True(t, settled(t, home, 5, at(2)).cleared)
			assert.False(t, settled(t, home, 5, at(2)).cleared)
			checkSite(t, home, 5)
		})
	}
}

// Assets listed only in part must not count: they may never be removed.
func TestAssetsListedInPartCountForNothing(t *testing.T) {
	home := t.TempDir()
	versions(t, home, 1, 1)
	leftover(t, home, "assets/"+rid(8)+"/x", 8<<10)
	leftover(t, home, "assets/"+rid(9)+"/x", 8<<10)
	was := maxScanned
	t.Cleanup(func() { maxScanned = was })
	maxScanned = 1
	gone, _, err := openTestSite(t, home).assetsToFree(nil)
	require.Error(t, err)
	assert.Nil(t, gone)
}

func TestFreeAssetsTellsWhatItCouldNotRead(t *testing.T) {
	home := t.TempDir()
	versions(t, home, 1, 1)
	leftover(t, home, "assets/"+rid(8)+"/x", 8<<10)
	leftover(t, home, "assets/"+rid(9)+"/x", 8<<10)
	closeFolder(t, filepath.Join(siteDir(home), "assets", rid(8)), 0)
	done, freed, err := openTestSite(t, home).freeAssets(nil)
	assert.True(t, done)
	assert.Equal(t, uint64(8<<10), freed)
	require.ErrorContains(t, err, rid(8))
	assert.NoDirExists(t, filepath.Join(siteDir(home), "assets"))
}

// When the sites cannot be listed nobody knows what could be freed, so the
// kernel decides.
func TestPublishWithoutAListOfSites(t *testing.T) {
	home, unlisted := twoSites(t), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(unlisted, "sites"), nil, 0o644))
	r, notes := testRoom(t, unlisted)
	none := uint64(0)
	r.quotaFree = &none
	_, err := extractLinked(openHome(t, home), delta(t, 4, 5), testDomain, rid(5), Limits{}, nil, r, at(5))
	require.NoError(t, err)
	assert.Contains(t, fmt.Sprint(*notes), "sites")
	assert.Empty(t, r.removed)
}

// killedWhileFreeing runs do and stops it for good at the n-th point inside a
// freeing step, counted from 0. It reports whether it got there.
func killedWhileFreeing(t *testing.T, n int, do func()) (where string) {
	t.Helper()
	settleStep = func(name string) error {
		if name == "free assets" || name == "free objects" || name == "collect object" {
			if n--; n < 0 {
				where = name
				panic(errStopped) // nothing after it runs, as when killed
			}
		}
		return nil
	}
	defer func() {
		settleStep = func(string) error { return nil }
		if p := recover(); p != nil && p != any(errStopped) {
			panic(p)
		}
	}()
	do()
	return ""
}

// checkPromises looks at a site where a run was killed: a revision that does
// not say it is incomplete still has all its files, and previous leads to
// assets that are there.
func checkPromises(t *testing.T, home string) {
	t.Helper()
	s := openTestSite(t, home)
	require.NoError(t, s.openRevisions())
	for _, id := range revisionIDs(t, home) {
		m, err := readManifest(s.revisions, id+manifestSuffix, id)
		require.NoError(t, err)
		if _, err := s.releases.Lstat(id); err == nil || m.Incomplete {
			continue // not settled yet, or honest
		}
		for _, e := range m.Entries {
			if e.Key == "" {
				continue
			}
			if _, err := s.objects.Lstat(e.Key); err == nil {
				continue
			}
			body, err := s.dir.ReadFile("current/" + e.Path)
			require.NoError(t, err, "%s of revision %s", e.Path, id)
			require.Equal(t, e.Key, keyOf(e.Path, string(body)), "%s of revision %s", e.Path, id)
		}
	}
	assert.Equal(t, s.keptAssets.present, s.keptAssets.exists, "previous leads to assets that are gone")
}

func TestKilledWhileFreeing(t *testing.T) {
	built := twoSites(t)
	r, _ := testRoom(t, built)
	gain, err := r.reclaimable()
	require.NoError(t, err)
	free := deltaNeed - gain
	runs := map[string]struct {
		do func(t *testing.T, home string)
		// live is the version that is live in the end.
		live int
	}{
		"publish": {func(t *testing.T, home string) {
			require.Nil(t, publishDelta(t, home, 4, 5, free).Error)
		}, 5},
		"return": {func(t *testing.T, home string) {
			manifestsFail(t)
			answered(t, home, 5, at(5), Request{Op: OpRestore, ReleaseID: rid(3)}, nil)
		}, 3},
		"settle": {func(t *testing.T, home string) {
			if linkOf(t, home, "current") == "releases/"+rid(4) {
				deployed(t, home, 5, big(5))
			}
			manifestsFail(t)
			answered(t, home, 5, at(5), Request{Op: OpSettle}, nil)
		}, 0},
	}
	for name, run := range runs {
		t.Run(name, func(t *testing.T) {
			seen := map[string]bool{}
			for n := 0; ; n++ {
				require.Less(t, n, 100)
				home := t.TempDir()
				require.NoError(t, os.Mkdir(filepath.Join(home, "sites"), 0o755))
				for _, domain := range []string{testDomain, otherDomain} {
					require.NoError(t, os.Rename(filepath.Join(copyOfSite(t, filepath.Join(built, "sites", domain)), "."), filepath.Join(home, "sites", domain)))
				}
				was := writeBody
				where := killedWhileFreeing(t, n, func() { run.do(t, home) })
				writeBody = was
				if where == "" {
					break
				}
				seen[where] = true
				checkPromises(t, home)
				asOther(t, home, func() { checkPromises(t, home) })
				switch name {
				case "publish":
					resp := publishing(t, home, 5, 5, at(5), big(5))
					require.Nil(t, resp.Error)
				case "return":
					finished(t, home, 5, at(5), Request{Op: OpRestore, ReleaseID: rid(3)})
				}
				if run.live != 0 {
					finished(t, home, 5, at(5), Request{Op: OpActivate, ReleaseID: rid(run.live)})
				}
				finished(t, home, 5, at(5), Request{Op: OpSettle})
				asOther(t, home, func() {
					settled(t, home, 5, at(20))
					assert.Equal(t, big(14)["a.css"], bodyOf(t, inVersion(home, 14, "a.css")))
				})
				checkSites(t, home)
				// Nothing is left that no revision needs.
				_, freed, err := openTestSite(t, home).collectObjects()
				require.NoError(t, err)
				assert.Zero(t, freed, "%s %d", where, n)
			}
			assert.Equal(t, map[string]bool{"free assets": true, "free objects": true, "collect object": true}, seen)
		})
	}
}

func TestNodeFullRemovesNothing(t *testing.T) {
	home := twoSites(t)
	before := snapshot(t, filepath.Join(home, "sites"))
	none, free := uint64(0), uint64(0)
	small := uint64(16 << 10)
	for name, req := range map[string]Request{
		"no spare":        {Spare: &none, QuotaFree: &free},
		"spare too small": {Spare: &small},
	} {
		for kind, archive := range map[string]*os.File{"delta": delta(t, 4, 5), "full": archiveFile(t, zipOf(t, withIndex(big(5))...))} {
			req.Op, req.ReleaseID = OpExtract, rid(5)
			assert.Equal(t, &Response{NodeFull: true}, answered(t, home, 5, at(5), req, archive), name+", "+kind)
			assert.Equal(t, before, snapshot(t, filepath.Join(home, "sites")))
		}
	}
	copyBodyFails(t, syscall.ENOSPC)
	assert.Equal(t, &Response{NodeFull: true}, publishing(t, home, 5, 5, at(5), big(5)))
	assert.Equal(t, before, snapshot(t, filepath.Join(home, "sites")))
}

// A full archive needs room for what changed and one file more, not for the
// whole site again.
func TestFullArchiveNeedsRoomForWhatChanged(t *testing.T) {
	home := t.TempDir()
	body := strings.Repeat("0123456789abcdef", 4<<20/16)
	files := map[string]string{"changed.css": "1"}
	for i := range 10 {
		files[fmt.Sprintf("f%d.bin", i)] = body
	}
	publish(t, home, 5, 1, files)
	files["changed.css"] = "2"
	for _, f := range formats {
		archive := f.build(t, withIndex(files)...)
		run := func(spare uint64) *Response {
			return answered(t, home, 5, at(2), Request{Op: OpExtract, ReleaseID: rid(2), Spare: &spare}, archiveFile(t, archive))
		}
		before := snapshot(t, siteDir(home))
		assert.Equal(t, &Response{NodeFull: true}, run(4<<20-1), "not even one file fits")
		assert.Equal(t, before, snapshot(t, siteDir(home)))
		checkSite(t, home, 5)

		require.NotNil(t, run(4<<20+4*diskBlock).Extracted)
		assert.True(t, shared(t, home, "f9.bin"))
		finished(t, home, 5, at(2), Request{Op: OpDiscard, ReleaseID: rid(2)})
	}
}

func TestActivateOnAFullQuota(t *testing.T) {
	home := twoSites(t)
	require.Nil(t, publishing(t, home, 5, 5, at(5), big(5)).Error)
	was, calls := makeLink, 0
	t.Cleanup(func() { makeLink = was })
	makeLink = func(d *os.Root, target, name string) error {
		if calls++; calls == 1 || calls == 3 {
			return syscall.EDQUOT
		}
		return was(d, target, name)
	}
	resp := finished(t, home, 5, at(5), Request{Op: OpActivate, ReleaseID: rid(5)})
	assert.Equal(t, []string{rid(1)}, resp.Removed)
	require.Equal(t, &Links{Current: rid(4), PreviousAssets: rid(3)}, resp.Links)
	assert.Equal(t, "releases/"+rid(5), linkOf(t, home, "current"))

	// The assets are gone, and the undo works all the same.
	finished(t, home, 5, at(5), Request{Op: OpSetLinks, Links: resp.Links})
	finished(t, home, 5, at(5), Request{Op: OpDiscard, ReleaseID: rid(5)})
	assert.Equal(t, "releases/"+rid(4), linkOf(t, home, "current"))
	assert.Empty(t, linkOf(t, home, "previous"))
	assert.Equal(t, big(4)["a.css"], bodyOf(t, inVersion(home, 4, "a.css")))
	settled(t, home, 5, at(5))
	checkSites(t, home)
}

// A link to the volume that nothing is behind any more must not keep history
// from making room. Only the agent can say so, and never against the links to
// the versions.
func TestRoomWithALeftoverLink(t *testing.T) {
	for _, tc := range []struct {
		name           string
		noVolume, uses bool
		noRoot         bool
		goes           bool
	}{
		{"nothing there", true, false, false, true},
		{"not known", false, false, false, false},
		{"still used", true, true, false, false},
		{"used, and no release root", true, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := twoSites(t)
			var before map[string]string
			asOther(t, home, func() {
				setLink(t, home, managedLink, "/gone/releases")
				if tc.uses {
					require.NoError(t, os.Remove(filepath.Join(siteDir(home), linkPrevious)))
					setLink(t, home, linkPrevious, "managed/"+rid(10))
				}
				before = snapshot(t, siteDir(home))
			})
			onEveryWrite(t, func(bool) error { return syscall.EDQUOT })
			keep := 5
			resp, err := Run(openHome(t, home), Request{Op: OpExtract, Domain: testDomain, ReleaseID: rid(5), Keep: &keep, NoVolume: tc.noVolume, NoReleaseRoot: tc.noRoot},
				archiveFile(t, zipOf(t, withIndex(big(5))...)), at(20))
			require.NoError(t, err)
			require.NotNil(t, resp.Error)
			asOther(t, home, func() {
				if tc.goes {
					assert.Empty(t, revisionIDs(t, home))
				} else {
					assert.Equal(t, before, snapshot(t, siteDir(home)))
				}
			})
		})
	}
	// The settling makes room of its own.
	home := twoSites(t)
	asOther(t, home, func() { setLink(t, home, managedLink, "/gone/releases") })
	deployed(t, home, 5, big(5))
	copyBodyFails(t, syscall.EDQUOT)
	manifestsFail(t)
	keep := 5
	resp, err := Run(openHome(t, home), Request{Op: OpSettle, Domain: testDomain, Keep: &keep, NoVolume: true}, nil, at(20))
	require.NoError(t, err)
	assert.Contains(t, resp.Removed, otherDomain+"/"+rid(11))
}

// Nobody settles the site of a domain that left the account, so only making
// room gets to what a killed run was removing there.
func TestRoomTakesHalfRemovedAssets(t *testing.T) {
	home := twoSites(t)
	var left string
	asOther(t, home, func() {
		require.NoError(t, os.RemoveAll(filepath.Join(siteDir(home), assetsFolder)))
		require.NoError(t, os.RemoveAll(filepath.Join(siteDir(home), linkPrevious)))
		left = filepath.Join(siteDir(home), assetsFolder, tmpPrefix+rid(12))
		require.NoError(t, os.MkdirAll(left, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(left, "a.css"), make([]byte, 64<<10), 0o644))
	})
	r := newRoom(openHome(t, home), testDomain)
	require.NoError(t, r.plan(plannedAll))
	var freed uint64
	for _, step := range r.steps {
		if step.domain != otherDomain || step.id != "" {
			continue
		}
		done, n, err := r.take(step)
		require.NoError(t, err)
		assert.True(t, done)
		freed += n
	}
	assert.GreaterOrEqual(t, freed, uint64(64<<10))
	assert.NoDirExists(t, left)
	asOther(t, home, func() { checkSite(t, home, 5) })
}
