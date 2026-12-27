package sitefs

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// answered runs one operation of an account that keeps that many revisions.
func answered(t *testing.T, home string, keep int, now time.Time, req Request, archive *os.File) *Response {
	t.Helper()
	req.Keep = &keep
	if req.Op != OpUsage {
		req.Domain = testDomain
	}
	resp, err := Run(openHome(t, home), req, archive, now)
	require.NoError(t, err)
	return resp
}

// finished is answered for an operation that must succeed.
func finished(t *testing.T, home string, keep int, now time.Time, req Request) *Response {
	t.Helper()
	resp := answered(t, home, keep, now, req, nil)
	require.Nil(t, resp.Error)
	require.True(t, resp.Done)
	return resp
}

// publishing runs the first operation of a publish of version n.
func publishing(t *testing.T, home string, keep, n int, now time.Time, files map[string]string) *Response {
	t.Helper()
	return answered(t, home, keep, now, Request{Op: OpExtract, ReleaseID: rid(n)}, archiveFile(t, zipOf(t, withIndex(files)...)))
}

// publish runs the three operations of a publish of version n at time n.
func publish(t *testing.T, home string, keep, n int, files map[string]string) {
	t.Helper()
	resp := publishing(t, home, keep, n, at(n), files)
	require.Nil(t, resp.Error)
	require.NotNil(t, resp.Extracted)
	assert.Empty(t, resp.Unfinished)
	activateAndSettle(t, home, keep, n, at(n))
}

func activateAndSettle(t *testing.T, home string, keep, n int, now time.Time) {
	t.Helper()
	finished(t, home, keep, now, Request{Op: OpActivate, ReleaseID: rid(n)})
	assert.Empty(t, finished(t, home, keep, now, Request{Op: OpSettle}).Unfinished)
	checkSite(t, home, keep)
}

func goBackTo(t *testing.T, home string, keep, n int, now time.Time) {
	t.Helper()
	require.NotNil(t, finished(t, home, keep, now, Request{Op: OpRestore, ReleaseID: rid(n)}).Extracted)
	activateAndSettle(t, home, keep, n, now)
}

// listed describes the versions of a list, each as its number and marks.
func listed(t *testing.T, resp *Response) string {
	t.Helper()
	var got []string
	for _, r := range resp.Releases {
		var n int
		_, err := fmt.Sscanf(r.ID, "%x-", &n)
		require.NoError(t, err)
		mark := fmt.Sprint(n)
		for _, m := range []struct {
			set  bool
			name string
		}{{r.Live, " live"}, {r.Previous, " previous"}, {r.Incomplete, " incomplete"}} {
			if m.set {
				mark += m.name
			}
		}
		got = append(got, mark)
	}
	return strings.Join(got, ", ")
}

func numbered(n int) map[string]string {
	return map[string]string{"a.css": fmt.Sprintf("a%d", n), "same.css": "same"}
}

func TestRunRevisionsCycle(t *testing.T) {
	home := t.TempDir()
	want := map[int]map[string]string{}
	for n := 1; n <= 3; n++ {
		publish(t, home, 5, n, numbered(n))
		want[n] = snapshot(t, inVersion(home, n, ""))
	}
	before := snapshot(t, siteDir(home))
	resp := finished(t, home, 5, at(4), Request{Op: OpList})
	assert.Equal(t, "3 live, 2 previous, 1", listed(t, resp))
	assert.Empty(t, resp.Unfinished)
	assert.Equal(t, before, snapshot(t, siteDir(home)), "a list changes nothing")
	two := resp.Releases[1]
	assert.True(t, at(2).Equal(two.CreatedAt), two.CreatedAt)
	assert.Equal(t, 3, two.Files)
	assert.Equal(t, uint64(11), two.Bytes)
	assert.Equal(t, uint64(2), two.Stored, "only what changed")
	assert.Zero(t, resp.Releases[0].Stored)

	goBackTo(t, home, 5, 1, at(5))
	assert.Equal(t, want[1], snapshot(t, inVersion(home, 1, "")))
	assert.Equal(t, "1 live, 3 previous, 2", listed(t, finished(t, home, 5, at(5), Request{Op: OpList})))

	finished(t, home, 5, at(6), Request{Op: OpDeleteRelease, ReleaseID: rid(3)})
	checkSite(t, home, 5)
	assert.Equal(t, "1 live, 2 previous", listed(t, finished(t, home, 5, at(6), Request{Op: OpList})))
	assert.NoFileExists(t, objectPath(home, "a.css", "a3"))
	goBackTo(t, home, 5, 2, at(7))
	assert.Equal(t, want[2], snapshot(t, inVersion(home, 2, "")))
	goBackTo(t, home, 5, 1, at(8))
	assert.Equal(t, want[1], snapshot(t, inVersion(home, 1, "")))
}

func TestInspectWithRevisions(t *testing.T) {
	const config = "not_found = \"index.html\"\n"
	home := t.TempDir()
	assert.Equal(t, &Response{Done: true}, answered(t, home, 5, at(1), Request{Op: OpInspect}, nil), "no site")
	resp := answered(t, home, 5, at(1), Request{Op: OpExtract, ReleaseID: rid(1)}, archiveFile(t, zipOf(t,
		file("index.html", "index"), file("b.html", "b"), file("a.css", "a1"), file("pidgin.toml", config))))
	require.Nil(t, resp.Error)
	activateAndSettle(t, home, 5, 1, at(1))
	publish(t, home, 5, 2, numbered(2))
	publish(t, home, 5, 3, numbered(3))

	live := finished(t, home, 5, at(4), Request{Op: OpInspect}).Release
	require.NotNil(t, live)
	assert.Equal(t, rid(3), live.ID)
	assert.True(t, live.Live)
	one := finished(t, home, 5, at(4), Request{Op: OpInspect, ReleaseID: rid(1)}).Release
	require.NotNil(t, one)
	assert.True(t, at(1).Equal(one.CreatedAt))
	one.CreatedAt = time.Time{}
	assert.Equal(t, &Release{ID: rid(1), Files: 3, Bytes: 8, Config: []byte(config), HTMLFiles: 2, Revision: true, Stored: 3}, one)
	assert.True(t, finished(t, home, 5, at(4), Request{Op: OpInspect, ReleaseID: rid(2)}).Release.Previous)

	// One restored and not switched to yet is still the revision.
	finished(t, home, 5, at(5), Request{Op: OpRestore, ReleaseID: rid(1)})
	again := finished(t, home, 5, at(5), Request{Op: OpInspect, ReleaseID: rid(1)}).Release
	assert.True(t, at(1).Equal(again.CreatedAt), "it must not pass for a new version")
	assert.Equal(t, "3 live, 2 previous, 1", listed(t, finished(t, home, 5, at(5), Request{Op: OpList})))
}

func TestDiscardKeepsRevision(t *testing.T) {
	home := t.TempDir()
	publish(t, home, 5, 1, numbered(1))
	publish(t, home, 5, 2, numbered(2))
	before := snapshot(t, siteDir(home))
	discard := func(n int) *Response {
		return answered(t, home, 5, at(3), Request{Op: OpDiscard, ReleaseID: rid(n)}, nil)
	}
	finished(t, home, 5, at(3), Request{Op: OpRestore, ReleaseID: rid(1)})
	assert.Equal(t, &Response{Done: true}, discard(1))
	assert.Equal(t, before, snapshot(t, siteDir(home)))
	checkSite(t, home, 5)

	require.Nil(t, publishing(t, home, 5, 3, at(3), numbered(3)).Error)
	assert.Equal(t, &Response{Done: true}, discard(3))
	assert.Equal(t, &Response{Done: true}, discard(3), "gone already")
	assert.Equal(t, before, snapshot(t, siteDir(home)))

	resp := discard(2)
	require.NotNil(t, resp.Error)
	assert.Equal(t, CodeReleaseLive, resp.Error.Code)
	assert.Equal(t, before, snapshot(t, siteDir(home)))

	// The version replaced has files nothing else holds until it is settled.
	deployed(t, home, 4, numbered(4))
	discard(2)
	assert.Equal(t, "a2", bodyOf(t, inVersion(home, 2, "a.css")))
	assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "previous"))

	assert.Equal(t, &Response{Done: true}, answered(t, t.TempDir(), 5, at(1), Request{Op: OpDiscard, ReleaseID: rid(1)}, nil))
}

func TestInspectRetired(t *testing.T) {
	home := t.TempDir()
	for n := 1; n <= 3; n++ {
		publish(t, home, 1, n, numbered(n))
	}
	inspect := func(n int) *Response {
		return answered(t, home, 1, at(4), Request{Op: OpInspect, ReleaseID: rid(n)}, nil)
	}
	assert.Equal(t, &Response{Done: true, Retired: true}, inspect(1))
	assert.False(t, inspect(2).Retired)
	assert.False(t, inspect(3).Retired)
	unknown := inspect(9)
	require.NotNil(t, unknown.Error)
	assert.Equal(t, CodeReleaseMissing, unknown.Error.Code)
	assert.False(t, unknown.Retired)
	assert.Empty(t, unknown.Unfinished)

	// Without revisions too.
	publish(t, home, 0, 4, numbered(4))
	assert.True(t, answered(t, home, 0, at(4), Request{Op: OpInspect, ReleaseID: rid(3)}, nil).Retired)

	t.Run("objects closed", func(t *testing.T) {
		home := t.TempDir()
		for n := 1; n <= 3; n++ {
			publish(t, home, 1, n, numbered(n))
		}
		closeFolder(t, objectsDir(home), 0)
		resp := answered(t, home, 1, at(4), Request{Op: OpInspect, ReleaseID: rid(1)}, nil)
		assert.True(t, resp.Retired, "revisions/ says that it is no revision")
		assert.Contains(t, resp.Unfinished, objectsFolder)
		assert.False(t, answered(t, home, 1, at(4), Request{Op: OpInspect, ReleaseID: rid(2)}, nil).Retired)
	})

	// A folder left of it is not offered, and neither is it new.
	addVersion(t, home, rid(1), at(4), "")
	assert.True(t, inspect(1).Retired)
	assert.NotContains(t, listed(t, finished(t, home, 0, at(4), Request{Op: OpList})), "1")

	// A history that cannot be read stops nothing.
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), historyName)))
	require.NoError(t, os.Mkdir(filepath.Join(siteDir(home), historyName), 0o755))
	lost := inspect(3)
	require.NotNil(t, lost.Error)
	assert.Equal(t, CodeReleaseMissing, lost.Error.Code)
	assert.Contains(t, lost.Unfinished, historyName)
}

func TestRepeatedPublishOfAReplacedVersion(t *testing.T) {
	refused := func(t *testing.T, home string, keep, n int) {
		t.Helper()
		before := linkOf(t, home, "current")
		resp := publishing(t, home, keep, n, at(5), numbered(n))
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeReleaseMissing, resp.Error.Code)
		assert.NoDirExists(t, inVersion(home, n, ""))
		assert.Equal(t, before, linkOf(t, home, "current"))
	}
	for _, keep := range []int{0, 1, 5} {
		t.Run(fmt.Sprint(keep), func(t *testing.T) {
			home := t.TempDir()
			for n := 1; n <= 3; n++ {
				publish(t, home, keep, n, numbered(n))
			}
			for n := 1; n <= 2; n++ {
				refused(t, home, keep, n)
			}
			// The live one, and one that never went live, answer as before.
			assert.Equal(t, 3, publishing(t, home, keep, 3, at(5), numbered(3)).Extracted.Files)
			for range 2 {
				assert.Equal(t, 3, publishing(t, home, keep, 4, at(5), numbered(4)).Extracted.Files)
			}
		})
	}
	t.Run("not settled yet", func(t *testing.T) {
		home := t.TempDir()
		publish(t, home, 5, 1, numbered(1))
		deployed(t, home, 2, numbered(2))
		refused(t, home, 5, 1)
	})
	t.Run("settling fails", func(t *testing.T) {
		home := t.TempDir()
		publish(t, home, 5, 1, numbered(1))
		deployed(t, home, 2, numbered(2))
		stopEverySettling(t, "move")
		resp := publishing(t, home, 5, 1, at(3), numbered(1))
		require.NotNil(t, resp.Error)
		assert.Contains(t, resp.Unfinished, errStopped.Error())
		assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "current"))
	})
	t.Run("restored and not switched to", func(t *testing.T) {
		home := t.TempDir()
		publish(t, home, 5, 1, numbered(1))
		publish(t, home, 5, 2, numbered(2))
		finished(t, home, 5, at(3), Request{Op: OpRestore, ReleaseID: rid(1)})
		resp := publishing(t, home, 5, 1, at(3), numbered(1))
		require.NotNil(t, resp.Error)
	})
}

func stopEverySettling(t *testing.T, name string) {
	t.Helper()
	settleStep = func(step string) error {
		if step == name {
			return errStopped
		}
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
}

func TestRemoveWithRevisions(t *testing.T) {
	base := func() string {
		home := t.TempDir()
		publish(t, home, 5, 1, map[string]string{hashedJS: "js", "a.css": "a1"})
		publish(t, home, 5, 2, numbered(2))
		publish(t, home, 5, 3, map[string]string{hashedJS: "js3"})
		publish(t, home, 5, 4, numbered(4))
		require.DirExists(t, filepath.Join(siteDir(home), "assets", rid(3)))
		for _, p := range []string{
			tmpPrefix + historyName, "revisions/.tmp-" + rid(1) + manifestSuffix, "revisions/objects/.tmp-copy",
			"assets/.tmp-copy", "releases/.tmp-" + rid(9) + manifestSuffix, "releases/" + rid(8) + manifestSuffix,
		} {
			require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), p), nil, 0o644))
		}
		return home
	}()
	build := func(t *testing.T) string { return copyOfSite(t, base) }
	t.Run("all ours", func(t *testing.T) {
		home := build(t)
		assert.Equal(t, &Response{Done: true}, answered(t, home, 5, at(5), Request{Op: OpRemove}, nil))
		assert.Empty(t, entries(t, filepath.Join(home, "sites")))
		assert.Equal(t, &Response{Done: true}, answered(t, home, 5, at(5), Request{Op: OpRemove}, nil), "gone already")
	})
	for _, mine := range []string{
		"revisions/mine.txt", "revisions/objects/mine.txt", "assets/mine/x", "mine.txt", "releases/mine.txt",
		"revisions/" + rid(7) + manifestSuffix + "/x", "revisions/objects/" + strings.Repeat("a", 64) + "/x",
	} {
		t.Run(mine, func(t *testing.T) {
			home := build(t)
			p := filepath.Join(siteDir(home), mine)
			require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
			require.NoError(t, os.WriteFile(p, []byte("mine"), 0o644))
			finished(t, home, 5, at(5), Request{Op: OpRemove})
			want := map[string]string{mine: "mine"}
			for d := filepath.Dir(mine); ; d = filepath.Dir(d) {
				want[d] = "/"
				if d == "." {
					break
				}
			}
			assert.Equal(t, want, snapshot(t, siteDir(home)))
		})
	}
	t.Run("a link in place of revisions", func(t *testing.T) {
		home, outside := build(t), t.TempDir()
		require.NoError(t, os.Rename(revisionsDir(home), filepath.Join(outside, "r")))
		require.NoError(t, os.Symlink(filepath.Join(outside, "r"), revisionsDir(home)))
		before := snapshot(t, outside)
		finished(t, home, 5, at(5), Request{Op: OpRemove})
		assert.Equal(t, []string{"revisions"}, entries(t, siteDir(home)))
		assert.Equal(t, before, snapshot(t, outside))
	})
	t.Run("refused", func(t *testing.T) {
		home := build(t)
		require.NoError(t, os.MkdirAll(inVersion(home, 6, "")+".toml", 0o755))
		before := snapshot(t, siteDir(home))
		require.NotNil(t, answered(t, home, 5, at(5), Request{Op: OpRemove}, nil).Error)
		assert.Equal(t, before, snapshot(t, siteDir(home)))
	})
}

// The customer can close any folder. What can be read counts all the same.
func TestUsageGoesPastClosedFolders(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	open := t.TempDir()
	publish(t, open, 5, 1, map[string]string{"a.css": "a1", hashedJS: "js"})
	publish(t, open, 5, 2, map[string]string{"a.css": "a2"})
	other := filepath.Join(open, "sites", "other.example")
	require.NoError(t, os.CopyFS(other, os.DirFS(siteDir(open))))
	all := finished(t, open, 5, at(9), Request{Op: OpUsage}).Usage
	require.Equal(t, 2, all.Revisions)
	for name, tc := range map[string]struct {
		path      string
		revisions int
	}{
		"site":      {"sites/other.example", 1},
		"revisions": {"sites/other.example/revisions", 1},
		"objects":   {"sites/other.example/revisions/objects", 2},
		"assets":    {"sites/other.example/assets", 2},
		"in assets": {"sites/other.example/assets/" + rid(1), 2},
		"sites":     {"sites", 0},
	} {
		t.Run(name, func(t *testing.T) {
			closeFolder(t, filepath.Join(open, tc.path), 0)
			resp := finished(t, open, 5, at(9), Request{Op: OpUsage})
			require.NotNil(t, resp.Usage)
			assert.Equal(t, tc.revisions, resp.Usage.Revisions)
			assert.Less(t, resp.Usage.Bytes, all.Bytes)
			assert.Contains(t, resp.Unfinished, tc.path)
			assert.Contains(t, resp.Unfinished, "permission denied")
		})
	}
}

func TestUsageCountsInodesOnce(t *testing.T) {
	home := t.TempDir()
	usage := func() *Usage {
		resp := finished(t, home, 5, at(9), Request{Op: OpUsage})
		require.Equal(t, &Response{Done: true, Usage: resp.Usage}, resp)
		return resp.Usage
	}
	assert.Equal(t, &Usage{}, usage(), "no sites")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "sites", "not a site"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, "sites", "x.example"), nil, 0o644))

	js := strings.Repeat("j", 1000)
	publish(t, home, 5, 1, map[string]string{hashedJS: js, "a.css": "a1"})
	assert.Equal(t, &Usage{}, usage(), "the live version is no revision")
	publish(t, home, 5, 2, map[string]string{"a.css": "a2"})
	asset := filepath.Join(siteDir(home), "assets", rid(1), hashedJS)
	require.True(t, os.SameFile(statOf(t, asset), statOf(t, objectPath(home, hashedJS, js))))
	manifest := func(n int) uint64 {
		return uint64(statOf(t, filepath.Join(revisionsDir(home), rid(n)+manifestSuffix)).Size())
	}
	one := manifest(1) + 1002
	require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), "mine.txt"), []byte("mine"), 0o644))
	assert.Equal(t, &Usage{Revisions: 1, Bytes: one}, usage())

	// Another site, without revisions but with kept assets.
	other := filepath.Join(home, "sites", "other.example")
	require.NoError(t, os.MkdirAll(filepath.Join(other, "assets", rid(5), "assets"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(other, "assets", rid(5), hashedJS), []byte("12345"), 0o644))
	before := snapshot(t, home)
	assert.Equal(t, &Usage{Revisions: 1, Bytes: one + 5}, usage())
	assert.Equal(t, before, snapshot(t, home))

	// What is not ours counts for nothing.
	require.NoError(t, os.Symlink(revisionsDir(home), filepath.Join(other, "revisions")))
	assert.Equal(t, &Usage{Revisions: 1, Bytes: one + 5}, usage())
}

func TestDamagedRevisionDoesNotBlockPublish(t *testing.T) {
	home := t.TempDir()
	for n := 1; n <= 3; n++ {
		publish(t, home, 5, n, numbered(n))
	}
	require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(2)+manifestSuffix), []byte("junk"), 0o644))
	list := finished(t, home, 5, at(4), Request{Op: OpList})
	assert.Equal(t, "3 live, 1 previous, 2 incomplete", listed(t, list))
	assert.Equal(t, Release{ID: rid(2), Revision: true, Incomplete: true}, list.Releases[2])
	resp := finished(t, home, 5, at(4), Request{Op: OpInspect, ReleaseID: rid(2)})
	assert.Equal(t, &Release{ID: rid(2), Revision: true, Incomplete: true}, resp.Release)
	assert.Contains(t, resp.Unfinished, errManifestDamaged.Error())

	require.Nil(t, publishing(t, home, 5, 4, at(4), numbered(4)).Error)
	finished(t, home, 5, at(4), Request{Op: OpActivate, ReleaseID: rid(4)})
	finished(t, home, 5, at(4), Request{Op: OpSettle})
	assert.Equal(t, "a4", bodyOf(t, inVersion(home, 4, "a.css")))
	assert.Equal(t, uint64(1), linksOf(t, inVersion(home, 4, "same.css")))
	assert.Equal(t, "4 live, 3 previous, 1, 2 incomplete", listed(t, finished(t, home, 5, at(4), Request{Op: OpList})))

	// The customer reads what is wrong, the log why.
	refused := answered(t, home, 5, at(5), Request{Op: OpRestore, ReleaseID: rid(2)}, nil)
	require.NotNil(t, refused.Error)
	assert.Equal(t, CodeReleaseMissing, refused.Error.Code)
	assert.NotContains(t, refused.Error.Message, "manifest")
	assert.Contains(t, refused.Unfinished, errManifestDamaged.Error())

	finished(t, home, 5, at(5), Request{Op: OpDeleteRelease, ReleaseID: rid(2)})
	checkSite(t, home, 5)
	assert.Equal(t, "4 live, 3 previous, 1", listed(t, finished(t, home, 5, at(5), Request{Op: OpList})))
}

// What only the customer can put right makes every settling fail.
func TestPublishWhileSettlingFails(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt func(t *testing.T, home string)
		mend    func(t *testing.T, home string)
		list    string
	}{
		"a file nobody may read": {
			func(t *testing.T, home string) { require.NoError(t, os.Chmod(inVersion(home, 2, "a.css"), 0)) },
			func(t *testing.T, home string) { require.NoError(t, os.RemoveAll(inVersion(home, 2, ""))) },
			"3 live, 2 previous, 1",
		},
		"a link in place of revisions": {
			func(t *testing.T, home string) {
				require.NoError(t, os.Rename(revisionsDir(home), revisionsDir(home)+"-mine"))
				require.NoError(t, os.Symlink("revisions-mine", revisionsDir(home)))
			},
			func(t *testing.T, home string) {
				require.NoError(t, os.Remove(revisionsDir(home)))
				require.NoError(t, os.Rename(revisionsDir(home)+"-mine", revisionsDir(home)))
			},
			"3 live, 2 previous",
		},
		"too many manifests": {
			func(t *testing.T, home string) {
				for n := range maxManifests {
					require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(100+n)+manifestSuffix), nil, 0o644))
				}
			},
			func(t *testing.T, home string) {
				for n := range maxManifests {
					require.NoError(t, os.Remove(filepath.Join(revisionsDir(home), rid(100+n)+manifestSuffix)))
				}
			},
			"3 live",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "a file nobody may read" && os.Geteuid() == 0 {
				t.Skip("root reads every file")
			}
			home := t.TempDir()
			publish(t, home, 5, 1, numbered(1))
			publish(t, home, 5, 2, numbered(2))
			deployed(t, home, 3, numbered(3))
			c.breakIt(t, home)

			keep := 5
			resp, err := Run(openHome(t, home), Request{Op: OpRestore, Domain: testDomain, ReleaseID: rid(1), Keep: &keep}, nil, at(4))
			assert.True(t, err != nil || resp.Error != nil, "going back stops")
			assert.NoDirExists(t, inVersion(home, 1, ""))
			list := finished(t, home, 5, at(4), Request{Op: OpList})
			assert.Equal(t, c.list, listed(t, list))
			assert.Equal(t, c.list == "3 live, 2 previous, 1", list.Unfinished == "", list.Unfinished)
			assert.Equal(t, rid(3), finished(t, home, 5, at(4), Request{Op: OpInspect}).Release.ID)

			resp = publishing(t, home, 5, 4, at(4), numbered(4))
			require.Nil(t, resp.Error)
			require.NotNil(t, resp.Extracted)
			assert.Contains(t, resp.Unfinished, "settle sites/"+testDomain)
			finished(t, home, 5, at(4), Request{Op: OpActivate, ReleaseID: rid(4)})
			assert.Equal(t, "a4", bodyOf(t, inVersion(home, 4, "a.css")))
			// Version 2 was never settled, and is replaced all the same.
			again := publishing(t, home, 5, 2, at(4), numbered(2))
			require.NotNil(t, again.Error)
			assert.Equal(t, CodeReleaseMissing, again.Error.Code)

			c.mend(t, home)
			finished(t, home, 5, at(5), Request{Op: OpSettle})
			finished(t, home, 5, at(9), Request{Op: OpSettle}) // the versions never settled go too
			checkSite(t, home, 5)
		})
	}
}

func TestSettleAnswersItsError(t *testing.T) {
	build := func(t *testing.T) string {
		home := t.TempDir()
		for n := 1; n <= 3; n++ {
			publish(t, home, 5, n, numbered(n))
		}
		// A version that never went live, with a folder of the customer in
		// place of its settings, stops the last step.
		addVersion(t, home, rid(7), at(0), "")
		require.NoError(t, os.MkdirAll(inVersion(home, 7, "")+".toml", 0o755))
		return home
	}
	for _, op := range []string{OpSettle, OpPrune} {
		t.Run(op, func(t *testing.T) {
			home := build(t)
			resp := answered(t, home, 1, at(9), Request{Op: op}, nil)
			require.NotNil(t, resp.Error)
			assert.Equal(t, CodePathConflict, resp.Error.Code)
			assert.False(t, resp.Done)
			assert.Equal(t, []string{rid(1)}, resp.Removed, "gone all the same")
			assert.Contains(t, resp.Unfinished, "step expire")

			require.NoError(t, os.Remove(inVersion(home, 7, "")+".toml"))
			assert.Equal(t, &Response{Done: true}, answered(t, home, 1, at(9), Request{Op: op}, nil))
		})
	}
	t.Run("failure", func(t *testing.T) {
		home := build(t)
		stopEverySettling(t, "trim objects")
		keep := 1
		_, err := Run(openHome(t, home), Request{Op: OpSettle, Domain: testDomain, Keep: &keep}, nil, at(9))
		require.ErrorIs(t, err, errStopped)
		assert.Contains(t, err.Error(), rid(1), "it is gone all the same")
	})
}

func TestRestoreSettlesFirst(t *testing.T) {
	home := t.TempDir()
	for n := 1; n <= 6; n++ {
		publish(t, home, 5, n, numbered(n))
	}
	want := snapshotOfRevision(t, home, 1)
	deployed(t, home, 7, numbered(7))
	goBackTo(t, home, 5, 1, at(8))
	assert.Equal(t, want, filesOf(t, home, 1), "making 6 a revision did not cost the oldest")
	assert.Equal(t, "1 live, 7 previous, 6, 5, 4, 3", listed(t, finished(t, home, 5, at(8), Request{Op: OpList})))

	// Without revisions there is nothing to go back to, also before the
	// version replaced is settled.
	home = t.TempDir()
	publish(t, home, 0, 1, numbered(1))
	deployed(t, home, 2, numbered(2))
	resp := answered(t, home, 0, at(3), Request{Op: OpRestore, ReleaseID: rid(1)}, nil)
	require.NotNil(t, resp.Error)
	assert.Equal(t, CodeReleaseMissing, resp.Error.Code)
	checkSite(t, home, 0)

	home = twoVersions(t)
	deployed(t, home, 3, numbered(3))
	stopEverySettling(t, "move")
	keep := 5
	_, err := Run(openHome(t, home), Request{Op: OpRestore, Domain: testDomain, ReleaseID: rid(1), Keep: &keep}, nil, at(4))
	require.ErrorIs(t, err, errStopped)
	assert.NoDirExists(t, inVersion(home, 1, ""))
}

func TestRestoreAsksAndAccepts(t *testing.T) {
	home := twoVersions(t)
	edit(t, home, 2, "b.css", "edited")
	resp := answered(t, home, 5, at(3), Request{Op: OpRestore, ReleaseID: rid(1)}, nil)
	require.NotNil(t, resp.Error)
	assert.Equal(t, CodeRevisionIncomplete, resp.Error.Code)
	assert.Equal(t, []string{"b.css"}, resp.Error.Paths)
	assert.Equal(t, "2 live, 1 previous incomplete", listed(t, finished(t, home, 5, at(3), Request{Op: OpList})))
	finished(t, home, 5, at(3), Request{Op: OpRestore, ReleaseID: rid(1), Accept: true})
	activateAndSettle(t, home, 5, 1, at(3))
	assert.Equal(t, "edited", bodyOf(t, inVersion(home, 1, "b.css")))
}

// A stopped settling leaves the version replaced both a folder and a revision.
func TestListWhileNotSettled(t *testing.T) {
	for _, step := range []string{"move", "ready", "aside", "link", "old"} {
		t.Run(step, func(t *testing.T) {
			home := t.TempDir()
			publish(t, home, 5, 1, numbered(1))
			publish(t, home, 5, 2, numbered(2))
			deployed(t, home, 3, numbered(3))
			stopBefore(t, home, 5, at(3), step)
			before := snapshot(t, siteDir(home))
			list := finished(t, home, 5, at(3), Request{Op: OpList})
			assert.Equal(t, "3 live, 2 previous, 1", listed(t, list))
			two := finished(t, home, 5, at(3), Request{Op: OpInspect, ReleaseID: rid(2)}).Release
			assert.True(t, two.Previous)
			assert.Equal(t, 3, two.Files)
			assert.Equal(t, before, snapshot(t, siteDir(home)))
		})
	}
	// A switch stopped halfway: previous leads to the live version.
	home := t.TempDir()
	publish(t, home, 5, 1, numbered(1))
	publish(t, home, 5, 2, numbered(2))
	setLink(t, home, "previous", "releases/"+rid(2))
	assert.Equal(t, "2 live, 1 previous", listed(t, finished(t, home, 5, at(3), Request{Op: OpList})))
	assert.False(t, finished(t, home, 5, at(3), Request{Op: OpInspect}).Release.Previous)
}

func TestListIsBoundedWithRevisions(t *testing.T) {
	home := t.TempDir()
	publish(t, home, 5, 1, numbered(1))
	publish(t, home, 5, 2, numbered(2))
	for n := range maxListed + 5 {
		addVersion(t, home, rid(100+n), at(3), "")
	}
	list := finished(t, home, 5, at(3), Request{Op: OpList})
	assert.Len(t, list.Releases, maxListed)
	assert.Equal(t, rid(1), list.Releases[maxListed-1].ID)
}

func TestDeleteReleaseWithRevisions(t *testing.T) {
	remove := func(t *testing.T, home string, keep, n int) *Response {
		t.Helper()
		return answered(t, home, keep, at(9), Request{Op: OpDeleteRelease, ReleaseID: rid(n)}, nil)
	}
	t.Run("live", func(t *testing.T) {
		home := twoVersions(t)
		before := snapshot(t, siteDir(home))
		resp := remove(t, home, 5, 2)
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeReleaseLive, resp.Error.Code)
		assert.Equal(t, before, snapshot(t, siteDir(home)))
	})
	t.Run("both", func(t *testing.T) {
		home := twoVersions(t)
		finished(t, home, 5, at(3), Request{Op: OpRestore, ReleaseID: rid(1)})
		assert.Equal(t, &Response{Done: true}, remove(t, home, 5, 1))
		checkSite(t, home, 5)
		assert.Equal(t, "2 live", listed(t, finished(t, home, 5, at(9), Request{Op: OpList})))
		assert.Empty(t, objectNames(t, home))
		assert.True(t, answered(t, home, 5, at(9), Request{Op: OpInspect, ReleaseID: rid(1)}, nil).Retired)
		assert.Equal(t, &Response{Done: true}, remove(t, home, 5, 1), "gone already")
	})
	// The version replaced holds what older revisions need until it is
	// settled, and one deleted makes the place it takes.
	t.Run("not settled", func(t *testing.T) {
		for _, n := range []int{6, 3} {
			home := t.TempDir()
			for n := 1; n <= 6; n++ {
				publish(t, home, 5, n, numbered(n))
			}
			deployed(t, home, 7, map[string]string{"a.css": "a7"})
			assert.Equal(t, &Response{Done: true}, remove(t, home, 5, n))
			checkSite(t, home, 5)
			assert.Len(t, revisionIDs(t, home), 5)
			assert.False(t, revisionOf(t, home, 1).Incomplete)
			assert.FileExists(t, objectPath(home, "same.css", "same"))
		}
	})
	// Older revisions may need files of the version replaced, so it goes only
	// once it is settled.
	t.Run("not settled and settling fails once", func(t *testing.T) {
		for _, step := range []string{"begin", "manifest", "link"} {
			home := t.TempDir()
			publish(t, home, 5, 1, numbered(1))
			publish(t, home, 5, 2, numbered(2))
			deployed(t, home, 3, map[string]string{"a.css": "a3"})
			stopEverySettling(t, step)
			keep := 5
			_, err := Run(openHome(t, home), Request{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: rid(2), Keep: &keep}, nil, at(9))
			require.ErrorIs(t, err, errStopped)
			settleStep = func(string) error { return nil }
			assert.Contains(t, listed(t, finished(t, home, 5, at(9), Request{Op: OpList})), "2 previous", "nothing is deleted")
			assert.Equal(t, &Response{Done: true}, remove(t, home, 5, 2))
			checkSite(t, home, 5)
			assert.False(t, revisionOf(t, home, 1).Incomplete)
		}
	})
	t.Run("another while settling fails", func(t *testing.T) {
		home := t.TempDir()
		for n := 1; n <= 3; n++ {
			publish(t, home, 5, n, numbered(n))
		}
		deployed(t, home, 4, map[string]string{"a.css": "a4"})
		closeFolder(t, inVersion(home, 3, "same.css"), 0)
		resp := remove(t, home, 5, 1)
		require.Nil(t, resp.Error)
		assert.Contains(t, resp.Unfinished, "permission denied")
		assert.Equal(t, []string{rid(2), rid(3)}, revisionIDsAnd(t, home, 3))
		require.NoError(t, os.Chmod(inVersion(home, 3, "same.css"), 0o644))
		finished(t, home, 5, at(9), Request{Op: OpSettle})
		checkSite(t, home, 5)
		assert.False(t, revisionOf(t, home, 2).Incomplete)
	})
	t.Run("another while settling fails once", func(t *testing.T) {
		home := twoVersions(t)
		failed := false
		settleStep = func(step string) error {
			if step == "trim" && !failed {
				failed = true
				return errStopped
			}
			return nil
		}
		t.Cleanup(func() { settleStep = func(string) error { return nil } })
		assert.Contains(t, remove(t, home, 5, 1).Unfinished, errStopped.Error())
	})
	// What the customer reads is why the version is still there.
	t.Run("refused by the disk", func(t *testing.T) {
		home := twoVersions(t)
		addVersion(t, home, rid(4), at(9), "")
		for n := range maxManifests {
			require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(100+n)+manifestSuffix), nil, 0o644))
		}
		closeFolder(t, releasesDir(home), 0o555)
		keep := 5
		_, err := Run(openHome(t, home), Request{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: rid(4), Keep: &keep}, nil, at(9))
		requireFailure(t, err)
		require.ErrorIs(t, err, fs.ErrPermission)
		assert.Contains(t, err.Error(), "manifests of earlier versions", "the log has both")
	})
	t.Run("without a live version", func(t *testing.T) {
		home := twoVersions(t)
		require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
		remove(t, home, 5, 1)
		assert.Empty(t, revisionIDs(t, home))
		assert.Empty(t, objectNames(t, home))
	})
	// Nothing is settled then, so older revisions still need its files.
	t.Run("not settled without a live version", func(t *testing.T) {
		home := twoVersions(t)
		deployed(t, home, 3, map[string]string{"a.css": "a3"})
		require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
		keep := 5
		_, err := Run(openHome(t, home), Request{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: rid(2), Keep: &keep}, nil, at(9))
		requireFailure(t, err)
		assert.DirExists(t, inVersion(home, 2, ""))
		assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "previous"))
	})
	t.Run("a folder in place of the manifest", func(t *testing.T) {
		home := twoVersions(t)
		mine := filepath.Join(revisionsDir(home), rid(4)+manifestSuffix, "mine")
		require.NoError(t, os.MkdirAll(mine, 0o755))
		resp := remove(t, home, 5, 4)
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodePathConflict, resp.Error.Code)
		assert.DirExists(t, mine)
	})
}

// revisionIDsAnd is revisionIDs with version n, which is not settled and has a
// manifest only if settling got that far.
func revisionIDsAnd(t *testing.T, home string, n int) []string {
	t.Helper()
	ids := append(revisionIDs(t, home), rid(n))
	slices.Sort(ids)
	return slices.Compact(ids)
}

// Assets kept for open pages must not stop a publish when the customer makes
// their folder useless.
func TestUnusableAssetsStopNoPublish(t *testing.T) {
	for name, c := range map[string]struct {
		breakIt, mend func(t *testing.T, assets string)
	}{
		"closed": {
			func(t *testing.T, assets string) { closeFolder(t, assets, 0) },
			func(t *testing.T, assets string) { require.NoError(t, os.Chmod(assets, 0o755)) },
		},
		"a file": {
			func(t *testing.T, assets string) {
				require.NoError(t, os.RemoveAll(assets))
				require.NoError(t, os.WriteFile(assets, []byte("mine"), 0o644))
			},
			func(t *testing.T, assets string) { require.NoError(t, os.Remove(assets)) },
		},
		"a link": {
			func(t *testing.T, assets string) {
				require.NoError(t, os.Rename(assets, assets+"-mine"))
				require.NoError(t, os.Symlink("assets-mine", assets))
			},
			func(t *testing.T, assets string) { require.NoError(t, os.Remove(assets)) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			publish(t, home, 5, 1, map[string]string{hashedJS: "js"})
			publish(t, home, 5, 2, numbered(2))
			links := func() []string { return []string{linkOf(t, home, "current"), linkOf(t, home, "previous")} }
			was := links()
			require.Equal(t, "assets/"+rid(1), was[1])
			assets := filepath.Join(siteDir(home), "assets")
			c.breakIt(t, assets)

			list := finished(t, home, 5, at(3), Request{Op: OpList})
			assert.Equal(t, "2 live, 1 previous", listed(t, list))
			assert.Contains(t, list.Unfinished, "assets")
			live := finished(t, home, 5, at(3), Request{Op: OpInspect})
			assert.Equal(t, rid(2), live.Release.ID)
			assert.Contains(t, live.Unfinished, "assets")
			assert.True(t, finished(t, home, 5, at(3), Request{Op: OpInspect, ReleaseID: rid(1)}).Release.Previous)
			assert.Equal(t, rid(2), finished(t, home, 5, at(3), Request{Op: OpInventory}).Inventory.Base)
			keep := 5
			resp, err := Run(openHome(t, home), Request{Op: OpSettle, Domain: testDomain, Keep: &keep}, nil, at(3))
			assert.True(t, err != nil || resp.Error != nil, "settling may refuse")

			// A refused switch is undone exactly, also one stopped halfway.
			for _, n := range []int{3, 4} {
				archive := archiveFile(t, zipOf(t, withIndex(numbered(n))...))
				if n == 4 {
					archive = deltaOf(t, rid(2), map[string]string{"index.html": "4"}, map[string]string{"same.css": "same"})
				}
				resp := answered(t, home, 5, at(3), Request{Op: OpExtract, ReleaseID: rid(n)}, archive)
				require.Nil(t, resp.Error)
				require.NotNil(t, resp.Extracted)
				assert.Contains(t, resp.Unfinished, "assets")
				moved := finished(t, home, 5, at(3), Request{Op: OpActivate, ReleaseID: rid(n)})
				assert.Equal(t, &Links{Current: rid(2), PreviousAssets: rid(1)}, moved.Links)
				assert.Contains(t, moved.Unfinished, "assets")
				assert.Equal(t, []string{"releases/" + rid(n), "releases/" + rid(2)}, links())
				finished(t, home, 5, at(3), Request{Op: OpSetLinks, Links: moved.Links})
				assert.Equal(t, was, links())
				finished(t, home, 5, at(3), Request{Op: OpSetLinks, Links: moved.Links})
				assert.Equal(t, was, links(), "nothing was switched")
			}
			finished(t, home, 5, at(3), Request{Op: OpDiscard, ReleaseID: rid(3)})
			assert.NoDirExists(t, inVersion(home, 3, ""))
			assert.Contains(t, finished(t, home, 5, at(3), Request{Op: OpDeleteRelease, ReleaseID: rid(4)}).Unfinished, "assets")
			assert.NoDirExists(t, inVersion(home, 4, ""))

			require.Nil(t, publishing(t, home, 5, 5, at(4), numbered(5)).Error)
			finished(t, home, 5, at(4), Request{Op: OpActivate, ReleaseID: rid(5)})
			c.mend(t, assets)
			finished(t, home, 5, at(5), Request{Op: OpSettle})
			checkSite(t, home, 5)
			assert.False(t, revisionOf(t, home, 2).Incomplete)
		})
	}
	t.Run("without revisions", func(t *testing.T) {
		home := t.TempDir()
		publish(t, home, 5, 1, map[string]string{hashedJS: "js"})
		publish(t, home, 5, 2, numbered(2))
		closeFolder(t, filepath.Join(siteDir(home), "assets"), 0)
		_, err := Run(openHome(t, home), Request{Op: OpList, Domain: testDomain}, nil, at(3))
		requireFailure(t, err)
	})
}

// A folder of the live version that nobody may read hides its files, not the
// version.
func TestLiveVersionWithAClosedFolder(t *testing.T) {
	for closed, want := range map[string]Release{
		"d":   {Files: 3, Bytes: 11, HTMLFiles: 1},
		"d/e": {Files: 4, Bytes: 12, HTMLFiles: 1},
		"":    {},
	} {
		t.Run(closed, func(t *testing.T) {
			home := t.TempDir()
			publish(t, home, 5, 1, numbered(1))
			files := numbered(2)
			files["d/x.css"], files["d/e/y.html"] = "x", "y"
			publish(t, home, 5, 2, files)
			closeFolder(t, inVersion(home, 2, closed), 0)
			live := finished(t, home, 5, at(3), Request{Op: OpInspect})
			assert.Contains(t, live.Unfinished, "permission denied")
			list := finished(t, home, 5, at(3), Request{Op: OpList})
			assert.Contains(t, list.Unfinished, "permission denied")
			assert.Equal(t, "2 live, 1 previous", listed(t, list))
			for _, got := range []Release{*live.Release, *finished(t, home, 5, at(3), Request{Op: OpInspect, ReleaseID: rid(2)}).Release, list.Releases[0]} {
				assert.Equal(t, want.Files, got.Files)
				assert.Equal(t, want.Bytes, got.Bytes)
				assert.False(t, got.CreatedAt.IsZero())
			}
			assert.Equal(t, want.HTMLFiles, live.Release.HTMLFiles)

			_, err := Run(openHome(t, home), Request{Op: OpList, Domain: testDomain}, nil, at(3))
			requireFailure(t, err)
		})
	}
}

// Whether a version that was live is still kept is not known then.
func TestInspectWithoutReadableRevisions(t *testing.T) {
	for name, breakIt := range map[string]func(t *testing.T, home string){
		"closed":      func(t *testing.T, home string) { closeFolder(t, revisionsDir(home), 0) },
		"not entered": func(t *testing.T, home string) { closeFolder(t, revisionsDir(home), 0o444) },
		"a link": func(t *testing.T, home string) {
			require.NoError(t, os.Rename(revisionsDir(home), revisionsDir(home)+"-mine"))
			require.NoError(t, os.Symlink("revisions-mine", revisionsDir(home)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := twoVersions(t)
			breakIt(t, home)
			keep := 5
			resp, err := Run(openHome(t, home), Request{Op: OpInspect, Domain: testDomain, ReleaseID: rid(1), Keep: &keep}, nil, at(3))
			if name == "a link" {
				require.NoError(t, err)
				require.NotNil(t, resp.Error)
				assert.Equal(t, CodePathConflict, resp.Error.Code)
				assert.False(t, resp.Retired)
			} else {
				require.ErrorIs(t, err, fs.ErrPermission)
			}
			for _, id := range []string{"", rid(2)} {
				assert.True(t, finished(t, home, 5, at(3), Request{Op: OpInspect, ReleaseID: id}).Release.Live)
			}
			again := publishing(t, home, 5, 1, at(3), numbered(1))
			require.NotNil(t, again.Error)
			assert.Equal(t, CodeReleaseMissing, again.Error.Code)

			// One that was never live is none of them, and a publish asks
			// before and after it is built.
			missing := answered(t, home, 5, at(3), Request{Op: OpInspect, ReleaseID: rid(3)}, nil)
			require.NotNil(t, missing.Error)
			assert.Equal(t, CodeReleaseMissing, missing.Error.Code)
			assert.Contains(t, missing.Unfinished, "revisions")
			require.Nil(t, publishing(t, home, 5, 3, at(3), numbered(3)).Error)
			assert.Equal(t, 3, finished(t, home, 5, at(3), Request{Op: OpInspect, ReleaseID: rid(3)}).Release.Files)
		})
	}
	t.Run("nor a readable history", func(t *testing.T) {
		home := twoVersions(t)
		closeFolder(t, revisionsDir(home), 0)
		require.NoError(t, os.Chmod(filepath.Join(siteDir(home), historyName), 0))
		keep := 5
		_, err := Run(openHome(t, home), Request{Op: OpInspect, Domain: testDomain, ReleaseID: rid(1), Keep: &keep}, nil, at(3))
		require.ErrorIs(t, err, fs.ErrPermission)
	})
}

// What an operation went on without reaches the log however it ends.
func TestNotesOfFailedOperations(t *testing.T) {
	build := func(t *testing.T) string {
		home := t.TempDir()
		for n := 1; n <= 3; n++ {
			publish(t, home, 5, n, numbered(n))
		}
		stopEverySettling(t, "trim objects")
		return home
	}
	t.Run("failure", func(t *testing.T) {
		home := build(t)
		copyBodyFails(t, syscall.EIO)
		keep := 1
		_, err := Run(openHome(t, home), Request{Op: OpExtract, Domain: testDomain, ReleaseID: rid(4), Keep: &keep}, archiveFile(t, zipOf(t, withIndex(numbered(4))...)), at(4))
		require.ErrorIs(t, err, syscall.EIO)
		assert.Contains(t, err.Error(), errStopped.Error())
		assert.Contains(t, err.Error(), rid(1))
		assert.Less(t, len(err.Error()), 2*MaxUnfinishedBytes)
	})
	t.Run("full node", func(t *testing.T) {
		home := build(t)
		copyBodyFails(t, syscall.ENOSPC)
		resp := publishing(t, home, 1, 4, at(4), numbered(4))
		assert.Contains(t, resp.Unfinished, errStopped.Error())
		assert.Equal(t, &Response{NodeFull: true, Removed: []string{rid(1)}, Unfinished: resp.Unfinished}, resp)
	})
}

// The customer can make a folder of ours read-only, which must not keep it
// for ever.
func TestReadOnlyFoldersAreRemoved(t *testing.T) {
	for _, mode := range []fs.FileMode{0o555, 0} {
		for name, c := range map[string]struct {
			mode  fs.FileMode
			build func(t *testing.T, home string) string
			req   Request
		}{
			"temporary version": {0, func(t *testing.T, home string) string {
				p := filepath.Join(releasesDir(home), tmpPrefix+rid(8), "d")
				require.NoError(t, os.MkdirAll(p, 0o755))
				return p
			}, Request{Op: OpSettle}},
			"version replaced": {0o555, func(t *testing.T, home string) string {
				deployed(t, home, 3, numbered(3))
				return inVersion(home, 2, "")
			}, Request{Op: OpSettle}},
			"assets": {0, func(t *testing.T, home string) string {
				deployed(t, home, 3, numbered(3))
				return filepath.Join(siteDir(home), "assets", rid(1), "assets")
			}, Request{Op: OpSettle}},
			"old candidate": {0, func(t *testing.T, home string) string {
				addVersion(t, home, rid(7), at(0), "")
				p := inVersion(home, 7, "d")
				require.NoError(t, os.Mkdir(p, 0o755))
				require.NoError(t, os.Chtimes(inVersion(home, 7, ""), at(0), at(0)))
				return p
			}, Request{Op: OpSettle}},
			"discarded": {0, func(t *testing.T, home string) string {
				addVersion(t, home, rid(7), at(3), "")
				return inVersion(home, 7, "")
			}, Request{Op: OpDiscard, ReleaseID: rid(7)}},
			"deleted": {0, func(t *testing.T, home string) string {
				addVersion(t, home, rid(7), at(3), "")
				return inVersion(home, 7, "")
			}, Request{Op: OpDeleteRelease, ReleaseID: rid(7)}},
		} {
			if mode < c.mode {
				continue // its files cannot be read, so it is not settled
			}
			t.Run(fmt.Sprintf("%s/%o", name, mode), func(t *testing.T) {
				home := t.TempDir()
				publish(t, home, 5, 1, map[string]string{hashedJS: "js"})
				publish(t, home, 5, 2, numbered(2))
				p := c.build(t, home)
				require.NoError(t, os.WriteFile(filepath.Join(p, "x"), nil, 0o644))
				closeFolder(t, p, mode)
				assert.Equal(t, &Response{Done: true}, answered(t, home, 5, at(3), c.req, nil))
				assert.NoDirExists(t, p)
				checkSite(t, home, 5)
			})
		}
	}
	t.Run("not without revisions", func(t *testing.T) {
		home := t.TempDir()
		addVersion(t, home, rid(1), at(1), "")
		addVersion(t, home, rid(2), at(2), "")
		closeFolder(t, inVersion(home, 1, ""), 0o555)
		_, err := Run(openHome(t, home), Request{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: rid(1)}, nil, at(3))
		require.ErrorIs(t, err, fs.ErrPermission)
		require.NoError(t, os.Chmod(filepath.Join(releasesDir(home), tmpPrefix+rid(1)), 0o755))
	})
}

func TestSameOperationsWithRevisions(t *testing.T) {
	home := t.TempDir()
	publish(t, home, 5, 1, map[string]string{hashedJS: "js"})
	publish(t, home, 5, 2, numbered(2))
	require.Nil(t, publishing(t, home, 5, 3, at(3), numbered(3)).Error)
	before := finished(t, home, 5, at(3), Request{Op: OpActivate, ReleaseID: rid(3)}).Links
	assert.Equal(t, &Links{Current: rid(2), PreviousAssets: rid(1)}, before)
	finished(t, home, 5, at(3), Request{Op: OpSetLinks, Links: before})
	finished(t, home, 5, at(3), Request{Op: OpDiscard, ReleaseID: rid(3)})
	checkSite(t, home, 5)
	assert.Equal(t, rid(2), finished(t, home, 5, at(3), Request{Op: OpInventory}).Inventory.Base)
}

func TestRunRevisionsRefusesBadRequests(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	six, five, less := 6, 5, -1
	for _, req := range []Request{
		{Op: OpList, Domain: testDomain, Keep: &six},
		{Op: OpList, Domain: testDomain, Keep: &less},
		{Op: "format-disk", Domain: testDomain, Keep: &five},
		{Op: OpSetLinks, Domain: testDomain, Keep: &five},
		{Op: OpUsage, Domain: testDomain, Keep: &five},
		{Op: OpExtract, Domain: testDomain, ReleaseID: testRelease, Keep: &five},
		{Op: OpExtract, Domain: testDomain, ReleaseID: "x", Keep: &five},
		{Op: OpRestore, Domain: testDomain, ReleaseID: "x", Keep: &five},
		{Op: OpDiscard, Domain: testDomain, ReleaseID: "x", Keep: &five},
		{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: "x", Keep: &five},
		{Op: OpInspect, Domain: testDomain, ReleaseID: "x", Keep: &five},
		{Op: OpSettle, Domain: "x/y", Keep: &five},
		{Op: OpRemove, Domain: "x/y", Keep: &five},
		{Op: OpSettle, Domain: testDomain},
		{Op: OpRestore, Domain: testDomain, ReleaseID: testRelease},
		{Op: OpDiscard, Domain: testDomain, ReleaseID: testRelease},
		{Op: OpUsage},
	} {
		_, err := Run(root, req, nil, deployTime)
		requireFailure(t, err)
	}
	_, err := RunRevisions(root, Request{Op: OpList, Domain: testDomain}, nil, deployTime)
	requireFailure(t, err)
	assert.Empty(t, entries(t, home))
}

// A site on the release volume is not for this worker, also with revisions.
func TestRunRevisionsLeavesManagedSites(t *testing.T) {
	home := t.TempDir()
	publish(t, home, 5, 1, numbered(1))
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	setLink(t, home, "current", "managed/"+rid(1))
	keep := 5
	before := snapshot(t, home)
	resp, err := Run(openHome(t, home), Request{Op: OpSettle, Domain: testDomain, Keep: &keep}, nil, at(2))
	require.NoError(t, err)
	assert.Equal(t, &Response{Done: true, Managed: true}, resp)
	assert.Equal(t, before, snapshot(t, home))
}

func TestRevisionsOnAFullNode(t *testing.T) {
	home := twoVersions(t)
	copyBodyFails(t, syscall.ENOSPC)
	assert.Equal(t, &Response{NodeFull: true}, publishing(t, home, 5, 3, at(3), numbered(3)))
}

func copyBodyFails(t *testing.T, errno syscall.Errno) {
	t.Helper()
	was := copyBody
	copyBody = func(io.Writer, io.Reader) (int64, error) { return 0, errno }
	t.Cleanup(func() { copyBody = was })
}

// The note goes over JSON and is bounded again by the agent.
func TestNotesAreBounded(t *testing.T) {
	r := &revisionRun{}
	for range 3 {
		r.note(fmt.Errorf("remove %s", strings.Repeat("\xff", 3000)))
	}
	assert.LessOrEqual(t, len(r.resp.Unfinished), MaxUnfinishedBytes)
	assert.True(t, utf8.ValidString(r.resp.Unfinished))
}

func TestRunWithoutKeepIsUnchanged(t *testing.T) {
	free := uint64(1)
	operations := func(t *testing.T, more func(Request) Request) ([]*Response, map[string]string) {
		home := t.TempDir()
		root := openHome(t, home)
		var got []*Response
		run := func(req Request, archive *os.File) {
			t.Helper()
			req.Domain = testDomain
			resp, err := Run(root, more(req), archive, at(1))
			require.NoError(t, err)
			require.True(t, resp.Done)
			for i := range resp.Releases {
				assert.False(t, resp.Releases[i].CreatedAt.IsZero())
			}
			got = append(got, resp)
		}
		for n := 1; n <= 3; n++ {
			run(Request{Op: OpExtract, ReleaseID: rid(n)}, archiveFile(t, zipOf(t, withIndex(numbered(n))...)))
			run(Request{Op: OpActivate, ReleaseID: rid(n)}, nil)
			run(Request{Op: OpPrune}, nil)
		}
		for _, op := range []string{OpList, OpInspect, OpInventory} {
			run(Request{Op: op}, nil)
		}
		assert.Equal(t, uint64(1), linksOf(t, inVersion(home, 3, "same.css")))
		left := snapshot(t, siteDir(home))
		run(Request{Op: OpDeleteRelease, ReleaseID: rid(2)}, nil)
		run(Request{Op: OpRemove}, nil)
		assert.Empty(t, entries(t, filepath.Join(home, "sites")))
		return got, left
	}
	plain, left := operations(t, func(r Request) Request { return r })
	set, leftSet := operations(t, func(r Request) Request {
		r.Accept, r.QuotaFree = true, &free
		return r
	})
	assert.Equal(t, plain, set)
	assert.Equal(t, left, leftSet)
	var names []string
	for name := range left {
		if !strings.Contains(strings.TrimPrefix(name, "releases/"), "/") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	assert.Equal(t, []string{".", "current", "previous", "releases", "releases/" + rid(2), "releases/" + rid(3)}, names)
}

// The service has to tell a revision from a version that never went live.
func TestAnswersNameRevisions(t *testing.T) {
	home := t.TempDir()
	publish(t, home, 5, 1, big(1))
	publish(t, home, 5, 2, big(2))
	publishing(t, home, 5, 3, at(3), big(3))
	want := map[string]bool{rid(1): true, rid(2): false, rid(3): false}
	for id, revision := range want {
		assert.Equal(t, revision, finished(t, home, 5, at(4), Request{Op: OpInspect, ReleaseID: id}).Release.Revision, id)
	}
	got := map[string]bool{}
	for _, r := range finished(t, home, 5, at(4), Request{Op: OpList}).Releases {
		got[r.ID] = r.Revision
	}
	assert.Equal(t, want, got)
}

// Links to the release volume are a site that this worker must not touch.
func TestSiteStillOnTheVolume(t *testing.T) {
	home, _ := managedPair(t)
	before := snapshot(t, home)
	for _, req := range []Request{{Op: OpList}, {Op: OpInspect}, {Op: OpSettle}, {Op: OpActivate, ReleaseID: rid(1)}} {
		assert.Equal(t, &Response{Done: true, Managed: true}, answered(t, home, 5, at(4), req, nil), req.Op)
	}
	assert.Equal(t, before, snapshot(t, home))
	_, err := Run(openHome(t, home), Request{Op: OpList, Domain: testDomain}, nil, at(4))
	require.ErrorContains(t, err, "managed release storage")
}

// What nginx is told of a restored version is counted in that version.
func TestRestoreCountsHTMLFiles(t *testing.T) {
	home := t.TempDir()
	publish(t, home, 5, 1, map[string]string{"b.html": "b", "c.html": "c"})
	publish(t, home, 5, 2, map[string]string{"a.css": "a"})
	require.NoError(t, os.Remove(objectPath(home, "b.html", "b")))
	require.NoError(t, os.Remove(objectPath(home, "c.html", "c")))
	resp := finished(t, home, 5, at(3), Request{Op: OpRestore, ReleaseID: rid(1), Accept: true})
	assert.Equal(t, 1, resp.Extracted.HTMLFiles, "only index.html is left")
	finished(t, home, 5, at(3), Request{Op: OpActivate, ReleaseID: rid(1)})
	// The folder of the live version is taken as it is.
	assert.Equal(t, 1, finished(t, home, 5, at(3), Request{Op: OpRestore, ReleaseID: rid(1)}).Extracted.HTMLFiles)
}

// Without a release volume a previous that leads there counts as none and
// stays, as the volume may only be missing from the configuration.
func TestPreviousWithoutAReleaseRoot(t *testing.T) {
	req := func(op string, id int) Request {
		r := Request{Op: op, NoVolume: true, NoReleaseRoot: true}
		if id != 0 {
			r.ReleaseID = rid(id)
		}
		return r
	}
	t.Run("no live version", func(t *testing.T) {
		home := t.TempDir()
		candidate(t, home, 2, numbered(2))
		setLink(t, home, linkPrevious, "managed/"+rid(2))
		assert.True(t, answered(t, home, 5, at(3), Request{Op: OpSettle, NoVolume: true}, nil).Managed)
		assert.Equal(t, &Response{Done: true, Unreachable: rid(2)}, answered(t, home, 5, at(3), req(OpSettle, 0), nil))
		assert.Equal(t, "managed/"+rid(2), linkOf(t, home, linkPrevious))
		finished(t, home, 5, at(3), req(OpDiscard, 2))
		assert.NoDirExists(t, inVersion(home, 2, ""), "the one in the home is another")
	})
	setup := func(t *testing.T, on int) string {
		home := t.TempDir()
		publish(t, home, 5, 1, numbered(1))
		setLink(t, home, linkPrevious, "managed/"+rid(on))
		candidate(t, home, 2, numbered(2))
		return home
	}
	t.Run("a switch and its undo", func(t *testing.T) {
		home := setup(t, 9)
		resp := finished(t, home, 5, at(3), req(OpActivate, 2))
		assert.Equal(t, &Links{Current: rid(1), PreviousManaged: rid(9)}, resp.Links)
		assert.Equal(t, "releases/"+rid(1), linkOf(t, home, linkPrevious))
		undo := req(OpSetLinks, 0)
		undo.Links = resp.Links
		for range 2 {
			finished(t, home, 5, at(3), undo)
			assert.Equal(t, "releases/"+rid(1), linkOf(t, home, linkCurrent))
			assert.Equal(t, "managed/"+rid(9), linkOf(t, home, linkPrevious))
		}
		// A caller that could not read the links does not name it.
		undo.Links = &Links{Current: rid(1)}
		finished(t, home, 5, at(3), undo)
		assert.Equal(t, "managed/"+rid(9), linkOf(t, home, linkPrevious))
	})
	t.Run("a switch refused on a full quota and its undo", func(t *testing.T) {
		home := setup(t, 9)
		was := makeLink
		t.Cleanup(func() { makeLink = was })
		makeLink = func(*os.Root, string, string) error { return syscall.EDQUOT }
		resp := answered(t, home, 5, at(3), req(OpActivate, 2), nil)
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
		undo := req(OpSetLinks, 0)
		undo.Links = &Links{Current: rid(1), PreviousManaged: rid(9)}
		finished(t, home, 5, at(3), undo)
		assert.Equal(t, "releases/"+rid(1), linkOf(t, home, linkCurrent))
		assert.Equal(t, "managed/"+rid(9), linkOf(t, home, linkPrevious))
	})
	t.Run("the live version has the same id", func(t *testing.T) {
		home := setup(t, 1)
		finished(t, home, 5, at(3), req(OpActivate, 2))
		assert.Equal(t, "releases/"+rid(1), linkOf(t, home, linkPrevious))
	})
	t.Run("an undo to the same id in the home", func(t *testing.T) {
		home := setup(t, 1)
		undo := req(OpSetLinks, 0)
		undo.Links = &Links{Current: rid(2), Previous: rid(1)}
		finished(t, home, 5, at(3), undo)
		assert.Equal(t, "releases/"+rid(1), linkOf(t, home, linkPrevious))
	})
}
