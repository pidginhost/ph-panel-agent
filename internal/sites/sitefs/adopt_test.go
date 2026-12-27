package sitefs

import (
	"errors"
	"fmt"
	"io"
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

const (
	onlyJS  = "assets/only-3f9a1c2b.js"
	oneToml = "not_found = \"index.html\"\n"
)

var (
	adoptedOne = map[string]string{"index.html": "one", "same.css": "same", "a.css": "a1", "gone.css": "g", onlyJS: "js1", "l": "-> a.css"}
	adoptedTwo = map[string]string{"index.html": "two", "same.css": "same", "a.css": "a2"}
	// adoptedPlain has no hashed asset, so no link leads to it once it is a
	// revision.
	adoptedPlain = map[string]string{"index.html": "one", "same.css": "same", "a.css": "a1", "gone.css": "g", "l": "-> a.css"}
	// kindsOfSite are the versions before that differ in what previous does.
	kindsOfSite = map[string]map[string]string{"assets": adoptedOne, "plain": adoptedPlain}
)

// managedPair is a site as the managed worker leaves it: version 2 live in the
// home and version 1 on the volume.
func managedPair(t *testing.T) (home, volume string) {
	t.Helper()
	return managedPairOf(t, adoptedOne)
}

func managedPairOf(t *testing.T, one map[string]string) (home, volume string) {
	t.Helper()
	home, volume = t.TempDir(), t.TempDir()
	addVersionFiles(t, volume, rid(1), at(1), oneToml, one)
	onVolume(t, home, volume, Request{Op: OpActivate, ReleaseID: rid(1)})
	addVersionFiles(t, volume, rid(2), at(2), "", adoptedTwo)
	onVolume(t, home, volume, Request{Op: OpActivate, ReleaseID: rid(2)})
	onVolume(t, home, volume, Request{Op: OpPrune})
	require.Equal(t, "managed/"+rid(1), linkOf(t, home, "previous"))
	return home, volume
}

// onVolume runs an operation of the managed worker that must succeed.
func onVolume(t *testing.T, home, volume string, req Request) *Response {
	t.Helper()
	req.Domain = testDomain
	resp, err := RunManaged(openHome(t, home), openHome(t, volume), req, nil, at(5))
	require.NoError(t, err)
	require.Nil(t, resp.Error)
	require.True(t, resp.Done)
	return resp
}

// unsynced leaves out waiting for the disk, for tests with many runs. The
// order of the syncs shows only in a crash of the system, which none makes.
func unsynced(t *testing.T) {
	t.Helper()
	was := flush
	flush = func(*os.File) error { return nil }
	t.Cleanup(func() { flush = was })
}

// offTheVolume are the steps of an adoption after the version is gone from
// the volume.
var offTheVolume = []string{"adopt managed link", "adopt sign"}

func tryAdopt(t *testing.T, home, volume string, keep int) (*Response, error) {
	t.Helper()
	return RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpAdopt, Domain: testDomain, Keep: &keep}, nil, at(4))
}

func adopted(t *testing.T, home, volume string, keep int) *Response {
	t.Helper()
	resp, err := tryAdopt(t, home, volume, keep)
	require.NoError(t, err)
	require.True(t, resp.Done)
	require.False(t, resp.Managed, resp.Unfinished)
	checkSite(t, home, keep)
	assert.NoDirExists(t, siteDir(volume))
	assert.Empty(t, linkOf(t, home, "managed"))
	return resp
}

// heldBack adopts a site that must stay as it is.
func heldBack(t *testing.T, home, volume string, keep int, why string) {
	t.Helper()
	inHome, onDisk := snapshot(t, home), snapshot(t, volume)
	resp, err := tryAdopt(t, home, volume, keep)
	require.NoError(t, err)
	assert.Contains(t, resp.Unfinished, why)
	assert.Equal(t, &Response{Done: true, Managed: true, Unfinished: resp.Unfinished}, resp)
	assert.Equal(t, inHome, snapshot(t, home))
	assert.Equal(t, onDisk, snapshot(t, volume))
}

// adoptedOneAgain goes back to version 1 of an adopted site and compares it.
func adoptedOneAgain(t *testing.T, home string) {
	t.Helper()
	backToAdopted(t, home, adoptedOne)
}

func backToAdopted(t *testing.T, home string, one map[string]string) {
	t.Helper()
	goBackTo(t, home, 5, 1, at(6))
	for name, body := range one {
		if !strings.HasPrefix(body, "-> ") {
			assert.Equal(t, body, bodyOf(t, inVersion(home, 1, name)), name)
		}
	}
	assert.Equal(t, oneToml, bodyOf(t, inVersion(home, 1, "")+".toml"))
}

func TestAdopt(t *testing.T) {
	home, volume := managedPair(t)
	resp := adopted(t, home, volume, 5)
	assert.Equal(t, &Response{Done: true}, resp)
	assert.ElementsMatch(t, []string{keyOf("index.html", "one"), keyOf("a.css", "a1"), keyOf("gone.css", "g"), keyOf(onlyJS, "js1")}, objectNames(t, home))
	assert.Equal(t, "assets/"+rid(1), linkOf(t, home, "previous"))
	assert.Equal(t, "js1", bodyOf(t, filepath.Join(siteDir(home), "previous", onlyJS)))
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
	m := revisionOf(t, home, 1)
	assert.False(t, m.Incomplete)
	assert.True(t, at(1).Equal(m.Created), m.Created)
	assert.True(t, at(4).Equal(m.Replaced), m.Replaced)
	assert.Equal(t, os.FileMode(0o644), statOf(t, objectPath(home, "a.css", "a1")).Mode())
	gone := finished(t, home, 5, at(5), Request{Op: OpList})
	assert.Equal(t, "2 live, 1 previous", listed(t, gone))
	s := openTestSite(t, home)
	was, err := s.wasLive(rid(1))
	require.NoError(t, err)
	assert.True(t, was)

	before := snapshot(t, home)
	adopted(t, home, volume, 5)
	assert.Equal(t, before, snapshot(t, home), "a repeat changes nothing")

	adoptedOneAgain(t, home)
	publish(t, home, 5, 7, numbered(7))
	goBackTo(t, home, 5, 2, at(8))
	assert.Equal(t, "a2", bodyOf(t, inVersion(home, 2, "a.css")))
}

func TestAdoptOff(t *testing.T) {
	home, volume := managedPair(t)
	adopted(t, home, volume, 0)
	assert.Equal(t, "assets/"+rid(1), linkOf(t, home, "previous"))
	assert.Equal(t, map[string]string{".": "/", rid(1): "/", rid(1) + "/assets": "/", rid(1) + "/" + onlyJS: "js1"},
		snapshot(t, filepath.Join(siteDir(home), "assets")))
	finished(t, home, 0, at(6), Request{Op: OpPrune})
	assert.Empty(t, linkOf(t, home, "previous"), "they expire")
}

func TestAdoptPendingSwitch(t *testing.T) {
	home, volume := managedPair(t)
	addVersionFiles(t, volume, rid(3), at(3), "", numbered(3))
	onVolume(t, home, volume, Request{Op: OpPrepare, ReleaseID: rid(3)})
	require.Equal(t, "managed/"+rid(2), linkOf(t, home, "current"))
	adopted(t, home, volume, 5)
	assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "current"))
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home), "the candidate is no revision")
	assert.NotContains(t, entries(t, siteDir(home)), managedPending)
	adoptedOneAgain(t, home)
}

func TestAdoptFreshSite(t *testing.T) {
	for _, live := range []bool{false, true} {
		home, volume := t.TempDir(), t.TempDir()
		if live {
			publish(t, home, 5, 1, numbered(1))
		}
		before := snapshot(t, home)
		assert.Equal(t, &Response{Done: true}, adoptResponse(t, home, volume, 5))
		assert.Equal(t, before, snapshot(t, home))
		assert.Empty(t, entries(t, volume))
	}
}

func adoptResponse(t *testing.T, home, volume string, keep int) *Response {
	t.Helper()
	resp, err := tryAdopt(t, home, volume, keep)
	require.NoError(t, err)
	return resp
}

// copyOfPair is copyOfSite of a home and its release volume. The link from one
// to the other leads to the copy.
func copyOfPair(t *testing.T, home, volume string) (homeCopy, volumeCopy string) {
	t.Helper()
	homeCopy, volumeCopy = copyOfSite(t, home), copyOfSite(t, volume)
	link := filepath.Join(siteDir(homeCopy), managedLink)
	if target, err := os.Readlink(link); err == nil {
		rest, ok := strings.CutPrefix(target, volume+"/")
		require.True(t, ok, target)
		require.NoError(t, os.Remove(link))
		require.NoError(t, os.Symlink(filepath.Join(volumeCopy, rest), link))
	}
	return homeCopy, volumeCopy
}

// The version before is still in the home on a node that got its volume later.
func adoptLocal(t *testing.T) (home, volume string) {
	t.Helper()
	home, volume = t.TempDir(), t.TempDir()
	for n, files := range map[int]map[string]string{1: adoptedOne, 2: adoptedTwo} {
		addVersionFiles(t, home, rid(n), at(n), "", files)
	}
	for n := 1; n <= 2; n++ {
		_, err := Activate(openHome(t, home), testDomain, rid(n))
		require.NoError(t, err)
	}
	return home, volume
}

// backToLocal goes back to version 1 of adoptLocal and compares it.
func backToLocal(t *testing.T, home string) {
	t.Helper()
	goBackTo(t, home, 5, 1, at(6))
	for name, body := range adoptedOne {
		if !strings.HasPrefix(body, "-> ") {
			assert.Equal(t, body, bodyOf(t, inVersion(home, 1, name)), name)
		}
	}
}

func TestAdoptVersionInTheHome(t *testing.T) {
	home, volume := adoptLocal(t)
	adopted(t, home, volume, 5)
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))

	for _, errno := range []syscall.Errno{syscall.EDQUOT, syscall.ENOSPC} {
		home, volume = adoptLocal(t)
		was := writeBody
		writeBody = func(*os.File, []byte) (int, error) { return 0, errno }
		notHeld(t, home, volume, 5)
		assert.Equal(t, "one", bodyOf(t, inVersion(home, 1, "index.html")), "not given up")
		writeBody = was
		adopted(t, home, volume, 5)
		backToLocal(t, home)
	}
}

// notHeld adopts a site that fails to settle and has nothing on the volume. The
// answer is a failure, never that the site needs the volume.
func notHeld(t *testing.T, home, volume string, keep int) {
	t.Helper()
	resp, err := tryAdopt(t, home, volume, keep)
	if err != nil {
		return
	}
	assert.False(t, resp.Managed, resp.Unfinished)
	assert.False(t, resp.Done)
}

// The version replaced takes the place of one that a call may be about to bring
// back or delete, so the adoption before that call trims one less. The settling
// after it ends that.
func TestAdoptTrimsNothingACallNeeds(t *testing.T) {
	home, volume := t.TempDir(), t.TempDir()
	publish(t, home, 1, 1, numbered(1))
	publish(t, home, 1, 2, numbered(2))
	deployed(t, home, 3, numbered(3))
	for range 2 {
		resp := adoptResponse(t, home, volume, 1)
		assert.Empty(t, resp.Removed)
		assert.Equal(t, []string{rid(1), rid(2)}, revisionIDs(t, home))
	}
	resp := finished(t, home, 1, at(4), Request{Op: OpSettle})
	assert.Equal(t, []string{rid(1)}, resp.Removed)
	checkSite(t, home, 1)
	adoptResponse(t, home, volume, 0)
	assert.Empty(t, revisionIDs(t, home), "with nothing to keep there is no such place")
}

// A version that is asked for is not trimmed either.
func TestSettleTrimsNotWhatIsAskedFor(t *testing.T) {
	home := t.TempDir()
	publish(t, home, 1, 1, numbered(1))
	publish(t, home, 1, 2, numbered(2))
	deployed(t, home, 3, numbered(3))
	finished(t, home, 1, at(4), Request{Op: OpSettle, ReleaseID: rid(1)})
	assert.Equal(t, []string{rid(1), rid(2)}, revisionIDs(t, home))
	goBackTo(t, home, 1, 1, at(5))
	assert.Equal(t, []string{rid(3)}, revisionIDs(t, home))
	finished(t, home, 0, at(6), Request{Op: OpSettle, ReleaseID: rid(3)})
	assert.Empty(t, revisionIDs(t, home), "off is off")
}

// The adoption frees nothing, so a site in the home that is full of history
// fails it. The settling that follows then makes the room, and leaves the
// version somebody goes back to.
func TestGoingBackOnAFullQuotaAfterAFailedAdoption(t *testing.T) {
	home, volume := t.TempDir(), t.TempDir()
	versions(t, home, 1, 4)
	deployed(t, home, 5, big(5))
	underQuota(t, home, usedBy(t, home))
	notHeld(t, home, volume, 5)
	settling := finished(t, home, 5, at(5), Request{Op: OpSettle, ReleaseID: rid(1)})
	assert.Equal(t, []string{rid(2)}, settling.Removed, "the oldest that nobody asked for")
	assert.Contains(t, revisionIDs(t, home), rid(1))
	assert.Contains(t, revisionIDs(t, home), rid(4))
	finished(t, home, 5, at(6), Request{Op: OpRestore, ReleaseID: rid(1)})
	finished(t, home, 5, at(6), Request{Op: OpActivate, ReleaseID: rid(1)})
	finished(t, home, 5, at(6), Request{Op: OpSettle})
	assert.Equal(t, big(1)["a.css"], bodyOf(t, inVersion(home, 1, "a.css")))
	checkSite(t, home, 5)
}

// Whatever ties a site to the volume holds it there, and nothing else does.
func TestAdoptHoldsOnlyWhatNeedsTheVolume(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(t *testing.T, home, volume string)
		held   bool
	}{
		"nothing": {func(*testing.T, string, string) {}, false},
		"another site there": {func(t *testing.T, _, volume string) {
			require.NoError(t, os.MkdirAll(filepath.Join(volume, "sites", "other.example"), 0o755))
		}, false},
		"a file named like the link": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), "managed"), nil, 0o644))
		}, false},
		"the link": {func(t *testing.T, home, volume string) {
			setLink(t, home, "managed", filepath.Join(volume, "sites", testDomain, "releases"))
		}, true},
		"a folder there": {func(t *testing.T, _, volume string) {
			require.NoError(t, os.MkdirAll(releasesDir(volume), 0o755))
		}, true},
		"previous leads there": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), "previous")))
			setLink(t, home, "previous", "managed/"+rid(1))
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			home, volume := adoptLocal(t)
			tc.change(t, home, volume)
			was := writeBody
			writeBody = func(*os.File, []byte) (int, error) { return 0, syscall.EDQUOT }
			t.Cleanup(func() { writeBody = was })
			if tc.held {
				assert.True(t, adoptResponse(t, home, volume, 5).Managed)
				return
			}
			notHeld(t, home, volume, 5)
		})
	}
}

// The history is not what a prune of the volume is for, also when a folder of
// one of its versions is left.
func TestManagedPruneLeavesRevisions(t *testing.T) {
	files := func(n int) map[string]string {
		return map[string]string{"page.html": fmt.Sprint("page ", n), "assets/app-3f9a1c2" + fmt.Sprint(n) + ".js": fmt.Sprint("js", n)}
	}
	keep := 5
	for name, leave := range map[string]func(t *testing.T, home, volume string){
		"in the home": func(t *testing.T, home, _ string) {
			// Killed between the restore and the switch.
			finished(t, home, keep, at(4), Request{Op: OpRestore, ReleaseID: rid(1)})
			require.FileExists(t, inVersion(home, 1, "index.html"))
		},
		"on the volume": func(t *testing.T, _, volume string) {
			addVersionFiles(t, volume, rid(1), at(1), "", files(1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			home, volume := t.TempDir(), t.TempDir()
			for n := 1; n <= 3; n++ {
				publish(t, home, keep, n, files(n))
			}
			leave(t, home, volume)
			deployed(t, home, 4, files(4))
			want := snapshotOfRevision(t, home, 1)
			resp := onVolume(t, home, volume, Request{Op: OpPrune, Keep: &keep})
			assert.Equal(t, []string{rid(1)}, resp.Removed)
			assert.NoDirExists(t, inVersion(home, 1, ""))
			assert.NoDirExists(t, inVersion(volume, 1, ""))
			assert.Equal(t, []string{rid(1), rid(2)}, revisionIDs(t, home))
			assert.Equal(t, want, snapshotOfRevision(t, home, 1))

			adopted(t, home, volume, keep)
			assert.Equal(t, []string{rid(1), rid(2), rid(3)}, revisionIDs(t, home))
			for n := 1; n <= 3; n++ {
				goBackTo(t, home, keep, n, at(5+n))
				for file, body := range files(n) {
					assert.Equal(t, body, bodyOf(t, inVersion(home, n, file)))
				}
			}
		})
	}
}

func TestAdoptHoldsWhatItCannotTell(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(t *testing.T, home, volume string)
		why    string
	}{
		"previous leads elsewhere": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), "previous")))
			setLink(t, home, "previous", "../other")
		}, "previous"},
		"managed leads elsewhere": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), "managed")))
			setLink(t, home, "managed", "/elsewhere")
		}, "managed"},
		"managed is gone": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), "managed")))
		}, "managed"},
		"the volume lacks the version": {func(t *testing.T, _, volume string) {
			require.NoError(t, os.RemoveAll(inVersion(volume, 1, "")))
		}, rid(1)},
		"both have the version": {func(t *testing.T, home, _ string) {
			addVersion(t, home, rid(1), at(1), "")
		}, rid(1)},
		"no live version": {func(t *testing.T, home, _ string) {
			for _, name := range []string{"current", "previous"} {
				require.NoError(t, os.Remove(filepath.Join(siteDir(home), name)))
			}
		}, "live"},
		"the home was lost": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.RemoveAll(siteDir(home)))
		}, "live"},
		"revisions is a file": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.WriteFile(revisionsDir(home), nil, 0o644))
		}, "revisions"},
		"previous is lost in the home": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), "previous")))
			setLink(t, home, "previous", "releases/"+rid(1))
		}, rid(1)},
		"previous is in the home too": {func(t *testing.T, home, _ string) {
			addVersion(t, home, rid(1), at(1), "")
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), "previous")))
			setLink(t, home, "previous", "releases/"+rid(1))
		}, rid(1)},
		"a revision of another version": {func(t *testing.T, home, volume string) {
			addVersionFiles(t, volume, rid(3), at(3), "", numbered(3))
			require.NoError(t, os.MkdirAll(revisionsDir(home), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(revisionsDir(home), rid(3)+manifestSuffix), nil, 0o644))
		}, rid(3)},
		"the revision is gone and its assets are not": {func(t *testing.T, home, volume string) {
			stopAdoptAt(t, home, volume, "adopt volume")
			require.NoError(t, os.RemoveAll(revisionsDir(home)))
			require.Equal(t, "assets/"+rid(1), linkOf(t, home, "previous"))
		}, rid(1)},
		"unreadable file": {func(t *testing.T, _, volume string) {
			require.NoError(t, os.Chmod(inVersion(volume, 1, "gone.css"), 0))
		}, "gone.css"},
	} {
		t.Run(name, func(t *testing.T) {
			home, volume := managedPair(t)
			tc.change(t, home, volume)
			if name == "unreadable file" {
				if os.Geteuid() == 0 {
					t.Skip("root reads every file")
				}
				// snapshot reads every file.
				resp := adoptResponse(t, home, volume, 5)
				assert.True(t, resp.Managed)
				assert.Contains(t, resp.Unfinished, tc.why)
				assert.Equal(t, "managed/"+rid(1), linkOf(t, home, "previous"))
				assert.NoDirExists(t, revisionsDir(home))
				require.NoError(t, os.Chmod(inVersion(volume, 1, "gone.css"), 0o644))
				adopted(t, home, volume, 5)
				adoptedOneAgain(t, home)
				return
			}
			heldBack(t, home, volume, 5, tc.why)
		})
	}
}

// stopAdoptAt leaves the site as a run killed at that step does.
func stopAdoptAt(t *testing.T, home, volume, step string) {
	t.Helper()
	settleStep = func(name string) error {
		if name == step {
			return errStopped
		}
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
	_, err := tryAdopt(t, home, volume, 5)
	require.ErrorIs(t, err, errStopped)
	settleStep = func(string) error { return nil }
}

// The volume has the only copy of the version before, whatever is left of the
// link to it, so a prune must not take it for one that nobody needs.
func TestManagedPruneKeepsTheOnlyCopy(t *testing.T) {
	keep := 5
	for name, lose := range map[string]func(t *testing.T, home, volume string){
		"revision gone": func(t *testing.T, home, volume string) {
			stopAdoptAt(t, home, volume, "adopt volume")
			require.NoError(t, os.RemoveAll(revisionsDir(home)))
		},
		"dangling link": func(t *testing.T, home, _ string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), "previous")))
			setLink(t, home, "previous", "releases/"+rid(1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			home, volume := managedPair(t)
			lose(t, home, volume)
			assert.Empty(t, onVolume(t, home, volume, Request{Op: OpPrune, Keep: &keep}).Removed)
			assert.DirExists(t, inVersion(volume, 1, ""))
			assert.Equal(t, "2 live, 1 previous", listed(t, onVolume(t, home, volume, Request{Op: OpList, Keep: &keep})))
			assert.True(t, onVolume(t, home, volume, Request{Op: OpInspect, ReleaseID: rid(1), Keep: &keep}).Release.Previous)
			onVolume(t, home, volume, Request{Op: OpPrepare, ReleaseID: rid(1), Keep: &keep})
			onVolume(t, home, volume, Request{Op: OpCommit, ReleaseID: rid(1), Keep: &keep})
			assert.Equal(t, "g", bodyOf(t, filepath.Join(siteDir(home), "current", "gone.css")))
		})
	}
}

// The history is only a help, and a full account cannot write it.
func TestDeleteOfAStoppedAdoptionWithoutHistory(t *testing.T) {
	keep := 5
	home, volume := managedPair(t)
	require.NoError(t, openTestSite(t, home).writeHistory([]string{rid(8)}))
	stopAdoptAt(t, home, volume, "adopt volume")
	was := writeBody
	writeBody = func(*os.File, []byte) (int, error) { return 0, syscall.EDQUOT }
	t.Cleanup(func() { writeBody = was })
	resp := onVolume(t, home, volume, Request{Op: OpDeleteRelease, ReleaseID: rid(1), Keep: &keep})
	assert.Contains(t, resp.Unfinished, historyName)
	assert.Equal(t, "2 live", listed(t, onVolume(t, home, volume, Request{Op: OpList, Keep: &keep})))
	assert.NoDirExists(t, inVersion(volume, 1, ""))
	writeBody = was
	adopted(t, home, volume, 5)
	assert.Empty(t, revisionIDs(t, home))
}

// What was read is not what arrived.
func TestAdoptBadCopy(t *testing.T) {
	for _, keep := range []int{0, 5} {
		home, volume := managedPair(t)
		was := copyBody
		copyBody = func(w io.Writer, r io.Reader) (int64, error) {
			b, err := io.ReadAll(r)
			if string(b) == "js1" {
				b = []byte("jsX")
			}
			n, werr := w.Write(b)
			return int64(n), errors.Join(err, werr)
		}
		func() {
			defer func() { copyBody = was }()
			heldBack(t, home, volume, keep, onlyJS)
		}()
		adopted(t, home, volume, keep)
	}
}

func TestAdoptLeavesOutWhatNoManifestHolds(t *testing.T) {
	home, volume := managedPair(t)
	require.NoError(t, syscall.Mkfifo(inVersion(volume, 1, "pipe"), 0o644))
	adopted(t, home, volume, 5)
	assert.True(t, revisionOf(t, home, 1).Incomplete)
}

func TestAdoptWithoutRoom(t *testing.T) {
	for _, keep := range []int{0, 5} {
		for _, errno := range []syscall.Errno{syscall.EDQUOT, syscall.ENOSPC} {
			t.Run(fmt.Sprint(keep, " ", errno), func(t *testing.T) {
				home, volume := managedPair(t)
				copyBodyFails(t, errno)
				heldBack(t, home, volume, keep, errno.Error())
				adoptsAfterManagedUse(t, home, volume, keep)
			})
		}
	}
}

// fullFrom makes the account full at the n-th thing written, counted from 0.
// Nothing can be written then until something is removed, and never more files
// than there were at most by then, or than limit.
func fullFrom(t *testing.T, home string, n, limit int, errno syscall.Errno) (failed func() bool) {
	t.Helper()
	calls, hit, freed := 0, false, false
	onEveryWrite(t, func(creates bool) error {
		calls++
		files := filesUnder(t, home)
		if !hit {
			if creates && calls <= n {
				files++
			}
			limit = max(limit, files)
			hit = calls > n
		}
		if !hit {
			return nil
		}
		freed = freed || files < limit
		if !freed || creates && files >= limit {
			return errno
		}
		return nil
	})
	return func() bool { return hit }
}

// Whichever write finds the quota full, the site is adopted or as it was.
func TestAdoptWithoutRoomAnywhere(t *testing.T) {
	unsynced(t)
	for kind, one := range kindsOfSite {
		builtHome, builtVolume := managedPairOf(t, one)
		for _, keep := range []int{0, 5} {
			for _, errno := range []syscall.Errno{syscall.EDQUOT, syscall.ENOSPC} {
				held := 0
				for n := 0; ; n++ {
					require.Less(t, n, 200)
					home, volume := copyOfPair(t, builtHome, builtVolume)
					more := true
					t.Run(fmt.Sprint(kind, "/", keep, "/", errno, "/", n), func(t *testing.T) {
						before, onDisk := snapshot(t, home), snapshot(t, volume)
						var resp *Response
						t.Run("full", func(t *testing.T) {
							failed := fullFrom(t, home, n, 0, errno)
							resp = adoptResponse(t, home, volume, keep)
							more = failed()
						})
						if resp.Managed {
							held++
							assert.NotEmpty(t, resp.Unfinished)
							assert.Equal(t, onDisk, snapshot(t, volume))
							assert.Equal(t, before, snapshot(t, home), resp.Unfinished)
						}
						adopted(t, home, volume, keep)
						if keep > 0 {
							backToAdopted(t, home, one)
						}
					})
					if !more {
						break
					}
				}
				assert.Greater(t, held, 5)
			}
		}
	}
}

// The same for a version before that is still in the home: it stays whole
// there until its revision is.
func TestAdoptVersionInTheHomeWithoutRoomAnywhere(t *testing.T) {
	unsynced(t)
	aside, stopped := 0, 0
	for n := 0; ; n++ {
		require.Less(t, n, 200)
		home, volume := adoptLocal(t)
		more := true
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			t.Run("full", func(t *testing.T) {
				failed := everyWrite(t, home, n)
				resp, err := tryAdopt(t, home, volume, 5)
				more = failed()
				if err == nil {
					assert.False(t, resp.Managed, resp.Unfinished)
				}
				if err == nil && resp.Done {
					return
				}
				stopped++
				if _, err := os.Stat(inVersion(home, 1, "")); err == nil {
					for name, body := range adoptedOne {
						if !strings.HasPrefix(body, "-> ") {
							assert.Equal(t, body, bodyOf(t, inVersion(home, 1, name)), name)
						}
					}
					return
				}
				aside++
				assert.False(t, revisionOf(t, home, 1).Incomplete)
				was, err := openTestSite(t, home).wasLive(rid(1))
				require.NoError(t, err)
				assert.True(t, was, "nothing else would tell that it was live")
			})
			adopted(t, home, volume, 5)
			assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
			backToLocal(t, home)
		})
		if !more {
			break
		}
	}
	assert.Positive(t, aside)
	assert.Greater(t, stopped, 5)
}

func TestAdoptPendingSwitchWithoutRoom(t *testing.T) {
	home, volume := managedPair(t)
	addVersionFiles(t, volume, rid(3), at(3), "", numbered(3))
	onVolume(t, home, volume, Request{Op: OpPrepare, ReleaseID: rid(3)})
	copyBodyFails(t, syscall.EDQUOT)
	resp := adoptResponse(t, home, volume, 5)
	assert.True(t, resp.Managed)
	assert.Equal(t, "managed/"+rid(2), linkOf(t, home, "current"), "still served")
	assert.Equal(t, "managed/"+rid(1), linkOf(t, home, "previous"))
	assert.Equal(t, "a2", bodyOf(t, filepath.Join(siteDir(home), "current", "a.css")))
	copyBody = io.Copy
	onVolume(t, home, volume, Request{Op: OpPrune})
	adoptsAfterManagedUse(t, home, volume, 5)
}

// The version is gone from the volume and the rest of the site is not. The
// managed worker no longer knows of the version, and its revision stays whole
// through what that one does.
func TestAdoptStoppedWhileLeavingTheVolume(t *testing.T) {
	home, volume := managedPair(t)
	stopAt(t, -1)
	settleStep = func(name string) error {
		if name == "adopt volume" {
			return errStopped
		}
		return nil
	}
	_, err := tryAdopt(t, home, volume, 5)
	require.ErrorIs(t, err, errStopped)
	settleStep = func(string) error { return nil }
	require.NoError(t, os.Rename(inVersion(volume, 1, ""), filepath.Join(releasesDir(volume), tmpPrefix+rid(1))))

	assert.Equal(t, "2 live", listed(t, onVolume(t, home, volume, Request{Op: OpList})))
	addVersionFiles(t, volume, rid(3), at(3), "", numbered(3))
	for _, op := range []string{OpRecover, OpPrepare, OpCommit, OpPrune} {
		onVolume(t, home, volume, Request{Op: op, ReleaseID: rid(3)})
	}
	assert.Equal(t, "3 live, 2 previous", listed(t, onVolume(t, home, volume, Request{Op: OpList})))
	adopted(t, home, volume, 5)
	assert.ElementsMatch(t, []string{rid(1), rid(2)}, revisionIDs(t, home))
	assert.False(t, revisionOf(t, home, 1).Incomplete)
	adoptedOneAgain(t, home)
}

// A managed site can have folders of these names that are the customer's.
func TestManagedSiteWithFoldersOfTheCustomer(t *testing.T) {
	home, volume := managedPair(t)
	mine := filepath.Join(objectsDir(home), keyOf("a", "a"))
	require.NoError(t, os.MkdirAll(objectsDir(home), 0o755))
	require.NoError(t, os.WriteFile(mine, []byte("mine"), 0o644))
	kept := filepath.Join(siteDir(home), "assets", "logo.svg")
	require.NoError(t, os.MkdirAll(filepath.Dir(kept), 0o755))
	require.NoError(t, os.WriteFile(kept, []byte("logo"), 0o644))
	managedUse(t, home, volume)
	assert.Equal(t, "mine", bodyOf(t, mine))
	assert.Equal(t, "logo", bodyOf(t, kept))
	closeFolder(t, revisionsDir(home), 0)
	onVolume(t, home, volume, Request{Op: OpRecover})
}

func TestAdoptRemovesNoHistoryForRoom(t *testing.T) {
	home, volume := managedPair(t)
	other := filepath.Join(home, "sites", otherDomain)
	asOther(t, home, func() { versions(t, home, 1, 3) })
	before := snapshot(t, other)
	copyBodyFails(t, syscall.EDQUOT)
	heldBack(t, home, volume, 5, "quota")
	assert.Equal(t, before, snapshot(t, other))
}

// adoptsAfterManagedUse runs what a managed site is used for and adopts it.
func adoptsAfterManagedUse(t *testing.T, home, volume string, keep int) {
	t.Helper()
	copyBody = io.Copy
	managedUse(t, home, volume)
	adopted(t, home, volume, keep)
}

// managedUse lists a managed site with versions 2 live and 1 before it, goes
// back to 1, publishes 3 and goes back again.
func managedUse(t *testing.T, home, volume string) {
	t.Helper()
	assert.Equal(t, "2 live, 1 previous", listed(t, onVolume(t, home, volume, Request{Op: OpList})))
	assert.True(t, onVolume(t, home, volume, Request{Op: OpInspect, ReleaseID: rid(1)}).Release.Previous)
	change := func(n int) {
		onVolume(t, home, volume, Request{Op: OpRecover})
		onVolume(t, home, volume, Request{Op: OpPrepare, ReleaseID: rid(n)})
		onVolume(t, home, volume, Request{Op: OpCommit, ReleaseID: rid(n)})
		onVolume(t, home, volume, Request{Op: OpPrune})
	}
	change(1)
	assert.Equal(t, "a1", bodyOf(t, filepath.Join(siteDir(home), "current", "a.css")))
	assert.Equal(t, "a2", bodyOf(t, filepath.Join(siteDir(home), "previous", "a.css")))
	assert.NoFileExists(t, filepath.Join(revisionsDir(home), rid(1)+manifestSuffix), "live again")
	req := Request{Op: OpExtract, Domain: testDomain, ReleaseID: rid(3)}
	resp, err := RunManaged(openHome(t, home), openHome(t, volume), req, archiveFile(t, zipOf(t, withIndex(numbered(3))...)), at(3))
	require.NoError(t, err)
	require.NotNil(t, resp.Extracted)
	change(3)
	assert.Equal(t, "3 live, 1 previous", listed(t, onVolume(t, home, volume, Request{Op: OpList})))
	change(1)
	assert.Equal(t, "g", bodyOf(t, filepath.Join(siteDir(home), "current", "gone.css")))
	assert.Equal(t, "managed/"+rid(3), linkOf(t, home, "previous"))
}

func TestAdoptInterrupted(t *testing.T) {
	unsynced(t)
	builds := map[string]func(*testing.T) (string, string){
		"volume": managedPair,
		"plain":  func(t *testing.T) (string, string) { return managedPairOf(t, adoptedPlain) },
		"home":   adoptLocal,
		"pending": func(t *testing.T) (string, string) {
			home, volume := managedPair(t)
			addVersionFiles(t, volume, rid(3), at(3), "", numbered(3))
			onVolume(t, home, volume, Request{Op: OpPrepare, ReleaseID: rid(3)})
			return home, volume
		},
	}
	for name, build := range builds {
		one := adoptedOne
		if name == "plain" {
			one = adoptedPlain
		}
		for _, keep := range []int{0, 5} {
			builtHome, builtVolume := build(t)
			home, volume := copyOfPair(t, builtHome, builtVolume)
			seen := stopAt(t, -1)
			adopted(t, home, volume, keep)
			want := snapshot(t, siteDir(home))
			points := *seen
			for i, point := range points {
				// kill returns the site as the kill left it.
				kill := func(t *testing.T) (string, string) {
					home, volume := copyOfPair(t, builtHome, builtVolume)
					stopAt(t, i)
					_, err := tryAdopt(t, home, volume, keep)
					require.ErrorIs(t, err, errStopped)
					settleStep = func(string) error { return nil }
					assert.Equal(t, "a2", bodyOf(t, filepath.Join(siteDir(home), "current", "a.css")))
					if name != "plain" {
						assert.Equal(t, "js1", readable(filepath.Join(siteDir(home), "previous", onlyJS)))
					}
					return home, volume
				}
				t.Run(fmt.Sprint(name, "/", keep, "/", i, " ", point), func(t *testing.T) {
					killedHome, killedVolume := kill(t)
					stopped := func(t *testing.T) (string, string) { return copyOfPair(t, killedHome, killedVolume) }
					home, volume := stopped(t)
					adopted(t, home, volume, keep)
					assert.Equal(t, want, snapshot(t, siteDir(home)))
					if keep > 0 && name != "home" {
						backToAdopted(t, home, one)
					}

					if name != "volume" && name != "plain" {
						return
					}
					home, volume = stopped(t)
					if _, err := os.Stat(inVersion(volume, 1, "")); err != nil {
						// All is in the home by now.
						require.Contains(t, offTheVolume, point)
						onVolume(t, home, volume, Request{Op: OpPrune})
						adopted(t, home, volume, keep)
						return
					}
					adoptsAfterManagedUse(t, home, volume, keep)

					home, volume = stopped(t)
					onVolume(t, home, volume, Request{Op: OpPrune})
					assert.DirExists(t, inVersion(volume, 1, ""), "still the version before")
					assert.Equal(t, "managed/"+rid(1), linkOf(t, home, "previous"))
					assert.NoDirExists(t, revisionsDir(home))
					assert.NoFileExists(t, filepath.Join(siteDir(home), historyName))

					home, volume = stopped(t)
					onVolume(t, home, volume, Request{Op: OpDeleteRelease, ReleaseID: rid(1)})
					assert.Equal(t, "2 live", listed(t, onVolume(t, home, volume, Request{Op: OpList})))
					adopted(t, home, volume, keep)
					if keep > 0 {
						assert.Empty(t, revisionIDs(t, home), "a deleted version does not come back")
					}

					home, volume = stopped(t)
					onVolume(t, home, volume, Request{Op: OpRemove, Keep: &keep})
					assert.Equal(t, []string{"managed"}, append(entries(t, siteDir(home)), missingManaged(t, home)...))
				})
			}
		}
	}
}

// The customer changes, at any moment, a live file that the revision has only
// there. The volume has the last good copy then.
func TestAdoptWhileTheCustomerEdits(t *testing.T) {
	unsynced(t)
	for kind, one := range kindsOfSite {
		builtHome, builtVolume := managedPairOf(t, one)
		home, volume := copyOfPair(t, builtHome, builtVolume)
		seen := stopAt(t, -1)
		adopted(t, home, volume, 5)
		points := *seen
		for i, point := range points {
			if slices.Contains(offTheVolume, point) {
				continue // an edit costs the revision that file, as ever
			}
			for _, killed := range []bool{false, true} {
				t.Run(fmt.Sprint(kind, "/", i, " ", point, "/", killed), func(t *testing.T) {
					home, volume := copyOfPair(t, builtHome, builtVolume)
					edit := func() {
						require.NoError(t, os.WriteFile(inVersion(home, 2, "same.css"), []byte("mine"), 0o644))
					}
					n := 0
					settleStep = func(string) error {
						if n++; n != i+1 {
							return nil
						}
						if edit(); killed {
							return errStopped
						}
						return nil
					}
					t.Cleanup(func() { settleStep = func(string) error { return nil } })
					if killed {
						_, err := tryAdopt(t, home, volume, 5)
						require.ErrorIs(t, err, errStopped)
					}
					adopted(t, home, volume, 5)
					assert.False(t, revisionOf(t, home, 1).Incomplete)
					assert.Equal(t, "mine", bodyOf(t, inVersion(home, 2, "same.css")))
					backToAdopted(t, home, one)
				})
			}
		}
	}
}

// What the edit takes from the revision does not fit any more.
func TestAdoptWithoutRoomForAnEditedFile(t *testing.T) {
	for kind, one := range kindsOfSite {
		t.Run(kind, func(t *testing.T) {
			home, volume := managedPairOf(t, one)
			settleStep = func(name string) error {
				if name == "adopt volume" {
					copyBodyFails(t, syscall.ENOSPC)
					return os.WriteFile(inVersion(home, 2, "same.css"), []byte("mine"), 0o644)
				}
				return nil
			}
			t.Cleanup(func() { settleStep = func(string) error { return nil } })
			before, onDisk := snapshot(t, home), snapshot(t, volume)
			resp := adoptResponse(t, home, volume, 5)
			settleStep = func(string) error { return nil }
			assert.True(t, resp.Managed)
			assert.Contains(t, resp.Unfinished, "same.css")
			before[filepath.Join("sites", testDomain, "releases", rid(2), "same.css")] = "mine"
			assert.Equal(t, before, snapshot(t, home))
			assert.Equal(t, onDisk, snapshot(t, volume))
			adoptsAfterManagedUse(t, home, volume, 5)
		})
	}
}

// A second run that has to undo finds what the first one left.
func TestAdoptUndoneAfterAStop(t *testing.T) {
	unsynced(t)
	for kind, one := range kindsOfSite {
		for _, keep := range []int{0, 5} {
			seen := stopAt(t, -1)
			home, volume := managedPairOf(t, one)
			adopted(t, home, volume, keep)
			points := *seen
			for i, point := range points {
				if slices.Contains(offTheVolume, point) {
					continue // the volume has nothing any more
				}
				t.Run(fmt.Sprint(kind, "/", keep, "/", i, " ", point), func(t *testing.T) {
					home, volume := managedPairOf(t, one)
					before, onDisk := snapshot(t, home), snapshot(t, volume)
					files := filesUnder(t, home)
					stopAt(t, i)
					_, err := tryAdopt(t, home, volume, keep)
					require.ErrorIs(t, err, errStopped)
					settleStep = func(string) error { return nil }
					// The home is as full as the kill left it. It has room for
					// the links and for the manifest and its folder that tell
					// of the adoption, which that run needed too.
					fullFrom(t, home, 0, files+2, syscall.EDQUOT)
					resp := adoptResponse(t, home, volume, keep)
					assert.True(t, resp.Managed)
					assert.Equal(t, before, snapshot(t, home), resp.Unfinished)
					assert.Equal(t, onDisk, snapshot(t, volume))
				})
			}
		}
	}
}

// The site has a history and a revision of its own, which an undo in a full
// account leaves as they were.
func TestAdoptUndoneInAFullAccount(t *testing.T) {
	for kind, one := range kindsOfSite {
		for _, keep := range []int{0, 5} {
			for _, blocks := range []bool{false, true} {
				t.Run(fmt.Sprint(kind, "/", keep, "/", blocks), func(t *testing.T) {
					home, volume := managedPairOf(t, one)
					s := openTestSite(t, home)
					require.NoError(t, s.writeHistory([]string{rid(1), rid(8)}))
					if keep > 0 {
						require.NoError(t, s.ensureRevisions())
						m := &Manifest{Format: manifestFormat, ID: rid(8), Replaced: at(1), Entries: []ManifestEntry{{Path: "gone.css", Size: 1, Key: keyOf("gone.css", "g")}}}
						require.NoError(t, writeManifest(s.revisions, rid(8)+manifestSuffix, m))
						require.NoError(t, os.WriteFile(objectPath(home, "gone.css", "g"), []byte("g"), 0o644))
					}
					before, onDisk := snapshot(t, home), snapshot(t, volume)
					files, used := filesUnder(t, home), usedBy(t, home)
					settleStep = func(name string) error {
						if name != "adopt volume" {
							return nil
						}
						if !blocks {
							fullFrom(t, home, 0, files+2, syscall.EDQUOT)
							return syscall.EDQUOT
						}
						// What the adoption needed to replace the history.
						limit := max(usedBy(t, home), used+4096)
						was := writeBody
						t.Cleanup(func() { writeBody = was })
						writeBody = func(f *os.File, b []byte) (int, error) {
							if usedBy(t, home) >= limit {
								return 0, syscall.EDQUOT
							}
							return was(f, b)
						}
						return syscall.EDQUOT
					}
					t.Cleanup(func() { settleStep = func(string) error { return nil } })
					resp := adoptResponse(t, home, volume, keep)
					assert.True(t, resp.Managed)
					assert.Equal(t, before, snapshot(t, home), resp.Unfinished)
					assert.Equal(t, onDisk, snapshot(t, volume))
				})
			}
		}
	}
}

// The number of revisions to keep can change between a stopped run and the
// next.
func TestAdoptStoppedThenKeepChanged(t *testing.T) {
	unsynced(t)
	for kind, one := range kindsOfSite {
		for _, keep := range []int{0, 5} {
			home, volume := managedPairOf(t, one)
			adopted(t, home, volume, keep)
			want := snapshot(t, siteDir(home))
			home, volume = managedPairOf(t, one)
			seen := stopAt(t, -1)
			adopted(t, home, volume, 5-keep)
			points := *seen
			for i, point := range points {
				if slices.Contains(offTheVolume, point) {
					continue // it was adopted
				}
				t.Run(fmt.Sprint(kind, "/", 5-keep, "/", i, " ", point), func(t *testing.T) {
					home, volume := managedPairOf(t, one)
					stopAt(t, i)
					_, err := tryAdopt(t, home, volume, 5-keep)
					require.ErrorIs(t, err, errStopped)
					settleStep = func(string) error { return nil }
					assert.Empty(t, adopted(t, home, volume, keep).Removed)
					got := snapshot(t, siteDir(home))
					if keep == 0 {
						// The list of the live version is only not needed.
						delete(got, filepath.Join("releases", rid(2)+manifestSuffix))
					}
					assert.Equal(t, want, got)
				})
			}
		}
	}
}

// Other revisions can be from after now when the clock went back.
func TestAdoptKeepsTheVersionWhateverTheClock(t *testing.T) {
	home, volume := managedPairOf(t, adoptedPlain)
	s := openTestSite(t, home)
	require.NoError(t, s.ensureRevisions())
	m := &Manifest{Format: manifestFormat, ID: rid(8), Replaced: at(4).AddDate(1, 0, 0)}
	require.NoError(t, writeManifest(s.revisions, rid(8)+manifestSuffix, m))
	settleStep = func(name string) error {
		if name == "adopt volume" {
			assert.Contains(t, revisionIDs(t, home), rid(1), "it tells of the adoption")
		}
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
	resp := adoptResponse(t, home, volume, 1)
	assert.False(t, resp.Managed)
	assert.Contains(t, revisionIDs(t, home), rid(1))
	assert.False(t, revisionOf(t, home, 1).Incomplete)
}

// A kill while adopting is undone leaves a site that the next run, of either
// worker, puts right.
func TestAdoptStoppedWhileUndoing(t *testing.T) {
	unsynced(t)
	for kind, one := range kindsOfSite {
		for _, keep := range []int{0, 5} {
			// Each round stops one step later, until none is left.
			for n, more := 0, true; more; n++ {
				require.Less(t, n, 50)
				t.Run(fmt.Sprint(kind, "/", keep, "/", n), func(t *testing.T) {
					for _, managed := range []bool{false, true} {
						home, volume := managedPairOf(t, one)
						before := snapshot(t, home)
						undoing, steps := false, 0
						settleStep = func(name string) error {
							if name == "adopt volume" {
								undoing = true
								return syscall.ENOSPC
							}
							if !undoing {
								return nil
							}
							if steps++; steps == n+1 {
								return errStopped
							}
							if steps > n+1 {
								return errStopped // dead is dead
							}
							return nil
						}
						resp := adoptResponse(t, home, volume, keep)
						settleStep = func(string) error { return nil }
						require.True(t, resp.Managed)
						more = steps > n
						assert.DirExists(t, inVersion(volume, 1, ""))
						assert.Equal(t, "2 live, 1 previous", listed(t, onVolume(t, home, volume, Request{Op: OpList})))
						if managed {
							onVolume(t, home, volume, Request{Op: OpPrune})
							assert.Equal(t, before, snapshot(t, home))
							managedUse(t, home, volume)
						}
						adopted(t, home, volume, keep)
					}
				})
			}
		}
	}
}

// missingManaged is "managed" once the link is gone, for a kill that late.
func missingManaged(t *testing.T, home string) []string {
	t.Helper()
	if linkOf(t, home, "managed") == "" {
		return []string{"managed"}
	}
	return nil
}

func TestAdoptNeedsKeep(t *testing.T) {
	home, volume := managedPair(t)
	six := MaxRevisions + 1
	for _, keep := range []*int{nil, &six} {
		_, err := RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpAdopt, Domain: testDomain, Keep: keep}, nil, time.Now())
		require.Error(t, err)
	}
	keep := 5
	_, err := Run(openHome(t, home), Request{Op: OpAdopt, Domain: "fresh.example", Keep: &keep}, nil, time.Now())
	require.Error(t, err, "only with the volume")
}

// The version before is in two places until its adoption ends, and none of
// them may be lost to a publish of another site on a full quota.
func TestFreeingLeavesAStoppedAdoption(t *testing.T) {
	unsynced(t)
	full := func(t *testing.T, home string, req Request, archive *os.File) {
		t.Helper()
		t.Run(req.Op, func(t *testing.T) {
			onEveryWrite(t, func(bool) error { return syscall.EDQUOT })
			req.Domain = otherDomain
			resp, err := Run(openHome(t, home), req, archive, at(20))
			require.NoError(t, err)
			require.NotNil(t, resp.Error)
			assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
			assert.NotEmpty(t, resp.Removed)
		})
	}
	ways := map[string]func(t *testing.T, home, volume string, keep int){
		"extract": func(t *testing.T, home, _ string, keep int) {
			full(t, home, Request{Op: OpExtract, ReleaseID: rid(15), Keep: &keep}, archiveFile(t, zipOf(t, withIndex(big(15))...)))
		},
		"restore": func(t *testing.T, home, _ string, keep int) {
			full(t, home, Request{Op: OpRestore, ReleaseID: rid(13), Keep: &keep}, nil)
		},
		"make room": func(t *testing.T, home, volume string, keep int) {
			dir := filepath.Join(volume, "sites", thirdDomain, "releases", rid(21))
			require.NoError(t, os.MkdirAll(dir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("x"), 0o644))
			free := uint64(manifestRoom + 2*diskBlock - 1) // one byte short
			for range 20 {
				resp, err := RunManaged(openHome(t, home), openHome(t, volume),
					Request{Op: OpMakeRoom, Domain: thirdDomain, ReleaseID: rid(21), Keep: &keep, QuotaFree: &free}, nil, at(20))
				require.NoError(t, err)
				if resp.Error != nil {
					assert.Equal(t, CodeQuotaExceeded, resp.Error.Code)
					return
				}
			}
			t.Fatal("there is always more to free")
		},
	}
	for kind, one := range kindsOfSite {
		builtHome, builtVolume := managedPairOf(t, one)
		asOther(t, builtHome, func() { versions(t, builtHome, 11, 14) })
		for _, keep := range []int{1, 5} {
			home, volume := copyOfPair(t, builtHome, builtVolume)
			seen := stopAt(t, -1)
			adopted(t, home, volume, keep)
			for i, point := range *seen {
				killedHome, killedVolume := copyOfPair(t, builtHome, builtVolume)
				stopAt(t, i)
				_, err := tryAdopt(t, killedHome, killedVolume, keep)
				require.ErrorIs(t, err, errStopped)
				settleStep = func(string) error { return nil }
				for way, free := range ways {
					t.Run(fmt.Sprint(kind, "/", keep, "/", i, " ", point, "/", way), func(t *testing.T) {
						home, volume := copyOfPair(t, killedHome, killedVolume)
						site := snapshot(t, siteDir(home))

						free(t, home, volume, keep)
						assert.Equal(t, site, snapshot(t, siteDir(home)))
						left := 0
						asOther(t, home, func() { left = len(revisionIDs(t, home)) })
						if way == "restore" {
							assert.Equal(t, 1, left, "only the one brought back")
						} else {
							assert.Zero(t, left)
						}

						onVolume(t, home, volume, Request{Op: OpPrune, Keep: &keep})
						adopted(t, home, volume, keep)
						assert.Equal(t, "a2", bodyOf(t, filepath.Join(siteDir(home), "current", "a.css")))
						require.Equal(t, []string{rid(1)}, revisionIDs(t, home))
						assert.False(t, revisionOf(t, home, 1).Incomplete)
						backToAdopted(t, home, one)
					})
				}
			}
		}
	}
}

// With the version gone from the volume the site is in the home for good, so
// a link that cannot be removed then is only noted and goes the next time.
func TestAdoptWithoutRemovingTheLink(t *testing.T) {
	home, volume := managedPair(t)
	was := flush
	t.Cleanup(func() { flush = was })
	settleStep = func(name string) error {
		if name == "adopt managed link" {
			flush = func(*os.File) error { return syscall.EACCES }
		}
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
	resp := adoptResponse(t, home, volume, 5)
	flush = was
	settleStep = func(string) error { return nil }
	assert.False(t, resp.Managed)
	assert.NotEmpty(t, resp.Unfinished)
	assert.NoDirExists(t, siteDir(volume))
	assert.NotEmpty(t, linkOf(t, home, managedLink))
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
	adopted(t, home, volume, 5)
	adoptedOneAgain(t, home)
}

// A version that only the home has, as a revision, was live: a repeated deploy
// must not build it on the volume, where it would look like one half adopted.
func TestManagedInspectOfARevision(t *testing.T) {
	keep := 5
	home, volume := managedPair(t)
	stopAdoptAt(t, home, volume, "adopt managed link")
	assert.True(t, onVolume(t, home, volume, Request{Op: OpInspect, ReleaseID: rid(1), Keep: &keep}).Retired)
	for _, req := range []Request{{Op: OpInspect, ReleaseID: rid(3), Keep: &keep}, {Op: OpInspect, ReleaseID: rid(1)}} {
		req.Domain = testDomain
		resp, err := RunManaged(openHome(t, home), openHome(t, volume), req, nil, at(5))
		require.NoError(t, err)
		require.NotNil(t, resp.Error)
		assert.Equal(t, CodeReleaseMissing, resp.Error.Code)
	}
	if os.Geteuid() == 0 {
		return
	}
	closeFolder(t, revisionsDir(home), 0)
	resp, err := RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpInspect, Domain: testDomain, ReleaseID: rid(1), Keep: &keep}, nil, at(5))
	require.NoError(t, err)
	require.NotNil(t, resp.Error, "history stops no publish")
}

// A deploy that was refused takes back its folder and nothing else.
func TestManagedDiscard(t *testing.T) {
	keep := 5
	home, volume := managedPair(t)
	stopAdoptAt(t, home, volume, "adopt managed link")
	addVersionFiles(t, volume, rid(1), at(5), "", numbered(1))
	addVersionFiles(t, volume, rid(3), at(3), "", numbered(3))
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), linkPrevious)))
	setLink(t, home, linkPrevious, "managed/"+rid(3))
	want := snapshotOfRevision(t, home, 1)
	discard := func(n int) {
		onVolume(t, home, volume, Request{Op: OpDiscard, ReleaseID: rid(n), Keep: &keep})
	}
	discard(1)
	assert.NoDirExists(t, inVersion(volume, 1, ""))
	assert.Equal(t, want, snapshotOfRevision(t, home, 1))
	discard(1)
	discard(3)
	assert.DirExists(t, inVersion(volume, 3, ""), "the version before is not what a deploy takes back")
	resp, err := RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpDiscard, Domain: testDomain, ReleaseID: rid(2), Keep: &keep}, nil, at(5))
	require.NoError(t, err)
	require.NotNil(t, resp.Error)
	assert.Equal(t, CodeReleaseLive, resp.Error.Code)
	_, err = RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpDiscard, Domain: testDomain, ReleaseID: rid(3)}, nil, at(5))
	require.Error(t, err, "only with the setting")
}

// Killed inside the removal the version can be gone from the volume and the
// site not yet, so the volume's worker is still the one to delete it.
func TestManagedDeleteOfAnAdoptedVersion(t *testing.T) {
	for kind, one := range kindsOfSite {
		t.Run(kind, func(t *testing.T) {
			setup := func(t *testing.T) (home, volume string) {
				home, volume = managedPairOf(t, one)
				stopAdoptAt(t, home, volume, "adopt managed link")
				require.NoError(t, os.MkdirAll(releasesDir(volume), 0o755))
				require.Equal(t, []string{rid(1)}, revisionIDs(t, home))
				return home, volume
			}
			keep := 5
			home, volume := setup(t)
			onVolume(t, home, volume, Request{Op: OpDeleteRelease, ReleaseID: rid(1), Keep: &keep})
			assert.NoDirExists(t, revisionsDir(home))
			assert.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
			assert.Empty(t, linkOf(t, home, linkPrevious))
			adopted(t, home, volume, 5)
			assert.Empty(t, revisionIDs(t, home), "it does not come back")

			// What cannot be removed is not answered as done.
			if os.Geteuid() == 0 {
				return
			}
			home, volume = setup(t)
			closeFolder(t, revisionsDir(home), 0o555)
			_, err := RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: rid(1), Keep: &keep}, nil, at(5))
			require.Error(t, err)
			for _, mode := range []os.FileMode{0, 0o400} {
				require.NoError(t, os.Chmod(revisionsDir(home), mode))
				_, err = RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpDeleteRelease, Domain: testDomain, ReleaseID: rid(1), Keep: &keep}, nil, at(5))
				require.ErrorIs(t, err, os.ErrPermission, "mode %o", mode)
			}
			require.NoError(t, os.Chmod(revisionsDir(home), 0o755))
			onVolume(t, home, volume, Request{Op: OpDeleteRelease, ReleaseID: rid(1), Keep: &keep})
			assert.Empty(t, revisionIDs(t, home))
		})
	}
}

// The history the site had comes back with the take-back of a stopped adoption.
func TestTakeBackRestoresTheHistory(t *testing.T) {
	keep := 5
	home, volume := managedPair(t)
	require.NoError(t, openTestSite(t, home).writeHistory([]string{rid(8)}))
	before := snapshot(t, home)
	stopAdoptAt(t, home, volume, "adopt sync")
	require.Contains(t, bodyOf(t, filepath.Join(siteDir(home), historyName)), rid(1))
	resp := onVolume(t, home, volume, Request{Op: OpRecover, Keep: &keep})
	assert.Empty(t, resp.Unfinished)
	assert.Equal(t, before, snapshot(t, home))
}

// By the time it is written all else is done, so a full account is recovered.
func TestTakeBackWithoutRoomForTheHistory(t *testing.T) {
	keep := 5
	home, volume := managedPair(t)
	require.NoError(t, openTestSite(t, home).writeHistory([]string{rid(8)}))
	before := snapshot(t, home)
	stopAdoptAt(t, home, volume, "adopt sync")
	was := writeBody
	writeBody = func(*os.File, []byte) (int, error) { return 0, syscall.EDQUOT }
	t.Cleanup(func() { writeBody = was })
	resp := onVolume(t, home, volume, Request{Op: OpRecover, Keep: &keep})
	assert.Contains(t, resp.Unfinished, historyName)
	after, name := snapshot(t, home), "sites/"+testDomain+"/"+historyName
	assert.Contains(t, after[name], rid(1), "it was live, so that is true")
	after[name] = before[name]
	assert.Equal(t, before, after)

	writeBody = was
	adopted(t, home, volume, keep)
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
	assert.Equal(t, []string{rid(8), rid(1)}, func() []string { ids, err := openTestSite(t, home).readHistory(); require.NoError(t, err); return ids }())
}
