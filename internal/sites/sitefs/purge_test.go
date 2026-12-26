package sitefs

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const thirdDomain = "third.example"

func purge(t *testing.T, home string) *Response {
	t.Helper()
	keep := 0
	resp, err := Run(openHome(t, home), Request{Op: OpPurge, Keep: &keep}, nil, at(20))
	require.NoError(t, err)
	return resp
}

// afterPurge is what a purge must leave: everything but the revisions, and
// but the assets kept where no version is live.
func afterPurge(t *testing.T, home string, notLive ...string) map[string]string {
	t.Helper()
	left := snapshot(t, home)
	for name := range left {
		if strings.Contains(name, "/revisions") {
			delete(left, name)
		}
		for _, domain := range notLive {
			if strings.HasPrefix(name, "sites/"+domain+"/assets") || name == "sites/"+domain+"/previous" {
				delete(left, name)
			}
		}
	}
	return left
}

func TestPurge(t *testing.T) {
	home := twoSites(t)
	other, third := filepath.Join(home, "sites", otherDomain), filepath.Join(home, "sites", thirdDomain)
	// One without a live version, one with a version not settled yet.
	require.NoError(t, os.Remove(filepath.Join(other, "current")))
	mine := siteDir(home)
	require.NoError(t, os.Rename(mine, mine+".aside"))
	versions(t, home, 21, 22)
	deployed(t, home, 23, big(23))
	require.NoError(t, os.Rename(mine, third))
	require.NoError(t, os.Rename(mine+".aside", mine))
	require.NoError(t, os.WriteFile(filepath.Join(home, "sites", "notes"), nil, 0o644))

	links := func(dir string) (current, previous string) {
		current, _ = os.Readlink(filepath.Join(dir, "current"))
		previous, _ = os.Readlink(filepath.Join(dir, "previous"))
		return current, previous
	}
	want := afterPurge(t, home, otherDomain)
	assert.Equal(t, &Response{Done: true}, purge(t, home))
	assert.Equal(t, want, snapshot(t, home))
	assert.Zero(t, finished(t, home, 0, at(20), Request{Op: OpUsage}).Usage.Revisions)
	for _, dir := range []string{mine, other, third} {
		assert.FileExists(t, filepath.Join(dir, historyName))
	}
	assert.DirExists(t, filepath.Join(mine, "previous", "assets"), "open pages still need it")
	assert.NoDirExists(t, filepath.Join(other, "assets"))
	current, previous := links(third)
	assert.Equal(t, "releases/"+rid(23), current)
	assert.Equal(t, "releases/"+rid(22), previous, "whole until it is settled")
	assert.DirExists(t, filepath.Join(other, "releases", rid(14)), "all this site has")

	assert.Equal(t, &Response{Done: true}, purge(t, home))
	assert.Equal(t, want, snapshot(t, home))
	assert.Equal(t, &Response{Done: true}, purge(t, t.TempDir()), "no sites at all")
}

func TestPurgeLeavesWhatIsNotOurs(t *testing.T) {
	home := twoSites(t)
	notes := []string{"notes", "assets/notes", "revisions/notes", "revisions/objects/notes", "revisions/" + rid(9) + ".txt"}
	for _, name := range notes {
		require.NoError(t, os.WriteFile(filepath.Join(siteDir(home), name), []byte("mine"), 0o644))
	}
	// Folders and links of the customer under our names.
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, rid(1)+manifestSuffix), []byte("mine"), 0o644))
	other := filepath.Join(home, "sites", otherDomain)
	require.NoError(t, os.RemoveAll(filepath.Join(other, "revisions")))
	require.NoError(t, os.Symlink(outside, filepath.Join(other, "revisions")))
	assert.Equal(t, &Response{Done: true}, purge(t, home))
	for _, name := range notes {
		assert.Equal(t, "mine", bodyOf(t, filepath.Join(siteDir(home), name)))
	}
	assert.FileExists(t, filepath.Join(outside, rid(1)+manifestSuffix))
	assert.Empty(t, revisionIDs(t, home))
	assert.Equal(t, []string{"notes"}, objectNames(t, home))
}

// Behind a current that is not ours something may be served.
func TestPurgeWithAForeignCurrent(t *testing.T) {
	home := twoSites(t)
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	setLink(t, home, "current", "releases/mine")
	want := afterPurge(t, home)
	assert.Equal(t, &Response{Done: true}, purge(t, home))
	assert.Equal(t, want, snapshot(t, home))
}

// The manifest in the home is all that tells of a stopped adoption. Without it
// the version that only the volume has would be one that nobody needs.
func TestPurgeLeavesAStoppedAdoption(t *testing.T) {
	unsynced(t)
	zero := 0
	purgeBoth := func(t *testing.T, home, volume string) *Response {
		t.Helper()
		resp, err := RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpPurge, Keep: &zero}, nil, at(20))
		require.NoError(t, err)
		require.True(t, resp.Done)
		return resp
	}
	for name, one := range kindsOfSite {
		builtHome, builtVolume := managedPairOf(t, one)
		asOther(t, builtHome, func() { versions(t, builtHome, 11, 14) })
		for _, keep := range []int{0, 5} {
			home, volume := copyOfPair(t, builtHome, builtVolume)
			seen := stopAt(t, -1)
			adopted(t, home, volume, keep)
			points := *seen
			for i, point := range points {
				t.Run(fmt.Sprint(name, "/", keep, "/", i, " ", point), func(t *testing.T) {
					home, volume := copyOfPair(t, builtHome, builtVolume)
					stopAt(t, i)
					_, err := tryAdopt(t, home, volume, keep)
					require.ErrorIs(t, err, errStopped)
					settleStep = func(string) error { return nil }
					if _, err := os.Stat(inVersion(volume, 1, "")); err != nil {
						require.Contains(t, offTheVolume, point)
						assert.Empty(t, purgeBoth(t, home, volume).Unfinished)
						return
					}
					site, onDisk := snapshot(t, siteDir(home)), snapshot(t, volume)
					begun := false
					for name := range site {
						begun = begun || strings.HasSuffix(name, manifestSuffix) && strings.Contains(name, "revisions/")
					}
					resp := purgeBoth(t, home, volume)
					if begun {
						assert.Contains(t, resp.Unfinished, rid(1))
						assert.Equal(t, site, snapshot(t, siteDir(home)))
					}
					assert.Equal(t, onDisk, snapshot(t, volume))
					assert.NoDirExists(t, filepath.Join(home, "sites", otherDomain, "revisions"), "the others go on")

					assert.Empty(t, onVolume(t, home, volume, Request{Op: OpPrune, Keep: &zero}).Removed)
					assert.DirExists(t, inVersion(volume, 1, ""))
					adopted(t, home, volume, 0)
					assert.Empty(t, purgeBoth(t, home, volume).Unfinished)
					assert.Empty(t, revisionIDs(t, home))
				})
			}
		}
	}
	t.Run("its revision was lost", func(t *testing.T) {
		home, volume := managedPair(t)
		stopAdoptAt(t, home, volume, "adopt volume")
		require.NoError(t, os.RemoveAll(revisionsDir(home)))
		require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
		before := snapshot(t, home)
		assert.Contains(t, purgeBoth(t, home, volume).Unfinished, rid(1))
		assert.Equal(t, before, snapshot(t, home), "previous still tells of it")
	})
	for _, req := range []Request{{Op: OpPurge}, {Op: OpPurge, Keep: new(5)}, {Op: OpPurge, Keep: &zero, Domain: testDomain}} {
		home, volume := managedPair(t)
		_, err := RunManaged(openHome(t, home), openHome(t, volume), req, nil, at(20))
		requireFailure(t, err)
	}
}

// One site that cannot be cleared does not keep the others.
func TestPurgeGoesOn(t *testing.T) {
	home := twoSites(t)
	closeFolder(t, revisionsDir(home), 0)
	resp := purge(t, home)
	assert.True(t, resp.Done)
	assert.Contains(t, resp.Unfinished, testDomain)
	assert.NotContains(t, resp.Unfinished, otherDomain)
	assert.NoDirExists(t, filepath.Join(home, "sites", otherDomain, "revisions"))
	require.NoError(t, os.Chmod(revisionsDir(home), 0o755))
	assert.Equal(t, &Response{Done: true}, purge(t, home))
	assert.NoDirExists(t, revisionsDir(home))
}

func TestPurgeRefusesBadRequests(t *testing.T) {
	home := twoSites(t)
	before := snapshot(t, home)
	zero, one := 0, 1
	for _, req := range []Request{
		{Op: OpPurge},
		{Op: OpPurge, Keep: &one},
		{Op: OpPurge, Keep: &zero, Domain: testDomain},
	} {
		_, err := Run(openHome(t, home), req, nil, at(20))
		requireFailure(t, err)
	}
	assert.Equal(t, before, snapshot(t, home))
}

// Without a live version nothing is settled, and the answer says when something
// waits for it.
func TestSettleTellsWhatIsPending(t *testing.T) {
	settle := func(home string) *Response { return finished(t, home, 5, at(9), Request{Op: OpSettle}) }
	home := t.TempDir()
	publish(t, home, 5, 1, numbered(1))
	deployed(t, home, 2, numbered(2))
	assert.False(t, settle(home).Pending)
	deployed(t, home, 3, numbered(3))
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	assert.True(t, settle(home).Pending)
	// Also one that a stopped settling had set aside.
	require.NoError(t, os.Rename(inVersion(home, 2, ""), filepath.Join(releasesDir(home), tmpPrefix+rid(2))))
	assert.True(t, settle(home).Pending)
	require.NoError(t, os.RemoveAll(filepath.Join(releasesDir(home), tmpPrefix+rid(2))))
	assert.False(t, settle(home).Pending)
}

// The switch takes previous from a version that is not settled. Then only the
// history tells that it was live.
func TestActivateRemembersWhatIsNotSettled(t *testing.T) {
	home := t.TempDir()
	deployed(t, home, 1, numbered(1))
	deployed(t, home, 2, numbered(2))
	candidate(t, home, 3, numbered(3))
	finished(t, home, 5, at(3), Request{Op: OpActivate, ReleaseID: rid(2)})
	assert.NoFileExists(t, filepath.Join(siteDir(home), historyName), "nothing changed")
	finished(t, home, 5, at(3), Request{Op: OpActivate, ReleaseID: rid(3)})
	assert.True(t, finished(t, home, 5, at(3), Request{Op: OpInspect, ReleaseID: rid(1)}).Retired)
}

// waiting is a site on the volume whose version 3, with a file of that many
// KiB, waits there, beside another site with revisions.
func waiting(t *testing.T, kib int) (home, volume string) {
	t.Helper()
	home, volume = managedPair(t)
	asOther(t, home, func() { versions(t, home, 11, 14) })
	addVersionFiles(t, volume, rid(3), at(3), "", map[string]string{"index.html": "three", "a.css": strings.Repeat("x", kib<<10)})
	return home, volume
}

func roomFor(t *testing.T, home, volume string, free, limit uint64) *Response {
	t.Helper()
	keep := 5
	resp, err := RunManaged(openHome(t, home), openHome(t, volume),
		Request{Op: OpMakeRoom, Domain: testDomain, ReleaseID: rid(3), Keep: &keep, QuotaFree: &free, LiveLimit: limit}, nil, at(20))
	require.NoError(t, err)
	return resp
}

func TestMakeRoom(t *testing.T) {
	home, volume := waiting(t, 100)
	own, onDisk := snapshot(t, siteDir(home)), snapshot(t, volume)
	// What it needs: two files, a folder and what a switch writes, less the
	// live version, which gives way.
	old := usedBy(t, inVersion(home, 2, ""))
	need := uint64(100<<10+4<<10+4<<10) + manifestRoom - old
	assert.Equal(t, &Response{Done: true}, roomFor(t, home, volume, need, 0), "enough is free")

	assets := filepath.Join(home, "sites", otherDomain, "assets")
	require.DirExists(t, assets)
	resp := roomFor(t, home, volume, need-1, 0)
	assert.True(t, resp.Done)
	assert.NoDirExists(t, assets, "the first step, which gives nothing: revisions have the same files")
	assert.Equal(t, []string{otherDomain + "/" + rid(11)}, resp.Removed)

	resp = roomFor(t, home, volume, need-(65<<10), 0)
	assert.Equal(t, []string{otherDomain + "/" + rid(12)}, resp.Removed)
	assert.Equal(t, own, snapshot(t, siteDir(home)))
	assert.Equal(t, onDisk, snapshot(t, volume))
	asOther(t, home, func() { checkSite(t, home, 5) })
}

func TestMakeRoomForNothing(t *testing.T) {
	home, volume := waiting(t, 100)
	before := snapshot(t, home)
	short := roomFor(t, home, volume, 0, 0)
	require.NotNil(t, short.Error)
	assert.Equal(t, CodeQuotaExceeded, short.Error.Code)
	live := roomFor(t, home, volume, 1<<30, 100<<10)
	require.NotNil(t, live.Error, "no history counts there")
	assert.Equal(t, CodeQuotaExceeded, live.Error.Code)
	assert.Empty(t, append(short.Removed, live.Removed...))
	assert.Equal(t, before, snapshot(t, home))

	keep := 5
	for _, req := range []Request{
		{Op: OpMakeRoom, Domain: testDomain, ReleaseID: rid(3)},
		{Op: OpMakeRoom, Domain: testDomain, Keep: &keep},
	} {
		_, err := RunManaged(openHome(t, home), openHome(t, volume), req, nil, at(20))
		requireFailure(t, err)
	}
	keep2 := 5
	resp, err := RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpMakeRoom, Domain: testDomain, ReleaseID: rid(7), Keep: &keep2}, nil, at(20))
	require.NoError(t, err)
	assert.Equal(t, CodeReleaseMissing, resp.Error.Code)
	assert.Equal(t, before, snapshot(t, home))
	_, err = os.Lstat(filepath.Join(home, "sites", testDomain, "revisions"))
	assert.ErrorIs(t, err, fs.ErrNotExist)
}
