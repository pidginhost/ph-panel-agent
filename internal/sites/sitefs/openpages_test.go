package sitefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// watchPrevious makes every named point check that previous serves file name
// with body, and stops the run at point n, counted from 0. With n -1 it goes
// on to the end. It returns the names seen.
func watchPrevious(t *testing.T, home, name, body string, n int) *[]string {
	t.Helper()
	seen := stopAt(t, n)
	stop := settleStep
	settleStep = func(step string) error {
		assert.Equal(t, body, readable(filepath.Join(siteDir(home), "previous", name)), "before %s, leads to %s", step, linkOf(t, home, "previous"))
		return stop(step)
	}
	return seen
}

// A page opened before the switch finds its scripts through previous before
// and after every step, however often the settling is stopped, and also when
// another number of revisions is kept by then.
func TestOpenPagesLoadThroughoutASettling(t *testing.T) {
	unsynced(t)
	site := resumeSite(t)
	loads := func(t *testing.T, home string) {
		t.Helper()
		assert.Equal(t, "js2", readable(filepath.Join(siteDir(home), "previous", hashedJS)), "previous leads to %s", linkOf(t, home, "previous"))
	}
	for keep := range MaxRevisions + 1 {
		home := copyOfSite(t, site)
		seen := watchPrevious(t, home, hashedJS, "js2", -1)
		settled(t, home, keep, at(4))
		loads(t, home)
		for i, point := range *seen {
			for _, next := range []int{keep, 0, MaxRevisions} {
				t.Run(fmt.Sprint(keep, "-", next, "/", i, " ", point), func(t *testing.T) {
					home := copyOfSite(t, site)
					watchPrevious(t, home, hashedJS, "js2", i)
					_, err := settle(openHome(t, home), testDomain, keep, at(4))
					require.ErrorIs(t, err, errStopped)
					loads(t, home)

					// The version replaced is still that, once, and no candidate.
					settleStep = func(string) error { return nil }
					ids := map[string]int{}
					for _, r := range finished(t, home, keep, at(4), Request{Op: OpList}).Releases {
						ids[r.ID]++
						assert.Equal(t, r.ID == rid(3), r.Live, r.ID)
					}
					assert.LessOrEqual(t, ids[rid(2)], 1)
					if keep > 0 {
						assert.Equal(t, 1, ids[rid(2)], "it is not lost")
					}

					watchPrevious(t, home, hashedJS, "js2", -1)
					settled(t, home, next, at(4))
					loads(t, home)
					checkSite(t, home, next)
					assert.Equal(t, "assets/"+rid(2), linkOf(t, home, "previous"))
					assert.Equal(t, []string{rid(3)}, folders(t, releasesDir(home)))
					if keep > 0 && next > 0 {
						assert.Contains(t, revisionIDs(t, home), rid(2))
						assert.False(t, revisionOf(t, home, 2).Incomplete)
					}
				})
			}
		}
	}
}

// Whichever write finds the quota full, once or until something is removed,
// open pages load unless the settling says that it goes without their assets.
func TestOpenPagesLoadOnAFullQuota(t *testing.T) {
	unsynced(t)
	site := resumeSite(t)
	for _, keep := range []int{0, 5} {
		for _, once := range []bool{true, false} {
			for n, more := 0, true; more; n++ {
				require.Less(t, n, 200)
				t.Run(fmt.Sprint(keep, "/", once, "/", n), func(t *testing.T) {
					home := copyOfSite(t, site)
					var missing []string
					stopAt(t, -1)
					settleStep = func(step string) error {
						if readable(filepath.Join(siteDir(home), "previous", hashedJS)) != "js2" {
							missing = append(missing, step)
						}
						return nil
					}
					var r *Settled
					t.Run("full", func(t *testing.T) {
						var failed func() bool
						if once {
							calls := 0
							onEveryWrite(t, func(bool) error {
								if calls++; calls == n+1 {
									return syscall.EDQUOT
								}
								return nil
							})
							failed = func() bool { return calls > n }
						} else {
							failed = fullFrom(t, home, n, 0, syscall.EDQUOT)
						}
						r, _ = settle(openHome(t, home), testDomain, keep, at(4))
						more = failed()
					})
					if r == nil || r.Unfinished == "" {
						assert.Empty(t, missing)
					} else if len(missing) > 0 {
						assert.Contains(t, r.Unfinished, "no assets are kept for open pages")
					}
					settleStep = func(string) error { return nil }
					settled(t, home, keep, at(4))
					checkSite(t, home, keep)
				})
			}
		}
	}
}

// A stopped adoption is taken back by the next managed operation. The assets
// of open pages come from the home before and from the volume after that.
func TestOpenPagesLoadWhileAnAdoptionIsTakenBack(t *testing.T) {
	unsynced(t)
	recoverSite := func(t *testing.T, home, volume string) error {
		t.Helper()
		_, err := RunManaged(openHome(t, home), openHome(t, volume), Request{Op: OpRecover, Domain: testDomain}, nil, at(3))
		return err
	}
	for name, build := range map[string]func(*testing.T) (string, string){"volume": managedPair, "home": adoptLocal} {
		for _, keep := range []int{0, 5} {
			builtHome, builtVolume := build(t)
			home, volume := copyOfPair(t, builtHome, builtVolume)
			seen := watchPrevious(t, home, onlyJS, "js1", -1)
			_, err := tryAdopt(t, home, volume, keep)
			require.NoError(t, err)
			for i, point := range *seen {
				killedHome, killedVolume := copyOfPair(t, builtHome, builtVolume)
				watchPrevious(t, killedHome, onlyJS, "js1", i)
				_, err := tryAdopt(t, killedHome, killedVolume, keep)
				require.ErrorIs(t, err, errStopped)
				for j, more := 0, true; more; j++ {
					require.Less(t, j, 50)
					t.Run(fmt.Sprint(name, "/", keep, "/", i, " ", point, "/", j), func(t *testing.T) {
						home, volume := copyOfPair(t, killedHome, killedVolume)
						watchPrevious(t, home, onlyJS, "js1", j)
						err := recoverSite(t, home, volume)
						more = err != nil
						if more {
							require.ErrorIs(t, err, errStopped)
							watchPrevious(t, home, onlyJS, "js1", -1)
							require.NoError(t, recoverSite(t, home, volume))
						}
						assert.Equal(t, "js1", readable(filepath.Join(siteDir(home), "previous", onlyJS)))
					})
				}
			}
		}
	}
}

// readySite is stopped with version 2 replaced and previous leading to its
// assets already, before or after its folder was set aside.
func readySite(t *testing.T, step string) string {
	t.Helper()
	home := resumeSite(t)
	stopBefore(t, home, 5, at(4), step)
	require.Equal(t, readyAssets+rid(2), linkOf(t, home, "previous"))
	return home
}

func TestUndoneSwitchAfterAStoppedSettling(t *testing.T) {
	for _, step := range []string{"aside", "link"} {
		home := readySite(t, step)
		candidate(t, home, 4, nil)
		was, err := Activate(openHome(t, home), testDomain, rid(4))
		require.NoError(t, err)
		s, err := openSiteOf(openHome(t, home), testDomain, true)
		require.NoError(t, err)
		require.NoError(t, s.setLinks(was))
		s.close()
		assert.Equal(t, "releases/"+rid(3), linkOf(t, home, "current"), step)
		assert.Equal(t, "js2", readable(filepath.Join(siteDir(home), "previous", hashedJS)), step)
		require.NoError(t, os.RemoveAll(inVersion(home, 4, "")))
		settled(t, home, 5, at(4))
		checkSite(t, home, 5)
		assert.Equal(t, "js2", readable(filepath.Join(siteDir(home), "previous", hashedJS)), step)
		assert.Contains(t, revisionIDs(t, home), rid(2), step)
	}
}

// Room for another site takes no assets from a settling that was stopped.
func TestRoomLeavesAssetsOfAStoppedSettling(t *testing.T) {
	for _, step := range []string{"aside", "link"} {
		home := readySite(t, step)
		s, err := openSiteOf(openHome(t, home), testDomain, true)
		require.NoError(t, err)
		_, _, err = s.freeAssets(nil)
		s.close()
		require.NoError(t, err)
		assert.Equal(t, []string{rid(2)}, folders(t, filepath.Join(siteDir(home), "assets")), "older ones go")
		assert.Equal(t, "js2", readable(filepath.Join(siteDir(home), "previous", hashedJS)), step)
	}
}

func TestPurgeAfterAStoppedSettling(t *testing.T) {
	home := readySite(t, "aside")
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	s, err := openSiteOf(openHome(t, home), testDomain, true)
	require.NoError(t, err)
	require.NoError(t, s.purge())
	s.close()
	assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "previous"), "it may be all the site has")
	assert.Equal(t, "js2", readable(filepath.Join(siteDir(home), "previous", hashedJS)))
}

// A switch on the volume keeps the link as it was and puts it back when it is
// not finished.
func TestManagedSwitchAfterAStoppedSettling(t *testing.T) {
	home, volume := adoptLocal(t)
	stopAt(t, -1)
	settleStep = func(step string) error {
		if step == "link" {
			return errStopped
		}
		return nil
	}
	_, err := tryAdopt(t, home, volume, 5)
	require.ErrorIs(t, err, errStopped)
	settleStep = func(string) error { return nil }
	require.Equal(t, readyAssets+rid(1), linkOf(t, home, "previous"))
	addVersionFiles(t, volume, rid(3), at(3), "", numbered(3))
	onVolume(t, home, volume, Request{Op: OpPrepare, ReleaseID: rid(3)})
	assert.Equal(t, "js1", readable(filepath.Join(siteDir(home), "previous", onlyJS)))
	onVolume(t, home, volume, Request{Op: OpRecover})
	assert.Equal(t, "js1", readable(filepath.Join(siteDir(home), "previous", onlyJS)))
	adopted(t, home, volume, 5)
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
}

// An adoption can wait, so without room for the link it stops before the
// version replaced goes.
func TestAdoptWithoutRoomForTheReadyLink(t *testing.T) {
	home, volume := adoptLocal(t)
	watchPrevious(t, home, onlyJS, "js1", -1)
	watched := settleStep
	settleStep = func(step string) error {
		if step == "ready" {
			return syscall.EDQUOT
		}
		return watched(step)
	}
	resp, err := tryAdopt(t, home, volume, 5)
	assert.True(t, err != nil || !resp.Done, "it is not adopted")
	assert.DirExists(t, inVersion(home, 1, ""))
	assert.Equal(t, "js1", readable(filepath.Join(siteDir(home), "previous", onlyJS)))
	settleStep = func(string) error { return nil }
	adopted(t, home, volume, 5)
	assert.Equal(t, []string{rid(1)}, revisionIDs(t, home))
	backToLocal(t, home)
}

// noNewFiles is a home whose quota is full of files. One that goes makes room
// for another, unless ever.
func noNewFiles(t *testing.T, home string, ever bool, errno syscall.Errno) {
	t.Helper()
	limit := filesUnder(t, home)
	onEveryWrite(t, func(creates bool) error {
		if creates && (ever || filesUnder(t, home) >= limit) {
			return errno
		}
		return nil
	})
}

// managedAnswer is an operation of the managed worker whose refusal is an error
// too.
func managedAnswer(t *testing.T, home, volume string, req Request) error {
	t.Helper()
	req.Domain = testDomain
	resp, err := RunManaged(openHome(t, home), openHome(t, volume), req, nil, at(5))
	if err == nil && resp.Error != nil {
		return resp.Error
	}
	return err
}

// readyOnVolume is a site with its version before in the home and a candidate
// on the volume, whose adoption was stopped before step: previous leads to the
// assets by then.
func readyOnVolume(t *testing.T, keep int, step string) (home, volume string) {
	t.Helper()
	home, volume = adoptLocal(t)
	addVersionFiles(t, volume, rid(3), at(3), "", numbered(3))
	settleStep = func(name string) error {
		if name == step {
			return errStopped
		}
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
	_, err := tryAdopt(t, home, volume, keep)
	require.ErrorIs(t, err, errStopped)
	settleStep = func(string) error { return nil }
	require.Equal(t, readyAssets+rid(1), linkOf(t, home, "previous"))
	return home, volume
}

// Deleting the version replaced makes room, so it must need none, wherever it
// is stopped before it is repeated.
func TestDeleteWithoutRoomForALink(t *testing.T) {
	unsynced(t)
	for _, keep := range []int{0, 5} {
		for _, errno := range []syscall.Errno{syscall.EDQUOT, syscall.ENOSPC} {
			for n, more := 0, true; more; n++ {
				require.Less(t, n, 50)
				t.Run(fmt.Sprint(keep, "/", errno, "/", n), func(t *testing.T) {
					home, volume := readyOnVolume(t, keep, "aside")
					remove := func() error {
						return managedAnswer(t, home, volume, Request{Op: OpDeleteRelease, ReleaseID: rid(1)})
					}
					t.Run("full", func(t *testing.T) {
						noNewFiles(t, home, true, errno)
						stopAt(t, n)
						err := remove()
						more = errors.Is(err, errStopped)
						if !more {
							require.NoError(t, err)
						} else {
							stopAt(t, -1)
							require.NoError(t, remove())
						}
					})
					assert.Empty(t, linkOf(t, home, "previous"))
					assert.NoDirExists(t, inVersion(home, 1, ""))
					assert.NoDirExists(t, revisionsDir(home))
					assert.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
					assert.Equal(t, "two", bodyOf(t, filepath.Join(siteDir(home), "current", "index.html")))
					onVolume(t, home, volume, Request{Op: OpDeleteRelease, ReleaseID: rid(3)})
					adopted(t, home, volume, 5)
					assert.Empty(t, revisionIDs(t, home), "a deleted version does not come back")
				})
			}
		}
	}
}

// Taking an adoption back frees the assets it made before it needs a link.
func TestTakeBackWithoutRoomForALink(t *testing.T) {
	unsynced(t)
	for _, keep := range []int{0, 5} {
		for _, errno := range []syscall.Errno{syscall.EDQUOT, syscall.ENOSPC} {
			for n, more := 0, true; more; n++ {
				require.Less(t, n, 50)
				t.Run(fmt.Sprint(keep, "/", errno, "/", n), func(t *testing.T) {
					home, volume := readyOnVolume(t, keep, "aside")
					recoverSite := func() error { return managedAnswer(t, home, volume, Request{Op: OpRecover}) }
					t.Run("full", func(t *testing.T) {
						noNewFiles(t, home, false, errno)
						stopAt(t, n)
						err := recoverSite()
						more = errors.Is(err, errStopped)
						if !more {
							require.NoError(t, err)
						} else {
							stopAt(t, -1)
							require.NoError(t, recoverSite())
						}
					})
					assert.Equal(t, "releases/"+rid(1), linkOf(t, home, "previous"))
					assert.Equal(t, "js1", readable(filepath.Join(siteDir(home), "previous", onlyJS)))
					assert.NoDirExists(t, revisionsDir(home))
					assert.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
				})
			}
		}
	}
}

// Not even then is there room: the link that leads nowhere still tells what the
// version is, and the next run ends it.
func TestTakeBackThatNeverFindsRoom(t *testing.T) {
	for _, keep := range []int{0, 5} {
		home, volume := readyOnVolume(t, keep, "aside")
		t.Run(fmt.Sprint(keep), func(t *testing.T) {
			noNewFiles(t, home, true, syscall.EDQUOT)
			for range 2 {
				err := managedAnswer(t, home, volume, Request{Op: OpRecover})
				require.True(t, outOfQuota(err), "%v", err)
				assert.DirExists(t, inVersion(home, 1, ""))
				assert.Equal(t, readyAssets+rid(1), linkOf(t, home, "previous"))
			}
		})
		onVolume(t, home, volume, Request{Op: OpRecover})
		assert.Equal(t, "releases/"+rid(1), linkOf(t, home, "previous"))
		assert.NoDirExists(t, revisionsDir(home))
	}
}

func TestPurgeWithoutRoomForALink(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EDQUOT, syscall.ENOSPC} {
		home := readySite(t, "aside")
		require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
		purge := func(t *testing.T) error {
			s, err := openSiteOf(openHome(t, home), testDomain, true)
			require.NoError(t, err)
			defer s.close()
			return s.purge()
		}
		t.Run(fmt.Sprint(errno, " never"), func(t *testing.T) {
			noNewFiles(t, home, true, errno)
			require.Error(t, purge(t))
			assert.DirExists(t, inVersion(home, 2, ""))
		})
		home = readySite(t, "aside")
		require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
		t.Run(errno.Error(), func(t *testing.T) {
			// The revisions went before, and what they freed is used again.
			s, err := openSiteOf(openHome(t, home), testDomain, true)
			require.NoError(t, err)
			require.NoError(t, s.removeRevisions())
			s.close()
			noNewFiles(t, home, false, errno)
			require.NoError(t, purge(t))
		})
		assert.Equal(t, "releases/"+rid(2), linkOf(t, home, "previous"))
		assert.Equal(t, "js2", readable(filepath.Join(siteDir(home), "previous", hashedJS)))
		assert.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
	}
}

// A take-back without room removed the assets and could not lead the link back.
// With no more room the next adoption must not take them for finished.
func TestAdoptAfterATakeBackWithoutRoom(t *testing.T) {
	for _, keep := range []int{0, 5} {
		home, volume := readyOnVolume(t, keep, "aside")
		t.Run(fmt.Sprint(keep), func(t *testing.T) {
			noNewFiles(t, home, true, syscall.EDQUOT)
			require.True(t, outOfQuota(managedAnswer(t, home, volume, Request{Op: OpRecover})))
			require.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
			resp, err := tryAdopt(t, home, volume, keep)
			assert.True(t, err != nil || resp.Managed && resp.Unfinished != "", "it says that it is done")
			assert.DirExists(t, inVersion(home, 1, ""))
			assert.Equal(t, readyAssets+rid(1), linkOf(t, home, "previous"))
		})
		adopted(t, home, volume, keep)
		assert.Equal(t, "js1", readable(filepath.Join(siteDir(home), "previous", onlyJS)))
	}
}

// A settling goes on without the assets, and says so.
func TestSettleWithoutRoomForLostAssets(t *testing.T) {
	home := readySite(t, "aside")
	require.NoError(t, os.RemoveAll(filepath.Join(siteDir(home), assetsFolder)))
	noNewFiles(t, home, true, syscall.EDQUOT)
	done, err := settle(openHome(t, home), testDomain, 0, at(5))
	require.NoError(t, err)
	assert.Contains(t, done.Unfinished, "no assets are kept for open pages")
	assert.Empty(t, linkOf(t, home, "previous"))
}
