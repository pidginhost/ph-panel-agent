package sitefs

import (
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
			home, volume := build(t)
			seen := watchPrevious(t, home, onlyJS, "js1", -1)
			_, err := tryAdopt(t, home, volume, keep)
			require.NoError(t, err)
			for i, point := range *seen {
				for j, more := 0, true; more; j++ {
					require.Less(t, j, 50)
					t.Run(fmt.Sprint(name, "/", keep, "/", i, " ", point, "/", j), func(t *testing.T) {
						home, volume := build(t)
						watchPrevious(t, home, onlyJS, "js1", i)
						_, err := tryAdopt(t, home, volume, keep)
						require.ErrorIs(t, err, errStopped)

						watchPrevious(t, home, onlyJS, "js1", j)
						err = recoverSite(t, home, volume)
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
