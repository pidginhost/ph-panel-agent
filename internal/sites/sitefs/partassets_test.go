package sitefs

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const moreJS = "assets/more-3f9a1c2b.js"

// killedInAssets runs do, which is killed once it has removed one file of the
// assets kept of version n.
func killedInAssets(t *testing.T, n int, do func() error) {
	t.Helper()
	was, killed := removeAll, false
	removeAll = func(d *os.Root, name string) error {
		if killed {
			return errStopped
		}
		if filepath.Base(d.Name()) != assetsFolder || !strings.HasSuffix(name, rid(n)) {
			return was(d, name)
		}
		var files []string
		err := fs.WalkDir(d.FS(), name, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				files = append(files, p)
			}
			return err
		})
		if len(files) == 0 {
			return was(d, name)
		}
		require.NoError(t, err)
		require.Greater(t, len(files), 1, "it has to stop halfway")
		require.NoError(t, d.Remove(files[0]))
		killed = true
		return errStopped
	}
	defer func() { removeAll = was }()
	require.ErrorIs(t, do(), errStopped)
	require.True(t, killed)
}

// checkOpenPages checks that previous, if it leads to assets, leads to all.
func checkOpenPages(t *testing.T, home string, assets map[string]string) {
	t.Helper()
	if linkOf(t, home, linkPrevious) == "" {
		return
	}
	for name, body := range assets {
		assert.Equal(t, body, readable(filepath.Join(siteDir(home), linkPrevious, name)), "previous leads to %s", linkOf(t, home, linkPrevious))
	}
}

// partSite is stopped before step of settling version 2, which had two assets
// that version 3 lacks.
func partSite(t *testing.T, keep int, step string) (home string, assets map[string]string) {
	t.Helper()
	home, assets = t.TempDir(), map[string]string{onlyJS: "js1", moreJS: "js2"}
	published(t, home, keep, 1, numbered(1))
	published(t, home, keep, 2, assets)
	deployed(t, home, 3, numbered(3))
	stopBefore(t, home, keep, at(4), step)
	require.Equal(t, readyAssets+rid(2), linkOf(t, home, linkPrevious))
	return home, assets
}

func purgeSite(t *testing.T, home string) error {
	t.Helper()
	s, err := openSiteOf(openHome(t, home), testDomain, true)
	require.NoError(t, err)
	defer s.close()
	return s.purge()
}

// fullUntil is a home without room for a new file until the step begins.
func fullUntil(t *testing.T, home, step string) {
	t.Helper()
	full := true
	onEveryWrite(t, func(creates bool) error {
		if full && creates {
			return syscall.EDQUOT
		}
		return nil
	})
	settleStep = func(name string) error {
		full = full && name != step
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
}

// Assets half removed must never pass for those of open pages.
func TestAdoptAfterATakeBackKilledInTheAssets(t *testing.T) {
	was := adoptedOne
	adoptedOne = map[string]string{"index.html": "one", "same.css": "same", "a.css": "a1", onlyJS: "js1", moreJS: "js2"}
	t.Cleanup(func() { adoptedOne = was })
	assets := map[string]string{onlyJS: "js1", moreJS: "js2"}
	for _, keep := range []int{0, 5} {
		home, volume := readyOnVolume(t, keep, "aside")
		t.Run(fmt.Sprint("full ", keep), func(t *testing.T) {
			noNewFiles(t, home, true, syscall.EDQUOT)
			killedInAssets(t, 1, func() error { return managedAnswer(t, home, volume, Request{Op: OpRecover}) })
		})
		t.Run(fmt.Sprint("room before ready ", keep), func(t *testing.T) {
			fullUntil(t, home, "ready")
			_, err := tryAdopt(t, home, volume, keep)
			if err != nil {
				require.ErrorIs(t, err, syscall.EDQUOT)
			}
		})
		if _, err := os.Lstat(inVersion(home, 1, "")); err != nil {
			checkOpenPages(t, home, assets)
		}
		adopted(t, home, volume, keep)
		assert.Equal(t, "assets/"+rid(1), linkOf(t, home, linkPrevious))
		checkOpenPages(t, home, assets)
	}
}

func TestSettleAfterAPurgeKilledInTheAssets(t *testing.T) {
	home, assets := partSite(t, 0, "aside")
	live := filepath.Join(siteDir(home), linkCurrent)
	require.NoError(t, os.Remove(live))
	t.Run("full", func(t *testing.T) {
		noNewFiles(t, home, true, syscall.EDQUOT)
		killedInAssets(t, 2, func() error { return purgeSite(t, home) })
	})
	require.NoError(t, os.Symlink("releases/"+rid(3), live))
	fullUntil(t, home, "ready")
	_, err := settle(openHome(t, home), testDomain, 0, at(5))
	require.NoError(t, err)
	checkOpenPages(t, home, assets)
	checkSite(t, home, 0)
}

func TestSettleAfterAPurgeKilledWithTheVersionAside(t *testing.T) {
	for _, keep := range []int{0, 5} {
		home, assets := partSite(t, 5, "link")
		live := filepath.Join(siteDir(home), linkCurrent)
		require.NoError(t, os.Remove(live))
		killedInAssets(t, 2, func() error { return purgeSite(t, home) })
		assert.Equal(t, readyAssets+rid(2), linkOf(t, home, linkPrevious), "the purge leaves the link")
		require.NoError(t, os.Symlink("releases/"+rid(3), live))
		settled(t, home, keep, at(5))
		checkOpenPages(t, home, assets)
		checkSite(t, home, keep)
	}
}

// A repeat of a take-back finds what the first left, also when only the assets
// told of the adoption.
func TestTakeBackRepeatedAfterAKillInTheAssets(t *testing.T) {
	was := adoptedOne
	adoptedOne = map[string]string{"index.html": "one", "same.css": "same", onlyJS: "js1", moreJS: "js2"}
	t.Cleanup(func() { adoptedOne = was })
	for name, build := range map[string]func(*testing.T) (string, string){"volume": managedPair, "home": adoptLocal} {
		for _, keep := range []int{0, 5} {
			t.Run(fmt.Sprint(name, " ", keep), func(t *testing.T) {
				home, volume := build(t)
				stopBeforeSync := map[string]string{"volume": "adopt sync", "home": "sync"}[name]
				settleStep = func(step string) error {
					if step == stopBeforeSync {
						return errStopped
					}
					return nil
				}
				_, err := tryAdopt(t, home, volume, keep)
				settleStep = func(string) error { return nil }
				require.ErrorIs(t, err, errStopped)
				recoverSite := func() error { return managedAnswer(t, home, volume, Request{Op: OpRecover}) }
				killedInAssets(t, 1, recoverSite)
				require.NoError(t, recoverSite())
				assert.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
				assert.NoDirExists(t, revisionsDir(home))
			})
		}
	}
}

// Assets on their way out are nobody's: the usage does not count them, they go
// when room is needed, and with whatever cleans the site next.
func TestAssetsOnTheirWayOut(t *testing.T) {
	home := resumeSite(t)
	settled(t, home, 5, at(4))
	usage := finished(t, home, 5, at(5), Request{Op: OpUsage}).Usage
	left := filepath.Join(siteDir(home), assetsFolder, tmpPrefix+rid(9))
	leave := func() { leftover(t, home, "assets/"+tmpPrefix+rid(9)+"/"+onlyJS, 9) }

	leave()
	assert.Equal(t, usage, finished(t, home, 5, at(5), Request{Op: OpUsage}).Usage)
	s := openTestSite(t, home)
	gone, _, err := s.assetsToFree([]string{rid(2)})
	require.NoError(t, err)
	assert.Len(t, gone, 1, "only the leftover, as the assets of 2 are kept")
	assert.Positive(t, gone.bytes())
	require.DirExists(t, left)

	for name, clean := range map[string]func(){
		"settling": func() { settled(t, home, 5, at(5)) },
		"settling with nothing to keep, long after": func() {
			settled(t, home, 0, at(5).Add(2*assetsAge))
			assert.Empty(t, linkOf(t, home, linkPrevious))
		},
		"settling before it needs room": func() { stopBefore(t, home, 5, at(5), "forget") },
		"assets": func() {
			_, err := openTestSite(t, home).removeAssets(rid(2))
			require.NoError(t, err)
		},
	} {
		home = resumeSite(t)
		settled(t, home, 5, at(4))
		left = filepath.Join(siteDir(home), assetsFolder, tmpPrefix+rid(9))
		leave()
		clean()
		assert.NoDirExists(t, left, name)
	}

	// Without a live version nothing else is settled.
	leave()
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), linkCurrent)))
	settled(t, home, 5, at(6))
	assert.NoDirExists(t, left)
}

// Without room for the other name the assets go all the same.
func TestRemoveAssetsWithoutRoomForARename(t *testing.T) {
	home := resumeSite(t)
	settled(t, home, 5, at(4))
	onRename(t, func(_, _ string) error { return syscall.EDQUOT })
	_, err := openTestSite(t, home).removeAssets()
	require.NoError(t, err)
	assert.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
}
