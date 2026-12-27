package sitefs

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManagedLegacyRollbackInterrupted(t *testing.T) {
	dir := t.TempDir()
	home := openHome(t, dir)
	m := managedSite{home: home, store: openHome(t, t.TempDir()), domain: testDomain}
	for _, id := range []string{rid(1), rid(2)} {
		addVersion(t, dir, id, deployTime, "")
		_, err := Activate(home, testDomain, id)
		require.NoError(t, err)
	}
	_, err := m.switchTo(rid(1), 0, nil, true)
	require.NoError(t, err)
	// Simulate a crash after the first commit rename.
	s, err := openSite(home, testDomain)
	require.NoError(t, err)
	require.NoError(t, m.previous(s, rid(2)))
	s.close()
	require.NoError(t, m.recover())
	_, err = m.prune()
	require.NoError(t, err)
	require.Equal(t, "releases/"+rid(2), linkOf(t, dir, "current"))
	require.Equal(t, "releases/"+rid(1), linkOf(t, dir, "previous"))
	require.DirExists(t, filepath.Join(releasesDir(dir), rid(1)))
}

func TestManagedRestoreDuplicate(t *testing.T) {
	for _, name := range []string{"current", "previous"} {
		t.Run(name, func(t *testing.T) {
			dir, external := t.TempDir(), t.TempDir()
			home := openHome(t, dir)
			m := managedSite{home: home, store: openHome(t, external), domain: testDomain}
			addVersion(t, dir, rid(1), deployTime, "")
			_, err := Activate(home, testDomain, rid(1))
			require.NoError(t, err)
			addVersion(t, external, rid(2), deployTime, "")
			_, err = m.switchTo(rid(2), 0, nil, name == "current")
			require.NoError(t, err)
			require.Equal(t, "managed/"+rid(1), linkOf(t, dir, name))
			addVersionFiles(t, dir, rid(1), deployTime, "", map[string]string{"index.html": "x"})
			if name == "current" {
				_, err = LiveBytes(home, "", "")
				require.Error(t, err, "cannot charge the stale local copy as live")
			} else {
				_, err = m.prune()
				requireCode(t, err, CodePathConflict)
				_, err = m.prune()
				requireCode(t, err, CodePathConflict)
				require.DirExists(t, filepath.Join(releasesDir(dir), rid(1)))
			}
			data, err := os.ReadFile(filepath.Join(siteDir(dir), name, "index.html"))
			require.NoError(t, err)
			require.Equal(t, rid(1), string(data))
		})
	}
}

// Undoing a switch that nginx refused brings the version before back whole, also
// when the worker is killed on either side of any change of a link. Neither that
// one nor the one before it may be left for a prune.
func TestManagedUndoKilled(t *testing.T) {
	unsynced(t)
	for name, tc := range map[string]struct {
		id       string
		prepared func(t *testing.T, home, volume string)
	}{
		"publish": {rid(3), func(t *testing.T, home, volume string) {
			addVersion(t, volume, rid(3), at(3), "")
		}},
		"going back": {rid(1), func(*testing.T, string, string) {}},
		"nothing before": {rid(3), func(t *testing.T, home, volume string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), linkPrevious)))
			addVersion(t, volume, rid(3), at(3), "")
		}},
		"nothing before, version in the home": {rid(3), func(t *testing.T, home, _ string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), linkPrevious)))
			addVersion(t, home, rid(3), at(3), "")
		}},
		"version in the home": {rid(3), func(t *testing.T, home, _ string) {
			addVersion(t, home, rid(3), at(3), "")
		}},
		"nothing live": {rid(3), func(t *testing.T, home, volume string) {
			require.NoError(t, os.Remove(filepath.Join(siteDir(home), linkCurrent)))
			addVersion(t, volume, rid(3), at(3), "")
		}},
	} {
		for _, keep := range []*int{nil, new(5)} {
			t.Run(fmt.Sprint(name, " ", keep != nil), func(t *testing.T) {
				home, volume := managedPair(t)
				tc.prepared(t, home, volume)
				links := func(home string) [2]string {
					return [2]string{linkOf(t, home, linkCurrent), linkOf(t, home, linkPrevious)}
				}
				want := links(home)
				before := onVolume(t, home, volume, Request{Op: OpPrepare, ReleaseID: tc.id, Keep: keep}).Links

				type pair struct{ home, volume string }
				var left []pair
				take := func() {
					h, v := copyOfPair(t, home, volume)
					left = append(left, pair{h, v})
				}
				was := rename
				rename = func(d *os.Root, from, to string) error {
					take()
					err := was(d, from, to)
					take()
					return err
				}
				t.Cleanup(func() { rename = was })
				take()
				onVolume(t, home, volume, Request{Op: OpCommit, ReleaseID: tc.id, Keep: keep})
				committed := len(left)
				onVolume(t, home, volume, Request{Op: OpUndo, Links: before, Keep: keep})
				rename = was
				take()

				for i, p := range left {
					recovered := links(p.home)[0] != "releases/"+tc.id
					onVolume(t, p.home, p.volume, Request{Op: OpRecover, Keep: keep})
					if i < committed && !recovered {
						continue // committed, and nobody undid it
					}
					if !recovered {
						// Killed before the undo changed anything: the version it was
						// to bring back is the one before, which no prune takes.
						good := ""
						if want[0] != "" {
							good = "managed/" + rid(2)
						}
						assert.Equal(t, good, links(p.home)[1], "kill %d of %d: the version refused is live and the good one unprotected", i, len(left))
						continue
					}
					assert.Equal(t, want, links(p.home), "kill %d of %d", i, len(left))
					onVolume(t, p.home, p.volume, Request{Op: OpPrune, Keep: keep})
					onVolume(t, p.home, p.volume, Request{Op: OpPrune, Keep: keep})
					assert.Equal(t, want, links(p.home), "kill %d of %d", i, len(left))
					for _, name := range []string{linkCurrent, linkPrevious} {
						if linkOf(t, p.home, name) != "" {
							assert.FileExists(t, filepath.Join(siteDir(p.home), name, "index.html"))
						}
					}
				}
			})
		}
	}
}
