package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wide is version n of a site with enough files for several rounds of
// flushing: 80 plain ones and 80 hashed assets, none of them as in the version
// before.
func wide(n int) map[string]string {
	files := map[string]string{}
	for i := range 80 {
		files[fmt.Sprintf("d%d/%d.css", i%4, i)] = fmt.Sprint(n, " css ", i)
		files[fmt.Sprintf("assets/%d-%07x%d.js", i, i+0x3f9a1c2, n)] = fmt.Sprint(n, " js ", i)
	}
	return files
}

// wideSites are sites whose version 3 is replaced and not settled: by a
// publish, and by going back to version 2.
func wideSites(t *testing.T) map[string]string {
	t.Helper()
	unsynced(t)
	home := t.TempDir()
	published(t, home, 5, 1, wide(1))
	published(t, home, 5, 2, wide(2))
	published(t, home, 5, 3, wide(3))
	back := copyOfSite(t, home)
	goBack(t, back, 2, at(4))
	deployed(t, home, 4, wide(4))
	return map[string]string{"publish": home, "return": back}
}

// flushes watches what a settling puts on disk, of which several go on at a
// time.
type flushes struct {
	mu          sync.Mutex
	done        map[node]bool
	files, dirs int
	now, most   int
}

// watchFlushes waits for nothing. answer says how flush number n of a file,
// counted from 1, ends.
func watchFlushes(t *testing.T, answer func(n int) error) *flushes {
	t.Helper()
	w := &flushes{done: map[node]bool{}}
	was := flush
	t.Cleanup(func() { flush = was })
	flush = func(f *os.File) error {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		id, err := nodeOf(info)
		if err != nil {
			return err
		}
		w.mu.Lock()
		w.now++
		w.most = max(w.most, w.now)
		n := 0
		if info.IsDir() {
			w.dirs++
		} else {
			w.files++
			n = w.files
		}
		w.mu.Unlock()
		// Long enough that the others get here too.
		time.Sleep(200 * time.Microsecond)
		if n > 0 && answer != nil {
			err = answer(n)
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		w.now--
		w.done[id] = err == nil
		return err
	}
	return w
}

func (w *flushes) onDisk(t *testing.T, name string) bool {
	t.Helper()
	id, err := nodeOf(statOf(t, name))
	require.NoError(t, err)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.done[id]
}

func (w *flushes) counts() (files, now, most int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.files, w.now, w.most
}

// onRename runs before each renaming, of which one goes on at a time.
func onRename(t *testing.T, before func(from, to string) error) {
	t.Helper()
	was := rename
	t.Cleanup(func() { rename = was })
	rename = func(d *os.Root, from, to string) error {
		if err := before(from, to); err != nil {
			return err
		}
		return was(d, from, to)
	}
}

// copiesIn are the files of a site that wait for a name.
func copiesIn(t *testing.T, home string) []string {
	t.Helper()
	var found []string
	require.NoError(t, filepath.WalkDir(siteDir(home), func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), copyName) {
			found = append(found, p)
		}
		return err
	}))
	return found
}

// A crash of the system leaves what was put on disk. So an object or an asset
// must be there before its name, which a repeat trusts, and all that replaces
// the old version before that one is set aside.
func TestFlushedBeforeItCounts(t *testing.T) {
	for name, home := range wideSites(t) {
		for _, keep := range []int{0, 5} {
			t.Run(fmt.Sprint(name, " ", keep), func(t *testing.T) {
				home := copyOfSite(t, home)
				w := watchFlushes(t, nil)
				named, aside := 0, false
				onRename(t, func(from, to string) error {
					if strings.HasPrefix(path.Base(from), copyName) {
						named++
						assert.False(t, aside)
						assert.True(t, w.onDisk(t, filepath.Join(siteDir(home), from)), "%s gets its name too early", to)
						_, now, _ := w.counts()
						assert.Zero(t, now)
					}
					if from != rid(3) {
						return nil
					}
					aside = true
					folders := []string{releasesDir(home), siteDir(home), inVersion(home, 4, ""), filepath.Join(siteDir(home), assetsFolder)}
					if name == "return" {
						folders[2] = inVersion(home, 2, "")
					}
					if keep > 0 {
						folders = append(folders, revisionsDir(home))
					}
					for _, dir := range folders {
						require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
							require.NoError(t, err)
							rel, err := filepath.Rel(siteDir(home), p)
							require.NoError(t, err)
							switch {
							case dir == releasesDir(home) && p != dir, dir == siteDir(home) && p != dir:
								return fs.SkipDir // only the folder itself
							case d.IsDir() && rel == assetsFolder+"/"+rid(2), d.IsDir() && rel == assetsFolder+"/"+rid(1):
								return fs.SkipDir // of an earlier settling
							case d.IsDir():
							case strings.HasPrefix(rel, revisionsFolder):
								if path.Dir(rel) != revisionsFolder+"/"+objectsFolder || !sameAsIn(t, home, 3, p) {
									return nil // likewise
								}
							case strings.HasPrefix(rel, "releases/") && sameAsIn(t, home, 3, p):
								return nil // on disk since version 3 was settled
							}
							assert.True(t, w.onDisk(t, p), "%s is not on disk", rel)
							return nil
						}))
					}
					return nil
				})
				settled(t, home, keep, at(4))
				checkSite(t, home, keep)
				assert.True(t, aside)
				assert.Greater(t, named, maxWaiting, "more than one round")
			})
		}
	}
}

// sameAsIn reports whether file p is also a file of version n.
func sameAsIn(t *testing.T, home string, n int, p string) bool {
	t.Helper()
	found := false
	require.NoError(t, filepath.WalkDir(inVersion(home, n, ""), func(q string, _ fs.DirEntry, err error) error {
		require.NoError(t, err)
		found = found || os.SameFile(statOf(t, p), statOf(t, q))
		return nil
	}))
	return found
}

func TestFlushesAreBounded(t *testing.T) {
	for name, home := range wideSites(t) {
		t.Run(name, func(t *testing.T) {
			w := watchFlushes(t, nil)
			most := 0
			onRename(t, func(string, string) error {
				most = max(most, len(copiesIn(t, home)))
				return nil
			})
			settled(t, home, 5, at(4))
			_, now, together := w.counts()
			assert.Zero(t, now)
			assert.Greater(t, together, 1, "one at a time takes minutes for a large site")
			assert.LessOrEqual(t, together, maxFlushes)
			assert.Greater(t, most, 1)
			assert.LessOrEqual(t, most, maxWaiting)
		})
	}
}

// eachFlush calls run with numbers of flushes from all over a settling of site.
func eachFlush(t *testing.T, site string, run func(t *testing.T, n int)) {
	t.Helper()
	home := copyOfSite(t, site)
	w := watchFlushes(t, nil)
	settled(t, home, 5, at(4))
	files, _, _ := w.counts()
	require.Greater(t, files, 4*maxWaiting)
	for n := 1; n <= files; n += 89 {
		t.Run(fmt.Sprint(n), func(t *testing.T) { run(t, n) })
	}
}

func TestFlushFails(t *testing.T) {
	for name, site := range wideSites(t) {
		undisturbed := copyOfSite(t, site)
		settled(t, undisturbed, 5, at(4))
		want := snapshot(t, siteDir(undisturbed))
		t.Run(name, func(t *testing.T) {
			eachFlush(t, site, func(t *testing.T, n int) {
				home := copyOfSite(t, site)
				w := watchFlushes(t, func(i int) error {
					if i == n {
						return syscall.EIO
					}
					return nil
				})
				_, err := settle(openHome(t, home), testDomain, 5, at(4))
				require.ErrorIs(t, err, syscall.EIO)
				files, now, _ := w.counts()
				assert.Zero(t, now, "a flush goes on after the settling")
				assert.Less(t, files, n+4*maxFlushes, "the first error stops the rest")
				assert.Empty(t, copiesIn(t, home))
				if n > 1 {
					// The flush of a manifest before the first file aside.
					assert.DirExists(t, inVersion(home, 3, ""))
				}
				settled(t, home, 5, at(4))
				checkSite(t, home, 5)
				assert.Equal(t, want, snapshot(t, siteDir(home)))
			})
		})
	}
}

// The quota is full until the oldest revision went.
func TestFlushOnAFullQuota(t *testing.T) {
	site := wideSites(t)["publish"]
	eachFlush(t, site, func(t *testing.T, n int) {
		home := copyOfSite(t, site)
		require.Contains(t, revisionIDs(t, home), rid(1))
		oldest := filepath.Join(revisionsDir(home), rid(1)+manifestSuffix)
		w := watchFlushes(t, func(i int) error {
			if _, err := os.Lstat(oldest); i >= n && err == nil {
				return syscall.EDQUOT
			}
			return nil
		})
		done, err := settle(openHome(t, home), testDomain, 5, at(4))
		require.NoError(t, err)
		_, now, _ := w.counts()
		assert.Zero(t, now)
		checkSite(t, home, 5)
		if n > 1 {
			// The first is of the history, which goes without freeing.
			assert.Equal(t, []string{rid(1)}, done.Removed)
		}
		assert.Equal(t, []string{rid(2), rid(3)}, slices.DeleteFunc(revisionIDs(t, home), func(id string) bool { return id == rid(1) }))
		for _, id := range []int{2, 3} {
			assert.False(t, revisionOf(t, home, id).Incomplete)
		}
	})
}

// The worker is killed while several files wait: what it leaves is a copy of
// the site at that moment.
func TestKilledWithFilesWaiting(t *testing.T) {
	for name, site := range wideSites(t) {
		t.Run(name, func(t *testing.T) {
			var left []string
			most := 0
			take := func(home string) {
				if waiting := len(copiesIn(t, home)); waiting > 0 {
					most = max(most, waiting)
					left = append(left, copyOfSite(t, home))
				}
			}
			undisturbed := copyOfSite(t, site)
			steps, names := 0, 0
			settleStep = func(string) error {
				if steps++; steps%41 == 0 {
					take(undisturbed)
				}
				return nil
			}
			t.Cleanup(func() { settleStep = func(string) error { return nil } })
			onRename(t, func(from, _ string) error {
				if names++; names%37 == 1 && strings.HasPrefix(path.Base(from), copyName) {
					take(undisturbed)
				}
				return nil
			})
			settled(t, undisturbed, 5, at(4))
			settleStep = func(string) error { return nil }
			want := snapshot(t, siteDir(undisturbed))
			require.Greater(t, len(left), 5)
			require.Greater(t, most, maxFlushes)
			for _, home := range left {
				settled(t, home, 5, at(4))
				checkSite(t, home, 5)
				assert.Equal(t, want, snapshot(t, siteDir(home)))
			}
		})
	}
}

// Removing all revisions leaves nothing of a killed settling either.
func TestPurgeRemovesWaitingFiles(t *testing.T) {
	home := t.TempDir()
	versions(t, home, 1, 2)
	require.NoError(t, os.Remove(filepath.Join(siteDir(home), "current")))
	for _, name := range copyNames {
		leftover(t, home, "revisions/objects/"+name, 9)
		leftover(t, home, "assets/"+name, 9)
	}
	s, err := openSiteOf(openHome(t, home), testDomain, true)
	require.NoError(t, err)
	defer s.close()
	require.NoError(t, s.purge())
	assert.NoDirExists(t, revisionsDir(home))
	assert.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
}

// Nor does undoing an adoption.
func TestUndoneAdoptionRemovesWaitingFiles(t *testing.T) {
	home, volume := managedPair(t)
	settleStep = func(name string) error {
		if name == "adopt volume" {
			return errStopped
		}
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
	_, err := tryAdopt(t, home, volume, 5)
	require.ErrorIs(t, err, errStopped)
	for _, dir := range []string{objectsDir(home), filepath.Join(siteDir(home), assetsFolder)} {
		require.DirExists(t, dir)
	}
	settleStep = func(string) error { return nil }
	for _, name := range copyNames {
		leftover(t, home, "revisions/objects/"+name, 9)
		leftover(t, home, "assets/"+name, 9)
	}
	// Also when a run killed before had removed the assets themselves.
	require.NoError(t, os.RemoveAll(filepath.Join(siteDir(home), assetsFolder, rid(1))))
	s, err := openSiteOf(openHome(t, home), testDomain, true)
	require.NoError(t, err)
	defer s.close()
	require.NoError(t, s.openRevisions())
	require.NoError(t, s.freeAdopted(rid(1), before{}))
	assert.NoDirExists(t, objectsDir(home))
	assert.NoDirExists(t, filepath.Join(siteDir(home), assetsFolder))
}

func TestAtOnce(t *testing.T) {
	names := make([]string, 5*maxFlushes)
	for i := range names {
		names[i] = fmt.Sprint(i)
	}
	for _, count := range []int{0, 1, maxFlushes, len(names)} {
		var mu sync.Mutex
		var got []string
		require.NoError(t, atOnce(names[:count], func(name string) error {
			mu.Lock()
			defer mu.Unlock()
			got = append(got, name)
			return nil
		}))
		assert.ElementsMatch(t, names[:count], got, "each once")
	}

	calls := 0
	var mu sync.Mutex
	err := atOnce(names, func(name string) error {
		mu.Lock()
		defer mu.Unlock()
		if calls++; calls >= 3 {
			return fmt.Errorf("call %d", calls)
		}
		return nil
	})
	require.Error(t, err)
	assert.Less(t, calls, 3+maxFlushes, "each that was under way ends, and no more start")
}

// A full quota is met by freeing history and doing the step again, which would
// not show a lost write a second time.
func TestAtOnceReportsWhatNoRoomMends(t *testing.T) {
	full := fmt.Errorf("sync a: %w", syscall.EDQUOT)
	broken := fmt.Errorf("sync b: %w", syscall.EIO)
	for _, order := range [][]error{{full, broken}, {broken, full}, {full, full}} {
		var under sync.WaitGroup
		under.Add(2)
		firstEnds := make(chan struct{})
		err := atOnce([]string{"0", "1"}, func(name string) error {
			under.Done()
			under.Wait()
			if name == "0" {
				defer close(firstEnds)
				return order[0]
			}
			<-firstEnds
			time.Sleep(5 * time.Millisecond)
			return order[1]
		})
		if errors.Is(errors.Join(order...), syscall.EIO) {
			require.ErrorIs(t, err, syscall.EIO)
			assert.False(t, outOfQuota(err))
		} else {
			assert.True(t, outOfQuota(err))
		}
	}
}

// One name that cannot be removed keeps no other, and a folder is not ours.
func TestRemoveCopiesGoesOn(t *testing.T) {
	home := t.TempDir()
	versions(t, home, 1, 2)
	mine := filepath.Join(objectsDir(home), copyNames[3])
	for _, name := range copyNames {
		if name != copyNames[3] {
			leftover(t, home, "revisions/objects/"+name, 9)
		}
	}
	require.NoError(t, os.MkdirAll(filepath.Join(mine, "x"), 0o755))
	s := openTestSite(t, home)
	removed, err := removeCopies(s.objects)
	require.NoError(t, err)
	assert.Equal(t, len(copyNames)-1, removed)
	assert.Equal(t, []string{mine}, copiesIn(t, home))
	assert.DirExists(t, filepath.Join(mine, "x"))

	if os.Geteuid() == 0 {
		t.Skip("root removes every file")
	}
	leftover(t, home, "revisions/objects/"+copyNames[0], 9)
	leftover(t, home, "revisions/objects/"+copyNames[5], 9)
	require.NoError(t, os.Chmod(objectsDir(home), 0o555))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(objectsDir(home), 0o755)) })
	_, err = removeCopies(s.objects)
	require.ErrorContains(t, err, "remove "+copyNames[0]+":")
	require.ErrorContains(t, err, "remove "+copyNames[5]+":")
}

// versionOnDisk asserts that all of version n is on disk.
func versionOnDisk(t *testing.T, w *flushes, home string, n int) {
	t.Helper()
	files := 0
	require.NoError(t, filepath.WalkDir(inVersion(home, n, ""), func(p string, d fs.DirEntry, err error) error {
		require.NoError(t, err)
		if d.Type().IsRegular() {
			files++
		}
		assert.True(t, w.onDisk(t, p), "%s is not on disk", p)
		return nil
	}))
	assert.Positive(t, files)
}

// Settling takes a file that two versions share for one that is on disk. So the
// first of them has to put it there, whatever became of its own settling.
func TestSharedFilesAreOnDisk(t *testing.T) {
	same := map[string]string{"same.css": "same", "d/e/same.css": "same"}
	for _, keep := range []int{0, 5} {
		t.Run(fmt.Sprint("first publish ", keep), func(t *testing.T) {
			home := t.TempDir()
			w := watchFlushes(t, nil)
			named := false
			onRename(t, func(from, to string) error {
				if to == rid(1) {
					named = true
					assert.True(t, w.onDisk(t, filepath.Join(releasesDir(home), from, "same.css")), "named too early")
				}
				return nil
			})
			publish(t, home, keep, 1, same)
			assert.True(t, named)
			versionOnDisk(t, w, home, 1)
			publish(t, home, keep, 2, map[string]string{"same.css": "same", "d/e/same.css": "same", "a.css": "a"})
			versionOnDisk(t, w, home, 2)
		})
	}
	t.Run("settling fails", func(t *testing.T) {
		home := t.TempDir()
		publish(t, home, 5, 1, map[string]string{"a.css": "a"})
		w := watchFlushes(t, nil)
		require.NoError(t, os.WriteFile(revisionsDir(home), nil, 0o644))
		for n := 2; n <= 3; n++ {
			require.Nil(t, publishing(t, home, 5, n, at(n), same).Error)
			finished(t, home, 5, at(n), Request{Op: OpActivate, ReleaseID: rid(n)})
			require.NotEmpty(t, answered(t, home, 5, at(n), Request{Op: OpSettle}, nil).Error)
		}
		require.True(t, os.SameFile(statOf(t, inVersion(home, 2, "same.css")), statOf(t, inVersion(home, 3, "same.css"))))
		require.NoError(t, os.Remove(revisionsDir(home)))
		finished(t, home, 5, at(4), Request{Op: OpSettle})
		versionOnDisk(t, w, home, 3)
	})
	t.Run("published before the setting", func(t *testing.T) {
		home := liveSite(t, same)
		w := watchFlushes(t, nil)
		publish(t, home, 5, 2, same)
		versionOnDisk(t, w, home, 2)
	})
	// The next ones cost what changed.
	t.Run("not twice", func(t *testing.T) {
		home := t.TempDir()
		publish(t, home, 5, 1, same)
		w := watchFlushes(t, nil)
		require.Nil(t, publishing(t, home, 5, 2, at(2), same).Error)
		assert.False(t, w.onDisk(t, inVersion(home, 2, "same.css")))
	})
	t.Run("without the setting", func(t *testing.T) {
		w := watchFlushes(t, nil)
		home := t.TempDir()
		_, err := Extract(openHome(t, home), archiveFile(t, zipOf(t, withIndex(same)...)), testDomain, rid(1), Limits{}, at(1))
		require.NoError(t, err)
		files, _, _ := w.counts()
		assert.Zero(t, files)
	})
	t.Run("broken disk", func(t *testing.T) {
		home := t.TempDir()
		watchFlushes(t, func(int) error { return syscall.EIO })
		keep := 5
		_, err := Run(openHome(t, home), Request{Op: OpExtract, Domain: testDomain, ReleaseID: rid(1), Keep: &keep}, archiveFile(t, zipOf(t, withIndex(same)...)), at(1))
		require.ErrorIs(t, err, syscall.EIO)
		assert.NoDirExists(t, inVersion(home, 1, ""))
	})
}
