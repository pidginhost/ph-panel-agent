package sitefs

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// assetsPair is managedPair with 12 hashed assets in several folders, of which
// the live version has none.
func assetsPair(t *testing.T) (home, volume string) {
	t.Helper()
	one := map[string]string{"index.html": "one"}
	for i := range 12 {
		one[fmt.Sprintf("_astro/d%d/e/%d.css", i%3, i)] = fmt.Sprint("css ", 10+i)
	}
	home, volume = managedPairOf(t, one)
	for name := range one {
		require.NoError(t, os.Chtimes(inVersion(volume, 1, name), at(1), at(1)))
	}
	return home, volume
}

// adoptAssets adopts with nothing to keep and is killed before it makes asset
// number n, counted from 0, or never with -1. It returns how many it made.
func adoptAssets(t *testing.T, home, volume string, n int) (began int, err error) {
	t.Helper()
	settleStep = func(name string) error {
		if name != "assets file" {
			return nil
		}
		if began == n {
			return errStopped
		}
		began++
		return nil
	}
	defer func() { settleStep = func(string) error { return nil } }()
	resp, err := tryAdopt(t, home, volume, 0)
	if err == nil {
		require.True(t, resp.Done)
		require.False(t, resp.Managed, resp.Unfinished)
	}
	return began, err
}

func assetsDir(home string) string { return filepath.Join(siteDir(home), assetsFolder, rid(1)) }

// assetFiles describes the files of the assets kept of version 1, by path.
func assetFiles(t *testing.T, home string) map[string]os.FileInfo {
	t.Helper()
	files := map[string]os.FileInfo{}
	require.NoError(t, filepath.WalkDir(assetsDir(home), func(p string, e fs.DirEntry, err error) error {
		if err == nil && !e.IsDir() {
			files[p] = statOf(t, p)
		}
		return err
	}))
	return files
}

// sameAssets compares the assets of an adopted site with those of one that was
// adopted in one go, with modes and the times of the files.
func sameAssets(t *testing.T, home string) {
	t.Helper()
	checkSite(t, home, 0)
	wantHome, volume := assetsPair(t)
	adopted(t, wantHome, volume, 0)
	assert.Equal(t, snapshot(t, siteDir(wantHome)), snapshot(t, siteDir(home)))
	require.NoError(t, filepath.WalkDir(assetsDir(wantHome), func(p string, e fs.DirEntry, err error) error {
		require.NoError(t, err)
		rel, err := filepath.Rel(wantHome, p)
		require.NoError(t, err)
		want, got := statOf(t, p), statOf(t, filepath.Join(home, rel))
		assert.Equal(t, want.Mode(), got.Mode(), rel)
		if !e.IsDir() || p == assetsDir(wantHome) {
			assert.True(t, want.ModTime().Equal(got.ModTime()), rel)
		}
		return nil
	}))
}

// With nothing to keep no object tells what a killed adoption had copied from
// the volume, so the assets themselves do.
func TestAdoptGoesOnWithTheAssets(t *testing.T) {
	home, volume := assetsPair(t)
	_, err := adoptAssets(t, home, volume, 5)
	require.ErrorIs(t, err, errStopped)
	made := assetFiles(t, home)
	require.Len(t, made, 5)

	began, err := adoptAssets(t, home, volume, -1)
	require.NoError(t, err)
	assert.Equal(t, 7, began, "only the missing ones")
	now := assetFiles(t, home)
	for p, info := range made {
		assert.True(t, os.SameFile(info, now[p]), "%s was copied again", p)
	}
	sameAssets(t, home)
}

// However short the rounds are, each makes some more.
func TestAdoptEndsInShortRounds(t *testing.T) {
	home, volume := assetsPair(t)
	for round := 1; ; round++ {
		require.LessOrEqual(t, round, 7)
		if _, err := adoptAssets(t, home, volume, 2); err == nil {
			break
		}
	}
	sameAssets(t, home)
}

// The customer owns the folder, so what is there counts only if it is right.
func TestAdoptMakesChangedAssetsAgain(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("css 10"), 0o644))
	for name, tc := range map[string]struct {
		change func(t *testing.T, home, asset string)
		again  int
	}{
		"nothing": {func(*testing.T, string, string) {}, 0},
		"other content of the same size and time": {func(t *testing.T, _, asset string) {
			info := statOf(t, asset)
			require.NoError(t, os.WriteFile(asset, []byte("CSS 99"), 0o644))
			require.NoError(t, os.Chtimes(asset, info.ModTime(), info.ModTime()))
		}, 1},
		"another size": {func(t *testing.T, _, asset string) {
			require.NoError(t, os.WriteFile(asset, []byte("css"), 0o644))
		}, 1},
		"another mode": {func(t *testing.T, _, asset string) {
			require.NoError(t, os.Chmod(asset, 0o600))
		}, 1},
		"another time": {func(t *testing.T, _, asset string) {
			require.NoError(t, os.Chtimes(asset, at(9), at(9)))
		}, 0},
		"another name of it": {func(t *testing.T, home, asset string) {
			require.NoError(t, os.Link(asset, filepath.Join(home, "mine")))
		}, 1},
		"a link": {func(t *testing.T, _, asset string) {
			require.NoError(t, os.Remove(asset))
			require.NoError(t, os.Symlink(outside, asset))
		}, 1},
		"a folder": {func(t *testing.T, _, asset string) {
			require.NoError(t, os.Remove(asset))
			require.NoError(t, os.MkdirAll(filepath.Join(asset, "x"), 0o755))
		}, 1},
		"modes of folders": {func(t *testing.T, home, asset string) {
			require.NoError(t, os.Chmod(filepath.Dir(asset), 0o500))
			require.NoError(t, os.Chmod(filepath.Join(assetsDir(home), "_astro"), 0o300))
		}, 0},
		"files of the customer": {func(t *testing.T, home, asset string) {
			require.NoError(t, os.WriteFile(asset+".bak", []byte("x"), 0o644))
			require.NoError(t, os.WriteFile(filepath.Join(assetsDir(home), "index.html"), []byte("x"), 0o644))
			require.NoError(t, os.MkdirAll(filepath.Join(assetsDir(home), "more", "x"), 0o755))
			require.NoError(t, os.Symlink(outside, filepath.Join(assetsDir(home), "_astro", "link")))
		}, 0},
		"copies without a name": {func(t *testing.T, home, _ string) {
			for _, name := range copyNames {
				leftover(t, home, "assets/"+name, 9)
			}
			leftover(t, home, "assets/"+rid(1)+"/_astro/"+copyName, 9)
		}, 0},
		"a file for the folder": {func(t *testing.T, home, _ string) {
			require.NoError(t, os.RemoveAll(assetsDir(home)))
			require.NoError(t, os.WriteFile(assetsDir(home), nil, 0o644))
		}, 11},
	} {
		t.Run(name, func(t *testing.T) {
			home, volume := assetsPair(t)
			_, err := adoptAssets(t, home, volume, 11)
			require.ErrorIs(t, err, errStopped)
			made := assetFiles(t, home)
			require.Len(t, made, 11)
			asset := filepath.Join(assetsDir(home), "_astro/d0/e/0.css")
			if made[asset] == nil {
				asset = filepath.Join(assetsDir(home), "_astro/d1/e/1.css")
			}
			tc.change(t, home, asset)
			began, err := adoptAssets(t, home, volume, -1)
			require.NoError(t, err)
			assert.Equal(t, 1+tc.again, began)
			sameAssets(t, home)
		})
	}
	assert.Equal(t, "css 10", bodyOf(t, outside))
}

// A kill can come between the name of a file and the sync of its folder. So the
// repeat syncs every folder before anything leads to them, also one that gets
// no new file.
func TestAdoptSyncsTheFoldersOfAssetsItFinds(t *testing.T) {
	home, volume := assetsPair(t)
	settleStep = func(name string) error {
		if name == "adopt manifest" {
			return errStopped
		}
		return nil
	}
	t.Cleanup(func() { settleStep = func(string) error { return nil } })
	_, err := tryAdopt(t, home, volume, 0)
	require.ErrorIs(t, err, errStopped)
	w := watchFlushes(t, nil)
	seen := 0
	settleStep = func(name string) error {
		assert.NotEqual(t, "assets file", name)
		if name != "adopt link" {
			return nil
		}
		return filepath.WalkDir(filepath.Dir(assetsDir(home)), func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.IsDir() {
				seen++
				assert.True(t, w.onDisk(t, p), "%s is not on disk", p)
			}
			return err
		})
	}
	adopted(t, home, volume, 0)
	settleStep = func(string) error { return nil }
	assert.Equal(t, 9, seen)
	sameAssets(t, home)
}

// With a revision the assets are links to its objects, whatever a run without
// one left.
func TestAdoptWithARevisionLinksTheAssetsAnew(t *testing.T) {
	home, volume := assetsPair(t)
	_, err := adoptAssets(t, home, volume, 5)
	require.ErrorIs(t, err, errStopped)
	adopted(t, home, volume, 5)
	for p := range assetFiles(t, home) {
		assert.Equal(t, uint64(2), linksOf(t, p), p)
	}
}
