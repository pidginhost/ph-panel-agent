package sitefs

import (
	"archive/zip"
	"crypto/sha256"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

func deltaFile(t *testing.T, base, name, body string) *os.File {
	t.Helper()
	return deltaOf(t, base, map[string]string{"index.html": "next"}, map[string]string{name: body})
}

// deltaOf is an incremental upload that holds the files of written and names
// those of reused by their digest.
func deltaOf(t *testing.T, base string, written, reused map[string]string) *os.File {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "delta")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	_, err = f.WriteString("PHD1" + base)
	require.NoError(t, err)
	z := zip.NewWriter(f)
	for _, name := range slices.Sorted(maps.Keys(written)) {
		w, err := z.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(written[name]))
		require.NoError(t, err)
	}
	for _, name := range slices.Sorted(maps.Keys(reused)) {
		body := reused[name]
		sum := sha256.Sum256([]byte(name + "\x00" + body))
		_, err = z.CreateHeader(&zip.FileHeader{Name: name, Comment: fmt.Sprintf("%x:%d", sum, len(body))})
		require.NoError(t, err)
	}
	require.NoError(t, z.Close())
	return f
}

func TestIncrementalSnapshot(t *testing.T) {
	home := t.TempDir()
	root := openHome(t, home)
	addVersionFiles(t, home, rid(1), deployTime, "", map[string]string{"index.html": "old", "a.css": "css", "removed": "gone"})
	setLink(t, home, "current", "releases/"+rid(1))
	inv, err := Run(root, Request{Op: "inventory", Domain: testDomain}, nil, deployTime)
	require.NoError(t, err)
	require.True(t, inv.Done)
	require.Equal(t, rid(1), inv.Inventory.Base)
	digest := sha256.Sum256([]byte("a.css\x00css"))
	require.Contains(t, fmt.Sprintf("%x", inv.Inventory.Hashes), fmt.Sprintf("%x", digest))
	f := deltaFile(t, rid(1), "a.css", "css")
	x, err := Extract(root, f, testDomain, rid(2), Limits{}, deployTime)
	require.NoError(t, err)
	require.EqualValues(t, 7, x.Bytes)
	require.Equal(t, map[string]string{"index.html": "next", "a.css": "css"}, tree(t, filepath.Join(releasesDir(home), rid(2))))
	require.Equal(t, "releases/"+rid(1), linkOf(t, home, "current"))
	require.NoError(t, os.WriteFile(filepath.Join(releasesDir(home), rid(2), "a.css"), []byte("edited"), 0644))
	original, err := os.ReadFile(filepath.Join(releasesDir(home), rid(1), "a.css"))
	require.NoError(t, err)
	require.Equal(t, "css", string(original))
}

func TestIncrementalRejectsUnsafeReferences(t *testing.T) {
	for _, tc := range []struct {
		name, base, file, content string
		limit                     uint64
	}{
		{"stale", rid(3), "a.css", "css", 0}, {"bad-digest", rid(1), "a.css", "xxx", 0},
		{"traversal", rid(1), "../a.css", "css", 0}, {"symlink", rid(1), "link", "css", 0},
		{"expanded-limit", rid(1), "a.css", "css", 6}, {"config", rid(1), "pidgin.toml", "css", 0},
		{"wrong-length", rid(1), "a.css", "cs", 0}, {"missing", rid(1), "missing", "css", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			addVersionFiles(t, home, rid(1), deployTime, "", map[string]string{"index.html": "old", "a.css": "css", "link": "-> a.css"})
			setLink(t, home, "current", "releases/"+rid(1))
			_, err := Extract(openHome(t, home), deltaFile(t, tc.base, tc.file, tc.content), testDomain, rid(2), Limits{ExtractedBytes: tc.limit}, deployTime)
			require.Error(t, err)
			require.NoDirExists(t, filepath.Join(releasesDir(home), rid(2)))
			require.Equal(t, "releases/"+rid(1), linkOf(t, home, "current"))
		})
	}
}

func TestIncrementalCloneIsVerified(t *testing.T) {
	original := cloneRange
	t.Cleanup(func() { cloneRange = original })
	for _, body := range []string{"css", "bad", "c"} {
		t.Run(body, func(t *testing.T) {
			home := t.TempDir()
			addVersionFiles(t, home, rid(1), deployTime, "", map[string]string{"a.css": "css"})
			setLink(t, home, "current", "releases/"+rid(1))
			called := false
			cloneRange = func(dst, src *os.File, n int64) bool {
				called = true
				require.EqualValues(t, 3, n)
				_, err := dst.WriteAt([]byte(body), 0)
				require.NoError(t, err)
				return true
			}
			_, err := Extract(openHome(t, home), deltaFile(t, rid(1), "a.css", "css"), testDomain, rid(2), Limits{}, deployTime)
			require.True(t, called)
			if body == "css" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.NoDirExists(t, filepath.Join(releasesDir(home), rid(2)))
			}
		})
	}
}

func TestIncrementalQuotaFailurePreservesHistory(t *testing.T) {
	home := t.TempDir()
	for _, id := range []string{rid(1), rid(2), rid(3)} {
		addVersionFiles(t, home, id, deployTime, "", map[string]string{"a.css": "css"})
	}
	setLink(t, home, "current", "releases/"+rid(1))
	setLink(t, home, "previous", "releases/"+rid(2))
	copyBody = func(io.Writer, io.Reader) (int64, error) { return 0, syscall.EDQUOT }
	t.Cleanup(func() { copyBody = io.Copy })
	req := Request{Op: OpExtract, Domain: testDomain, ReleaseID: rid(4)}
	res, err := Run(openHome(t, home), req, deltaFile(t, rid(1), "a.css", "css"), deployTime)
	require.NoError(t, err)
	require.NotNil(t, res.Error)
	require.Equal(t, CodeQuotaExceeded, res.Error.Code)
	require.ElementsMatch(t, []string{rid(1), rid(2), rid(3)}, versionsIn(t, home))
}

func TestInventoryProvesExactBuild(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		extra        string
		complete     bool
		count        int
	}{
		{"plain", "", "", true, 1},
		{"settings", "spa = true\n", "", true, 2},
		{"invalid-settings", "spa = [\n", "", false, 1},
		{"link", "", "-> index.html", false, 1},
		{"publish-directory", "publish = \"dist\"\n", "", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			files := map[string]string{"index.html": "site"}
			if tc.extra != "" {
				files["alias"] = tc.extra
			}
			addVersionFiles(t, home, rid(1), deployTime, tc.config, files)
			setLink(t, home, "current", "releases/"+rid(1))
			inv, err := inventory(openHome(t, home), testDomain)
			require.NoError(t, err)
			require.Equal(t, tc.complete, inv.Complete)
			require.Len(t, inv.Hashes, tc.count*sha256.Size)
			if tc.count == 2 {
				sum := sha256.Sum256([]byte("pidgin.toml\x00" + tc.config))
				require.Equal(t, sum[:], inv.Hashes[sha256.Size:])
			}
		})
	}
}
