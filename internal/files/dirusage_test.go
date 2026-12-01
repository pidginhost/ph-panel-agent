package files

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, path string, size int) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, make([]byte, size), 0o644))
}

// TestDirectoryUsage_OneLevelWithRecursiveTotals pins that
// DirectoryUsage returns one entry per immediate child, where a
// directory's Size is its whole recursive subtree and a file's Size is
// its own — a du-style breakdown a tenant can drill into.
func TestDirectoryUsage_OneLevelWithRecursiveTotals(t *testing.T) {
	base := t.TempDir()
	writeFile(t, filepath.Join(base, "public_html", "index.php"), 100)
	writeFile(t, filepath.Join(base, "public_html", "assets", "app.js"), 400)
	writeFile(t, filepath.Join(base, "logs", "access.log"), 50)
	writeFile(t, filepath.Join(base, "readme.txt"), 10)

	entries, err := DirectoryUsage(base, ".")
	require.NoError(t, err)

	got := map[string]DirUsageEntry{}
	for _, e := range entries {
		got[e.Name] = e
	}
	require.Contains(t, got, "public_html")
	assert.True(t, got["public_html"].IsDir)
	assert.Equal(t, int64(500), got["public_html"].Size, "dir size is recursive subtree total")
	assert.Equal(t, int64(50), got["logs"].Size)
	assert.False(t, got["readme.txt"].IsDir)
	assert.Equal(t, int64(10), got["readme.txt"].Size)
	assert.Len(t, entries, 3)
}

// TestDirectoryUsage_SortedBySizeDesc pins that the biggest consumers
// come first so the explorer surfaces what matters.
func TestDirectoryUsage_SortedBySizeDesc(t *testing.T) {
	base := t.TempDir()
	writeFile(t, filepath.Join(base, "small", "a"), 10)
	writeFile(t, filepath.Join(base, "big", "b"), 1000)
	writeFile(t, filepath.Join(base, "mid", "c"), 100)

	entries, err := DirectoryUsage(base, ".")
	require.NoError(t, err)
	require.Len(t, entries, 3)
	assert.Equal(t, "big", entries[0].Name)
	assert.Equal(t, "mid", entries[1].Name)
	assert.Equal(t, "small", entries[2].Name)
}

// TestDirectoryUsage_SubdirAndConfinement pins drilling into a
// subdirectory and that traversal outside the base is rejected.
func TestDirectoryUsage_SubdirAndConfinement(t *testing.T) {
	base := t.TempDir()
	writeFile(t, filepath.Join(base, "public_html", "assets", "app.js"), 400)

	entries, err := DirectoryUsage(base, "public_html")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "assets", entries[0].Name)
	assert.Equal(t, int64(400), entries[0].Size)

	_, err = DirectoryUsage(base, "../etc")
	assert.Error(t, err, "traversal outside base must be rejected")
}

func TestDirectoryUsageRejectsSymlinkedQueryPaths(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	writeFile(t, filepath.Join(base, "inside", "nested", "file.txt"), 10)
	writeFile(t, filepath.Join(outside, "secret.txt"), 20)
	require.NoError(t, os.Symlink("inside", filepath.Join(base, "inside-link")))
	require.NoError(t, os.Symlink(outside, filepath.Join(base, "outside-link")))

	for _, relPath := range []string{"inside-link", "inside-link/nested", "outside-link"} {
		t.Run(relPath, func(t *testing.T) {
			_, err := DirectoryUsage(base, relPath)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "symbolic link")
		})
	}
}

func TestDirectoryUsageRejectsOversizedListings(t *testing.T) {
	base := t.TempDir()
	for i := range 10001 {
		require.NoError(t, os.Mkdir(filepath.Join(base, fmt.Sprintf("entry-%05d", i)), 0o755))
	}

	_, err := DirectoryUsage(base, ".")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "more than 10000 entries")
}

func TestAddFileSize(t *testing.T) {
	tests := []struct {
		name    string
		total   int64
		size    int64
		want    int64
		wantErr string
	}{
		{name: "adds size", total: 10, size: 20, want: 30},
		{name: "rejects negative size", size: -1, wantErr: "negative file size"},
		{name: "rejects overflow", total: math.MaxInt64, size: 1, wantErr: "directory size overflow"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := addFileSize(tc.total, tc.size, "file")
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}
