package provisioner

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReplaceSystemFileSyncRetry(t *testing.T) {
	for _, existing := range []bool{false, true} {
		name := "create"
		if existing {
			name = "replace"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config")
			if existing {
				require.NoError(t, os.WriteFile(path, []byte("old\n"), 0o600))
			}
			link := filepath.Join(t.TempDir(), "config-link")
			require.NoError(t, os.Symlink(path, link))
			syncErr := errors.New("directory sync failed")
			calls := 0
			syncDir := func(got string) error {
				calls++
				assert.Equal(t, dir, got, "sync the target directory, not the link directory")
				data, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, "new\n", string(data), "sync must follow publication")
				if calls == 1 {
					return syncErr
				}
				return syncSystemFileDir(got)
			}

			changed, err := replaceSystemFile(link, []byte("new\n"), 0o600, syncDir)
			assert.ErrorIs(t, err, syncErr)
			assert.True(t, changed, "a sync error must not hide a published change")
			info, err := os.Stat(path)
			require.NoError(t, err)

			changed, err = replaceSystemFile(link, []byte("new\n"), 0o600, syncDir)
			require.NoError(t, err)
			assert.False(t, changed)
			assert.Equal(t, 2, calls, "unchanged retries must finish the pending sync")
			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.True(t, os.SameFile(info, after))
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, entries, 1)
		})
	}
}

func TestSystemFileMetadataFailurePreservesOriginal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config")
	require.NoError(t, os.WriteFile(path, []byte("old\n"), 0o600))
	before, err := os.Stat(path)
	require.NoError(t, err)
	metadataErr := errors.New("metadata write failed")
	changed, err := writeFileIfChanged(path, []byte("new\n"), 0o640, -1, func(tmp *os.File) error {
		info, statErr := tmp.Stat()
		require.NoError(t, statErr)
		assert.Zero(t, info.Mode().Perm()&0o077, "new data stays private until access metadata is ready")
		return metadataErr
	})
	assert.ErrorIs(t, err, metadataErr)
	assert.False(t, changed)
	after, err := os.Stat(path)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "old\n", string(data))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}
