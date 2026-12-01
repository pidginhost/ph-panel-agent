package host

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAtomicWriteReplacesFileWithMode(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "record.json")
	require.NoError(t, os.WriteFile(dest, []byte("old"), 0o644))

	require.NoError(t, atomicWrite(dest, []byte("new"), 0o600))
	got, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
	st, err := os.Stat(dest)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temporary file is left behind")
}

func TestAtomicWriteLeavesNoTempOnFailure(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "sub") // a directory: the rename fails
	require.NoError(t, os.Mkdir(dest, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dest, "keep"), nil, 0o644))

	require.Error(t, atomicWrite(dest, []byte("new"), 0o600))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "the temporary file is removed")
}

// A write/search-only directory permits rename but denies the open for fsync.
// Root can still open it, so derive the expected outcome from the filesystem.
func TestAtomicWriteDirectorySyncError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "record")
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o600))
	wantErr := restrictDirRead(t, dir)
	require.ErrorIs(t, atomicWrite(path, []byte("new"), 0o600), wantErr)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, "new", string(got))
}

func TestHostConfigRetryPersistsPublishedEntries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		retry func(string) error
	}{
		{"csm secret", func(path string) error {
			_, err := loadOrCreateCSMSecret(path, "")
			return err
		}},
		{"csm pending fragment", func(path string) error {
			_, err := writeCSMManagedFile(path, []byte("current"), 0o600)
			return err
		}},
		{"csm rollback record", func(path string) error {
			_, err := readCSMDNSRollback(path)
			return err
		}},
		{"unchanged host file", func(path string) error {
			_, err := writeIfChanged(path, []byte("current"), 0o600)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "managed")
			require.NoError(t, os.WriteFile(path, []byte("current"), 0o600))
			require.NoError(t, os.WriteFile(path+".pending", []byte("pending\n"), 0o600))
			require.NoError(t, writeCSMDNSRollback(path, &csmDNSRollback{}))
			wantErr := restrictDirRead(t, dir)
			require.ErrorIs(t, tc.retry(path), wantErr)
			require.NoError(t, os.Chmod(dir, 0o700))
			require.NoError(t, tc.retry(path))
		})
	}
}

// restrictDirRead leaves write and search access in place and returns the
// expected sync result, including on hosts where root bypasses the mode.
func restrictDirRead(t *testing.T, dir string) error {
	t.Helper()
	require.NoError(t, os.Chmod(dir, 0o300))
	t.Cleanup(func() { require.NoError(t, os.Chmod(dir, 0o700)) })
	probe, err := os.Open(dir)
	if err != nil {
		require.ErrorIs(t, err, os.ErrPermission)
		return os.ErrPermission
	}
	require.NoError(t, probe.Close())
	return nil
}
