package files

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// uploadTemp leaves a temporary file named exactly as an upload names its
// own, as a worker killed part way through would, and ages it.
func uploadTemp(t *testing.T, dir string, age time.Duration) string {
	t.Helper()
	root, err := tenantfs.OpenRoot(dir)
	require.NoError(t, err)
	defer func() { require.NoError(t, root.Close()) }()
	f, name, err := root.CreateTemp(uploadTempPrefix, 0o600)
	require.NoError(t, err)
	_, err = f.WriteString("partial upload")
	require.NoError(t, err)
	require.NoError(t, f.Close())
	stamp := time.Now().Add(-age)
	require.NoError(t, os.Chtimes(filepath.Join(dir, name), stamp, stamp))
	return name
}

// TestUploadKeepsExistingUploadTemps preserves even old temporary files:
// their names and timestamps cannot distinguish a dead upload from an idle
// live upload or a tenant file. Only the current write knows its own temp.
func TestUploadKeepsExistingUploadTemps(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("outside"), 0o600))
	old := time.Now().Add(-2 * time.Hour)

	stale := uploadTemp(t, dir, 2*time.Hour)
	fresh := uploadTemp(t, dir, time.Minute)
	userFile := uploadTempPrefix + "notes.txt"
	require.NoError(t, os.WriteFile(filepath.Join(dir, userFile), []byte("mine"), 0o644))
	require.NoError(t, os.Chtimes(filepath.Join(dir, userFile), old, old))
	lookalikeLink := uploadTempPrefix + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	require.NoError(t, os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, lookalikeLink)))
	lookalikeDir := uploadTempPrefix + "ZYXWVUTSRQPONMLKJIHGFEDCBA"
	require.NoError(t, os.Mkdir(filepath.Join(dir, lookalikeDir), 0o755))
	require.NoError(t, os.Chtimes(filepath.Join(dir, lookalikeDir), old, old))

	require.NoError(t, RunWorker(bytes.NewReader(FramedUpload([]byte("new"))), io.Discard, "write", dir, "index.php", "", "", 0, "", "", 0, 0, false))

	requireOnlyEntries(t, dir, "index.php", stale, fresh, userFile, lookalikeLink, lookalikeDir)
	assert.FileExists(t, filepath.Join(dir, stale))
	body, err := os.ReadFile(filepath.Join(outside, "secret"))
	require.NoError(t, err)
	assert.Equal(t, "outside", string(body))
}

// TestUploadKeepsTempsInOtherDirectories leaves other directories alone.
func TestUploadKeepsTempsInOtherDirectories(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o755))
	elsewhere := uploadTemp(t, dir, 2*time.Hour)

	require.NoError(t, RunWorker(bytes.NewReader(FramedUpload([]byte("new"))), io.Discard, "write", dir, "sub/index.php", "", "", 0, "", "", 0, 0, false))

	assert.FileExists(t, filepath.Join(dir, elsewhere))
}

// TestUploadKeepsOtherUsersTemps leaves other users' files alone.
func TestUploadKeepsOtherUsersTemps(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to plant a file owned by another user; covered by the Linux root container")
	}
	dir := t.TempDir()
	foreign := uploadTemp(t, dir, 2*time.Hour)
	require.NoError(t, os.Lchown(filepath.Join(dir, foreign), 65534, 65534))

	require.NoError(t, RunWorker(bytes.NewReader(FramedUpload([]byte("new"))), io.Discard, "write", dir, "index.php", "", "", 0, "", "", 0, 0, false))

	assert.FileExists(t, filepath.Join(dir, foreign))
}

// requireOnlyEntries fails when dir holds anything but names.
func requireOnlyEntries(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	got := make([]string, 0, len(entries))
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	assert.ElementsMatch(t, names, got)
}
