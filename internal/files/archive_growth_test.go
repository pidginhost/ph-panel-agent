package files

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A log that grows while it is archived is stored as long as it was when its
// entry started.
func TestTarGzArchiveTakesGrowingFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "app.log")
	require.NoError(t, os.WriteFile(name, []byte("start"), 0o600))
	info, err := os.Stat(name)
	require.NoError(t, err)
	var out bytes.Buffer
	archive := newTarGzArchive(&out)
	require.NoError(t, archive.add("app.log", info, bytes.NewReader([]byte("start and more"))))
	require.NoError(t, archive.add("app2.log", info, bytes.NewReader([]byte("start"))))
	require.NoError(t, archive.close())

	gz, err := gzip.NewReader(&out)
	require.NoError(t, err)
	tr := tar.NewReader(gz)
	for range 2 {
		_, err := tr.Next()
		require.NoError(t, err)
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		assert.Equal(t, "start", string(body))
	}
}

func TestTarGzArchiveReportsShrunkFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "app.log")
	require.NoError(t, os.WriteFile(name, []byte("start"), 0o600))
	info, err := os.Stat(name)
	require.NoError(t, err)
	archive := newTarGzArchive(io.Discard)
	require.NoError(t, archive.add("app.log", info, bytes.NewReader(nil)))
	require.Error(t, archive.close())
}

func TestArchiveModesRefuseReplacementDirectory(t *testing.T) {
	home := t.TempDir()
	dirs := archiveDirs{baseDir: home}
	require.NoError(t, dirs.add("folder", 0o500))
	folder := filepath.Join(home, "folder")
	require.NoError(t, os.Rename(folder, folder+".old"))
	require.NoError(t, os.Mkdir(folder, 0o700))
	require.Error(t, dirs.finish())
	info, err := os.Stat(folder)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestArchiveBoundsPendingModes(t *testing.T) {
	home := t.TempDir()
	dirs := archiveDirs{baseDir: home, listBytes: archiveListBudget - 50}
	require.NoError(t, dirs.add("one", 0o500))
	require.ErrorContains(t, dirs.add("two", 0o500), "too many")
	assert.NoDirExists(t, filepath.Join(home, "two"))
	require.NoError(t, dirs.finish())
}
