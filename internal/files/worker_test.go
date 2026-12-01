package files_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/files"
)

func TestRunWorkerBrowse(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, files.WriteFile(dir, "hello.txt", bytes.NewReader([]byte("hello"))))

	var out bytes.Buffer
	err := files.RunWorker(bytes.NewReader(nil), &out, "browse", dir, "", "", "", 0, "", "", 0, 0, false)
	require.NoError(t, err)

	var result files.BrowseResult
	require.NoError(t, json.Unmarshal(out.Bytes(), &result))
	require.Len(t, result.Entries, 1)
	assert.Equal(t, 1, result.Total)
	assert.Equal(t, "hello.txt", result.Entries[0].Name)
}

func TestRunWorkerWriteAndRead(t *testing.T) {
	dir := t.TempDir()
	content := []byte("worker data")

	require.NoError(t, files.RunWorker(bytes.NewReader(files.FramedUpload(content)), io.Discard, "write", dir, "nested/data.txt", "", "", 0, "", "", 0, 0, false))

	var out bytes.Buffer
	require.NoError(t, files.RunWorker(bytes.NewReader(nil), &out, "read", dir, "nested/data.txt", "", "", 0, "", "", 0, 0, false))
	assert.Equal(t, content, out.Bytes())
}

// TestRunWorkerWriteKeepsOriginalOnUnfinishedUpload feeds the write worker
// uploads that stop before their end frame. The worker must leave the
// existing file exactly as it was and remove its temporary file.
func TestRunWorkerWriteKeepsOriginalOnUnfinishedUpload(t *testing.T) {
	complete := files.FramedUpload([]byte("replacement content"))
	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{"empty stream", nil},
		{"cut inside the data", complete[:len(complete)-5]},
		{"missing end frame", complete[:len(complete)-1]},
		{"unframed bytes", []byte("replacement content")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "data.txt")
			require.NoError(t, os.WriteFile(target, []byte("original"), 0o640))
			require.NoError(t, os.Chmod(target, 0o640))

			err := files.RunWorker(bytes.NewReader(tc.input), io.Discard, "write", dir, "data.txt", "", "", 0, "", "", 0, 0, false)
			require.Error(t, err)

			body, err := os.ReadFile(target)
			require.NoError(t, err)
			assert.Equal(t, "original", string(body))
			requireOnlyEntries(t, dir, "data.txt")
		})
	}
}

// TestRunWorkerWriteReplacesAndKeepsMode completes an upload over an
// existing file: the content is replaced and the file keeps its mode.
func TestRunWorkerWriteReplacesAndKeepsMode(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "data.txt")
	require.NoError(t, os.WriteFile(target, []byte("original"), 0o600))
	require.NoError(t, os.Chmod(target, 0o640))

	require.NoError(t, files.RunWorker(bytes.NewReader(files.FramedUpload([]byte("replacement"))), io.Discard, "write", dir, "data.txt", "", "", 0, "", "", 0, 0, false))

	body, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "replacement", string(body))
	info, err := os.Stat(target)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	requireOnlyEntries(t, dir, "data.txt")
}

// requireOnlyEntries fails when dir holds anything but names, such as a
// temporary file left behind by a failed write.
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

func TestRunWorkerSearch(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, files.MkdirPath(dir, "docs", 0755))
	require.NoError(t, files.WriteFile(dir, "docs/README.md", bytes.NewReader([]byte("hello"))))

	var out bytes.Buffer
	require.NoError(t, files.RunWorker(bytes.NewReader(nil), &out, "search", dir, "docs", "", "", 0, "readme", "", 0, 100, false))

	var entries []files.FileEntry
	require.NoError(t, json.Unmarshal(out.Bytes(), &entries))
	require.Len(t, entries, 1)
	assert.Equal(t, "docs/README.md", entries[0].Path)
}

func TestRunWorkerArchive(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, files.MkdirPath(dir, "docs", 0755))
	require.NoError(t, files.WriteFile(dir, "docs/index.html", bytes.NewReader([]byte("ok"))))
	paths, err := json.Marshal([]string{"docs"})
	require.NoError(t, err)

	require.NoError(t, files.RunWorker(bytes.NewReader(paths), io.Discard, "archive", dir, "", "", "docs.zip", 0, "", "zip", 0, 0, false))

	_, err = os.Stat(filepath.Join(dir, "docs.zip"))
	require.NoError(t, err)
}

func TestRunWorkerDirectoryUsage(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "public_html", "assets"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "public_html", "assets", "app.js"), make([]byte, 400), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "readme.txt"), make([]byte, 10), 0o644))

	var out bytes.Buffer
	require.NoError(t, files.RunWorker(bytes.NewReader(nil), &out, "directory-usage", dir, ".", "", "", 0, "", "", 0, 0, false))

	var entries []files.DirUsageEntry
	require.NoError(t, json.Unmarshal(out.Bytes(), &entries))
	require.Len(t, entries, 2)
	// Largest-first: public_html (400) before readme.txt (10).
	require.Equal(t, "public_html", entries[0].Name)
	require.True(t, entries[0].IsDir)
	require.Equal(t, int64(400), entries[0].Size)
	require.Equal(t, "readme.txt", entries[1].Name)
	require.Equal(t, int64(10), entries[1].Size)
}

func TestRunWorkerExtractCpanelDocroot(t *testing.T) {
	home := t.TempDir()

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range []struct{ name, body string }{
		{"cpmove-bob/homedir/public_html/index.php", "<?php echo 1;"},
		{"cpmove-bob/homedir/public_html/css/site.css", "body{}"},
		{"cpmove-bob/homedir/mail/example.com/info/cur/1.eml", "Subject: hi"},
	} {
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.body)), Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())

	var out bytes.Buffer
	require.NoError(t, files.RunWorker(bytes.NewReader(buf.Bytes()), &out, "extract-cpanel-docroot", home,
		"", "homedir/public_html", "public_html", 0, "", "", 0, 0, false))

	var result files.ExtractResult
	require.NoError(t, json.Unmarshal(out.Bytes(), &result))
	assert.Equal(t, 2, result.FilesWritten)

	got, err := os.ReadFile(filepath.Join(home, "public_html", "index.php"))
	require.NoError(t, err)
	assert.Equal(t, "<?php echo 1;", string(got))

	_, err = os.Stat(filepath.Join(home, "mail"))
	assert.True(t, os.IsNotExist(err), "only the named docroot may be extracted")
}
