package files_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/files"
)

func TestBrowse(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0644))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "subdir"), 0755))

	entries, err := files.Browse(dir, "")
	require.NoError(t, err)
	assert.Len(t, entries, 2)
}

func TestBrowseTraversalBlocked(t *testing.T) {
	_, err := files.Browse(t.TempDir(), "../")
	assert.Error(t, err)
}

func TestBrowsePageAppliesOffsetLimitAndHiddenFilter(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".secret"), []byte("hidden"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("a"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.txt"), []byte("b"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "c.txt"), []byte("c"), 0644))

	entries, total, err := files.BrowsePage(dir, "", files.BrowseOptions{Offset: 1, Limit: 1, HideHidden: true})
	require.NoError(t, err)

	require.Equal(t, 3, total)
	require.Len(t, entries, 1)
	assert.Equal(t, "b.txt", entries[0].Name)
}

func TestWriteAndReadFile(t *testing.T) {
	dir := t.TempDir()
	content := []byte("hello world")

	err := files.WriteFile(dir, "test.txt", bytes.NewReader(content))
	require.NoError(t, err)

	reader, err := files.ReadFile(dir, "test.txt")
	require.NoError(t, err)
	defer reader.Close()

	data, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.Equal(t, content, data)
}

func TestDeletePath(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "delete-me.txt"), []byte("x"), 0644))

	require.NoError(t, files.DeletePath(dir, "delete-me.txt"))
	_, err := os.Stat(filepath.Join(dir, "delete-me.txt"))
	assert.True(t, os.IsNotExist(err))
}

func TestDeleteRootBlocked(t *testing.T) {
	err := files.DeletePath(t.TempDir(), "")
	assert.Error(t, err)
}

func TestMovePath(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "src.txt"), []byte("data"), 0644))

	require.NoError(t, files.MovePath(dir, "src.txt", "dst.txt"))
	assert.NoFileExists(t, filepath.Join(dir, "src.txt"))
	assert.FileExists(t, filepath.Join(dir, "dst.txt"))
}

func TestCopyPath(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "orig.txt"), []byte("copy me"), 0644))

	require.NoError(t, files.CopyPath(dir, "orig.txt", "copied.txt"))
	assert.FileExists(t, filepath.Join(dir, "orig.txt"))
	assert.FileExists(t, filepath.Join(dir, "copied.txt"))
}

func TestChmodPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "perm.txt")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0644))

	require.NoError(t, files.ChmodPath(dir, "perm.txt", 0600))
	info, _ := os.Stat(path)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestDiskUsage(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("12345"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.txt"), []byte("123"), 0644))

	usage, err := files.DiskUsage(dir)
	require.NoError(t, err)
	assert.Equal(t, uint64(8), usage)
}

func TestSearchReturnsNestedRelativePaths(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "docs", "src"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "README.md"), []byte("hello"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "src", "readme-notes.txt"), []byte("notes"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "src", "main.go"), []byte("package main"), 0644))

	entries, err := files.Search(dir, "docs", "readme", 100)
	require.NoError(t, err)

	assert.Equal(t, []string{"docs/README.md", "docs/src/readme-notes.txt"}, entryPaths(entries))
}

func TestSearchHonorsMaxResults(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "docs"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "readme-a.txt"), []byte("a"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "readme-b.txt"), []byte("b"), 0644))

	entries, err := files.Search(dir, "docs", "readme", 1)
	require.NoError(t, err)

	assert.Len(t, entries, 1)
}

func TestCreateArchiveZipWritesSelectedTree(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "docs", "src"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "README.md"), []byte("hello"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docs", "src", "main.go"), []byte("package main"), 0644))

	require.NoError(t, files.CreateArchive(dir, []string{"docs"}, "docs.zip", "zip"))

	got := readZipFiles(t, filepath.Join(dir, "docs.zip"))
	assert.Equal(t, map[string]string{
		"docs/README.md":   "hello",
		"docs/src/main.go": "package main",
	}, got)
}

func TestCreateArchiveSkipsDestinationWhenArchivingRoot(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("ok"), 0644))

	require.NoError(t, files.CreateArchive(dir, []string{"."}, "root.zip", "zip"))

	got := readZipFiles(t, filepath.Join(dir, "root.zip"))
	assert.Equal(t, map[string]string{"index.html": "ok"}, got)
	assert.NotContains(t, got, "root.zip")
}

func TestCreateArchiveRejectsTraversal(t *testing.T) {
	err := files.CreateArchive(t.TempDir(), []string{"../outside"}, "out.zip", "zip")
	require.Error(t, err)
}

func TestExtractArchiveZipRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	writeZip(t, filepath.Join(dir, "bad.zip"), map[string]string{
		"../outside.txt": "nope",
	})

	err := files.ExtractArchive(dir, "bad.zip", "restore")
	require.Error(t, err)
	assert.NoFileExists(t, filepath.Join(dir, "outside.txt"))
}

func TestExtractArchiveTarGzRestoresFiles(t *testing.T) {
	dir := t.TempDir()
	writeTarGz(t, filepath.Join(dir, "backup.tar.gz"), map[string]string{
		"site/index.html":    "<h1>ok</h1>",
		"site/assets/app.js": "console.log('ok')",
	})

	require.NoError(t, files.ExtractArchive(dir, "backup.tar.gz", "restore"))

	body, err := os.ReadFile(filepath.Join(dir, "restore", "site", "index.html"))
	require.NoError(t, err)
	assert.Equal(t, "<h1>ok</h1>", string(body))
	body, err = os.ReadFile(filepath.Join(dir, "restore", "site", "assets", "app.js"))
	require.NoError(t, err)
	assert.Equal(t, "console.log('ok')", string(body))
}

func entryPaths(entries []files.FileEntry) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		out = append(out, entry.Path)
	}
	sort.Strings(out)
	return out
}

func readZipFiles(t *testing.T, archivePath string) map[string]string {
	t.Helper()
	zr, err := zip.OpenReader(archivePath)
	require.NoError(t, err)
	defer zr.Close() //nolint:errcheck

	got := make(map[string]string)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		require.NoError(t, err)
		body, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		got[strings.TrimSuffix(f.Name, "/")] = string(body)
	}
	return got
}

func writeZip(t *testing.T, archivePath string, files map[string]string) {
	t.Helper()
	f, err := os.Create(archivePath)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck

	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = io.WriteString(w, body)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
}

func writeTarGz(t *testing.T, archivePath string, files map[string]string) {
	t.Helper()
	f, err := os.Create(archivePath)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck

	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Name: name,
			Mode: 0644,
			Size: int64(len(body)),
		}))
		_, err := io.WriteString(tw, body)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
}

func TestStaticProfileBrowse(t *testing.T) {
	home := t.TempDir()
	for _, dir := range []string{"public_html", "sites", "sites/public_html"} {
		require.NoError(t, os.Mkdir(filepath.Join(home, dir), 0755))
	}
	opts := files.BrowseOptions{StaticProfile: true, Limit: 1}
	for _, root := range []string{"", ".", "./"} {
		entries, total, err := files.BrowsePage(home, root, opts)
		require.NoError(t, err)
		require.Equal(t, 1, total)
		require.Len(t, entries, 1)
		require.Equal(t, "sites", entries[0].Name)
	}
	entries, err := files.Browse(home, ".")
	require.NoError(t, err)
	require.Len(t, entries, 2)
	nested, total, err := files.BrowsePage(home, "sites", opts)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Equal(t, "public_html", nested[0].Name)
	require.NoError(t, os.WriteFile(filepath.Join(home, "public_html", ".hidden"), []byte("existing"), 0600))
	opts.HideHidden = true
	entries, total, err = files.BrowsePage(home, ".", opts)
	require.NoError(t, err)
	require.Equal(t, 2, total)
	require.Equal(t, "public_html", entries[0].Name)
	links := t.TempDir()
	require.NoError(t, os.Symlink("elsewhere", filepath.Join(links, "public_html")))
	entries, total, err = files.BrowsePage(links, ".", opts)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Equal(t, "public_html", entries[0].Name)
}
