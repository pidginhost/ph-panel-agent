package files_test

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/files"
)

func TestArchiveKeepsTemporaryNameLookalikes(t *testing.T) {
	for _, format := range []string{"zip", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			home := t.TempDir()
			want := map[string]string{
				"data":                            "content",
				".phpanel-archive-not-temporary":  "saved archive",
				".phpanel-archive-directory/data": "saved directory",
			}
			for name, body := range want {
				require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(home, name)), 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(home, name), []byte(body), 0o600))
			}
			dest := "backup." + format
			require.NoError(t, os.WriteFile(filepath.Join(home, dest), []byte("old archive"), 0o600))
			require.NoError(t, files.CreateArchive(home, []string{"."}, dest, format))
			assert.Equal(t, want, readArchiveFiles(t, filepath.Join(home, dest), format))
		})
	}
}

func TestFailedArchiveKeepsDestination(t *testing.T) {
	for _, format := range []string{"zip", "tar.gz"} {
		for _, source := range []string{"missing", "outside"} {
			t.Run(format+"/"+source, func(t *testing.T) {
				home := t.TempDir()
				require.NoError(t, os.WriteFile(filepath.Join(home, "data"), []byte("content"), 0o600))
				require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(home, "outside")))
				dest := "backup." + format
				require.NoError(t, os.WriteFile(filepath.Join(home, dest), []byte("keep"), 0o640))
				require.Error(t, files.CreateArchive(home, []string{"data", source}, dest, format))
				body, err := os.ReadFile(filepath.Join(home, dest))
				require.NoError(t, err)
				assert.Equal(t, "keep", string(body))
				info, err := os.Stat(filepath.Join(home, dest))
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
				leftovers, err := filepath.Glob(filepath.Join(home, ".phpanel-archive-*"))
				require.NoError(t, err)
				assert.Empty(t, leftovers)
			})
		}
	}
}

func TestMkdirPathKeepsStickyMode(t *testing.T) {
	for _, rel := range []string{"shared", "parent/shared"} {
		t.Run(rel, func(t *testing.T) {
			home := t.TempDir()
			require.NoError(t, files.MkdirPath(home, rel, 0o755|os.ModeSticky))
			info, err := os.Stat(filepath.Join(home, rel))
			require.NoError(t, err)
			assert.NotZero(t, info.Mode()&os.ModeSticky)
		})
	}
}

func TestArchiveSourceWithParentAfterSymlink(t *testing.T) {
	for _, format := range []string{"zip", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			home := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(home, "real", "sub"), 0o755))
			require.NoError(t, os.Symlink("real/sub", filepath.Join(home, "link")))
			require.NoError(t, os.WriteFile(filepath.Join(home, "real", "data"), []byte("content"), 0o600))
			dest := "backup." + format
			require.NoError(t, files.CreateArchive(home, []string{"link/.."}, dest, format))
			assert.Equal(t, map[string]string{"real/data": "content"}, readArchiveFiles(t, filepath.Join(home, dest), format))
		})
	}
}

func TestFileEntryPathsKeepSymlinkParentMeaning(t *testing.T) {
	for _, op := range []string{"browse", "search", "stat"} {
		t.Run(op, func(t *testing.T) {
			home := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(home, "real", "sub"), 0o755))
			require.NoError(t, os.Symlink("real/sub", filepath.Join(home, "link")))
			require.NoError(t, os.WriteFile(filepath.Join(home, "real", "data"), []byte("right file"), 0o600))
			require.NoError(t, os.WriteFile(filepath.Join(home, "data"), []byte("wrong file"), 0o600))
			var entries []files.FileEntry
			var err error
			switch op {
			case "browse":
				entries, err = files.Browse(home, "./link//..")
			case "search":
				entries, err = files.Search(home, "./link//..", "data", 0)
			case "stat":
				var entry files.FileEntry
				entry, err = files.StatPath(home, "./link//../data")
				entries = append(entries, entry)
			}
			require.NoError(t, err)
			found := false
			for _, entry := range entries {
				if entry.Name != "data" {
					continue
				}
				found = true
				r, err := files.ReadFile(home, entry.Path)
				require.NoError(t, err)
				body, err := io.ReadAll(r)
				require.NoError(t, err)
				require.NoError(t, r.Close())
				assert.Equal(t, "right file", string(body))
			}
			require.True(t, found)
		})
	}
}

func TestResolvedDirectoryDisplayNames(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "real", "sub"), 0o755))
	require.NoError(t, os.Symlink("real/sub", filepath.Join(home, "link")))
	require.NoError(t, os.Symlink(".", filepath.Join(home, "home-link")))
	for _, tc := range []struct{ path, name string }{
		{".", filepath.Base(home)},
		{"home-link", "home-link"},
		{"link/..", "real"},
		{"real/..", filepath.Base(home)},
	} {
		t.Run(tc.path, func(t *testing.T) {
			entry, err := files.StatPath(home, tc.path)
			require.NoError(t, err)
			assert.Equal(t, tc.name, entry.Name)
			entries, err := files.Search(home, tc.path, "", 1)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			assert.Equal(t, tc.name, entries[0].Name)
		})
	}
}

func TestFileEntryKeepsLiteralBackslash(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(home, `dir\name`), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, `dir\name`, "data"), []byte("content"), 0o600))
	for _, op := range []string{"browse", "search", "stat"} {
		t.Run(op, func(t *testing.T) {
			var entries []files.FileEntry
			var err error
			switch op {
			case "browse":
				entries, err = files.Browse(home, `dir\name`)
			case "search":
				entries, err = files.Search(home, `dir\name`, "data", 0)
			case "stat":
				var entry files.FileEntry
				entry, err = files.StatPath(home, `dir\name/data`)
				entries = append(entries, entry)
			}
			require.NoError(t, err)
			require.Len(t, entries, 1)
			assert.Equal(t, `dir\name/data`, entries[0].Path)
		})
	}
}

func TestExtractionKeepsSymlinkParentDestination(t *testing.T) {
	for _, format := range []string{"zip", "tar.gz"} {
		t.Run(format, func(t *testing.T) {
			home := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(home, "real", "sub"), 0o755))
			require.NoError(t, os.Symlink("real/sub", filepath.Join(home, "link")))
			require.NoError(t, os.Mkdir(filepath.Join(home, "restore"), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(home, "restore", "data"), []byte("keep"), 0o600))
			archive := "backup." + format
			contents := map[string]string{"data": "restored"}
			if format == "zip" {
				writeZip(t, filepath.Join(home, archive), contents)
			} else {
				writeTarGz(t, filepath.Join(home, archive), contents)
			}
			require.NoError(t, files.ExtractArchive(home, archive, "./link//../restore"))
			for name, want := range map[string]string{"real/restore/data": "restored", "restore/data": "keep"} {
				body, err := os.ReadFile(filepath.Join(home, name))
				require.NoError(t, err)
				assert.Equal(t, want, string(body))
			}
		})
	}
}

func readArchiveFiles(t *testing.T, name, format string) map[string]string {
	t.Helper()
	if format == "zip" {
		return readZipFiles(t, name)
	}
	file, err := os.Open(name)
	require.NoError(t, err)
	defer file.Close()
	gz, err := gzip.NewReader(file)
	require.NoError(t, err)
	defer func() { require.NoError(t, gz.Close()) }()
	tr := tar.NewReader(gz)
	got := make(map[string]string)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if header.Typeflag == tar.TypeDir {
			continue
		}
		body, err := io.ReadAll(tr)
		require.NoError(t, err)
		got[header.Name] = string(body)
	}
	return got
}
