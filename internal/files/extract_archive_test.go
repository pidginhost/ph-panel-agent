package files_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

func tarGz(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	gw := gzip.NewWriter(&b)
	tw := tar.NewWriter(gw)
	for _, h := range headers {
		if h.Typeflag == tar.TypeReg {
			h.Size = 4
		}
		require.NoError(t, tw.WriteHeader(&h))
		if h.Typeflag == tar.TypeReg {
			_, err := tw.Write([]byte("data"))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())
	return b.Bytes()
}

func extract(t *testing.T, name string, archive []byte) (string, error) {
	t.Helper()
	home := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(home, name), archive, 0o644))
	out := filepath.Join(home, "out")
	// Directories without owner write would keep t.TempDir from cleaning up.
	t.Cleanup(func() {
		_ = filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				return os.Chmod(p, 0o755) // #nosec G302 -- test directory
			}
			return nil
		})
	})
	return out, files.ExtractArchive(home, name, "out")
}

func TestExtractTarGzAcceptsCommonArchives(t *testing.T) {
	file := tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644}
	for name, tc := range map[string]struct {
		archive []byte
		want    string
	}{
		"made with tar -C dir .": {tarGz(t, tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}, tar.Header{Name: "./a.txt", Typeflag: tar.TypeReg, Mode: 0o644}), "a.txt"},
		"made with git archive":  {tarGz(t, tar.Header{Name: "pax_global_header", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "abc"}}, file), "a.txt"},
		"padded after the end":   {append(tarGz(t, file), make([]byte, 512)...), "a.txt"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := extract(t, "x.tar.gz", tc.archive)
			require.NoError(t, err)
			assert.FileExists(t, filepath.Join(out, tc.want))
		})
	}
}

func TestExtractArchiveAppliesDirectoryModesLast(t *testing.T) {
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	for _, e := range []struct {
		name string
		mode os.FileMode
	}{{"ro/", 0o555 | os.ModeDir}, {"ro/in/", 0o500 | os.ModeDir}, {"ro/in/a.txt", 0o644}} {
		h := &zip.FileHeader{Name: e.name, Method: zip.Store}
		h.SetMode(e.mode)
		_, err := zw.CreateHeader(h)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	for name, archive := range map[string][]byte{
		"x.zip": zipped.Bytes(),
		"x.tar.gz": tarGz(t, tar.Header{Name: "ro/", Typeflag: tar.TypeDir, Mode: 0o555},
			tar.Header{Name: "ro/in/", Typeflag: tar.TypeDir, Mode: 0o500},
			tar.Header{Name: "ro/in/a.txt", Typeflag: tar.TypeReg, Mode: 0o644}),
	} {
		t.Run(name, func(t *testing.T) {
			out, err := extract(t, name, archive)
			require.NoError(t, err)
			assert.FileExists(t, filepath.Join(out, "ro", "in", "a.txt"))
			for dir, want := range map[string]os.FileMode{"ro": 0o555, "ro/in": 0o500} {
				info, err := os.Stat(filepath.Join(out, dir))
				require.NoError(t, err)
				assert.Equal(t, want, info.Mode().Perm(), dir)
			}
		})
	}
}

// An archive that names a directory the customer already has does not change
// the mode of that directory.
func TestExtractArchiveKeepsExistingDirectoryMode(t *testing.T) {
	home := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(home, "out", "mine"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, "x.tgz"), tarGz(t,
		tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o555},
		tar.Header{Name: "mine/", Typeflag: tar.TypeDir, Mode: 0o555}), 0o644))
	require.NoError(t, files.ExtractArchive(home, "x.tgz", "out"))
	for _, dir := range []string{"out", "out/mine"} {
		info, err := os.Stat(filepath.Join(home, dir))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), dir)
	}
}

func TestExtractTarGzReportsDamage(t *testing.T) {
	good := tarGz(t, tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644})
	checksum := bytes.Clone(good)
	checksum[len(checksum)-8] ^= 0xff
	for name, archive := range map[string][]byte{"checksum": checksum, "cut short": good[:len(good)-6]} {
		t.Run(name, func(t *testing.T) {
			_, err := extract(t, "x.tar.gz", archive)
			require.Error(t, err)
		})
	}
}

// zipListing is a zip whose list of files holds n entries with names of
// nameLen bytes, all pointing at the same empty file.
func zipListing(t *testing.T, n, nameLen int) []byte {
	t.Helper()
	name := bytes.Repeat([]byte("n"), nameLen)
	local := append(append([]byte("PK\x03\x04"), make([]byte, 26)...), name...)
	binary.LittleEndian.PutUint16(local[26:], uint16(nameLen))
	record := append(append([]byte("PK\x01\x02"), make([]byte, 42)...), name...)
	binary.LittleEndian.PutUint16(record[28:], uint16(nameLen))
	size := uint64(len(record) * n)
	out := slices.Concat(local, bytes.Repeat(record, n))
	end64 := uint64(len(out))
	le := binary.LittleEndian
	out = append(out, "PK\x06\x06"...)
	out = le.AppendUint64(out, 44)
	out = append(out, 45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	for _, v := range []uint64{uint64(n), uint64(n), size, uint64(len(local))} {
		out = le.AppendUint64(out, v)
	}
	out = append(out, "PK\x06\x07\x00\x00\x00\x00"...)
	out = le.AppendUint64(out, end64)
	out = append(out, 1, 0, 0, 0)
	out = append(out, "PK\x05\x06\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00"...)
	return out
}

// The first entry's target is a directory, so extraction stops there once the
// list was accepted.
func TestExtractZipBoundsTheListOfFiles(t *testing.T) {
	for _, tc := range []struct {
		name       string
		n, nameLen int
		want       string
	}{
		{"tiny entries", 1_500_000, 1, "too many files"},
		{"a large site", 400_000, 100, "is a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(home, "out", strings.Repeat("n", tc.nameLen)), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(home, "x.zip"), zipListing(t, tc.n, tc.nameLen), 0o644))
			require.ErrorContains(t, files.ExtractArchive(home, "x.zip", "out"), tc.want)
		})
	}
}

func TestExtractTarGzTrailingData(t *testing.T) {
	archive := tarGz(t, tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644})
	for _, padding := range []string{"x", "\x00\x00", "trailing", "extra padding"} {
		t.Run(padding, func(t *testing.T) {
			out, err := extract(t, "x.tgz", slices.Concat(archive, []byte(padding)))
			require.NoError(t, err)
			assert.FileExists(t, filepath.Join(out, "a.txt"))
		})
	}
}

func TestExtractDirectoryModesSurviveFailure(t *testing.T) {
	out, err := extract(t, "x.tgz", tarGz(t,
		tar.Header{Name: "private/", Typeflag: tar.TypeDir, Mode: 0o500},
		tar.Header{Name: "../bad", Typeflag: tar.TypeReg, Mode: 0o644}))
	require.Error(t, err)
	info, err := os.Stat(filepath.Join(out, "private"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o500), info.Mode().Perm())
}

func TestExtractTarSplitAcrossGzipMembers(t *testing.T) {
	archive := tarGz(t, tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644})
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	require.NoError(t, err)
	var tarData bytes.Buffer
	_, err = tarData.ReadFrom(gz)
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	var out bytes.Buffer
	for _, part := range [][]byte{tarData.Bytes()[:513], tarData.Bytes()[513:]} {
		w := gzip.NewWriter(&out)
		_, err = w.Write(part)
		require.NoError(t, err)
		require.NoError(t, w.Close())
	}
	dir, err := extract(t, "split.tgz", append(out.Bytes(), 'x'))
	require.NoError(t, err)
	body, err := os.ReadFile(filepath.Join(dir, "a.txt"))
	require.NoError(t, err)
	assert.Equal(t, "data", string(body))
	_, err = extract(t, "short.tgz", out.Bytes()[:out.Len()-1])
	require.Error(t, err)
}

// The zip reader can reserve the declared file count before reading the
// listing. A small listing does not make that count trustworthy.
func TestZip64CountRespectsListBudget(t *testing.T) {
	archive := zipListing(t, 1, 1)
	end := bytes.Index(archive, []byte("PK\x06\x06"))
	require.Positive(t, end)
	binary.LittleEndian.PutUint64(archive[end+32:], 65537)
	_, err := sitefs.NewZipReader(bytes.NewReader(archive), int64(len(archive)), 1024)
	require.ErrorIs(t, err, sitefs.ErrZipList)
}
