package sitefs

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyOf is the key of the file name with body.
func keyOf(name, body string) string {
	h := fileHash(name)
	h.Write([]byte(body))
	return hex.EncodeToString(h.Sum(nil))
}

// gzipped packs b at the given level.
func gzipped(t *testing.T, b []byte, level int) []byte {
	t.Helper()
	var out bytes.Buffer
	w, err := gzip.NewWriterLevel(&out, level)
	require.NoError(t, err)
	_, err = w.Write(b)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return out.Bytes()
}

func sampleManifest() *Manifest {
	return &Manifest{
		Format:   1,
		ID:       rid(1),
		Created:  deployTime,
		Replaced: deployTime.Add(1),
		Config:   []byte("spa = true\n"),
		Entries: []ManifestEntry{
			{Path: "a.css", Size: 1, Key: keyOf("a.css", "a")},
			{Path: "empty", Dir: true},
			{Path: "link", Target: "a.css"},
		},
	}
}

func TestManifestRoundTrip(t *testing.T) {
	for name, config := range map[string][]byte{
		"settings":       []byte("spa = true\n"),
		"empty settings": {},
		"no settings":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			root := openHome(t, dir)
			m := sampleManifest()
			m.Config = config
			m.Incomplete = true
			file := rid(1) + ".manifest"
			// What a killed run left under the temporary name.
			require.NoError(t, os.WriteFile(filepath.Join(dir, ".tmp-"+file), []byte("half"), 0o600))

			require.NoError(t, writeManifest(root, file, m))
			got, err := readManifest(root, file, rid(1))
			require.NoError(t, err)
			assert.Equal(t, m, got)
			assert.Equal(t, []string{file}, entries(t, dir))
			info, err := os.Stat(filepath.Join(dir, file))
			require.NoError(t, err)
			assert.Equal(t, fs.FileMode(0o644), info.Mode().Perm())
		})
	}
}

// A manifest that could never be read back would keep every object for good.
func TestManifestIsNotWrittenPastItsBounds(t *testing.T) {
	t.Parallel()
	// links makes a good manifest of n links, each with the target given.
	links := func(n int, target func() string) *Manifest {
		m := sampleManifest()
		m.Entries = make([]ManifestEntry, n)
		for i := range m.Entries {
			m.Entries[i] = ManifestEntry{Path: fmt.Sprintf("d%06d", i), Target: target()}
		}
		return m
	}
	plain := strings.Repeat("a", 2000)
	noise := func() string {
		b := make([]byte, 525) // 700 characters
		_, err := rand.Read(b)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	for name, m := range map[string]*Manifest{
		"unpacked": links(40_000, func() string { return plain }),
		"packed":   links(40_000, noise),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			err := writeManifest(openHome(t, dir), "x.manifest", m)
			require.ErrorContains(t, err, "too large")
			assert.Empty(t, entries(t, dir))
		})
	}
}

// What reading would call damaged is not written either.
func TestManifestIsNotWrittenDamaged(t *testing.T) {
	for name, change := range map[string]func(*Manifest){
		"a key that is not one": func(m *Manifest) { m.Entries[0].Key = "ABC" },
		"a format of another":   func(m *Manifest) { m.Format = 2 },
		"unsorted paths":        func(m *Manifest) { m.Entries[0].Path = "z.css" },
		"50,001 entries": func(m *Manifest) {
			m.Entries = make([]ManifestEntry, MaxEntries+1)
			for i := range m.Entries {
				m.Entries[i] = ManifestEntry{Path: fmt.Sprintf("d%06d", i), Dir: true}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			m := sampleManifest()
			change(m)
			require.Error(t, writeManifest(openHome(t, dir), "x.manifest", m))
			assert.Empty(t, entries(t, dir))
		})
	}
}

func TestReadManifestMissing(t *testing.T) {
	_, err := readManifest(openHome(t, t.TempDir()), rid(1)+".manifest", rid(1))
	require.ErrorIs(t, err, fs.ErrNotExist)
	assert.NotErrorIs(t, err, errManifestDamaged)
}

func TestManifestRefusesDamage(t *testing.T) {
	encode := func(t *testing.T, m *Manifest) []byte {
		t.Helper()
		b, err := json.Marshal(m)
		require.NoError(t, err)
		return b
	}
	changed := func(change func(*Manifest)) func(*testing.T) []byte {
		return func(t *testing.T) []byte {
			m := sampleManifest()
			change(m)
			return gzipped(t, encode(t, m), gzip.DefaultCompression)
		}
	}
	// padded is a good manifest followed by n spaces: only its size is wrong.
	padded := func(n, level int) func(*testing.T) []byte {
		return func(t *testing.T) []byte {
			return gzipped(t, append(encode(t, sampleManifest()), strings.Repeat(" ", n)...), level)
		}
	}
	tests := map[string]func(*testing.T) []byte{
		"not gzip": func(t *testing.T) []byte { return encode(t, sampleManifest()) },
		"truncated gzip": func(t *testing.T) []byte {
			b := changed(func(*Manifest) {})(t)
			return b[:len(b)-4]
		},
		"not JSON":          func(t *testing.T) []byte { return gzipped(t, []byte("{"), gzip.BestSpeed) },
		"format 2":          changed(func(m *Manifest) { m.Format = 2 }),
		"other id":          changed(func(m *Manifest) { m.ID = rid(2) }),
		"parent path":       changed(func(m *Manifest) { m.Entries[0].Path = "../x" }),
		"empty path":        changed(func(m *Manifest) { m.Entries[0].Path = "" }),
		"unclean path":      changed(func(m *Manifest) { m.Entries[0].Path = "./a.css" }),
		"duplicate path":    changed(func(m *Manifest) { m.Entries[1].Path = "a.css" }),
		"unsorted paths":    changed(func(m *Manifest) { m.Entries[0].Path = "z.css" }),
		"short key":         changed(func(m *Manifest) { m.Entries[0].Key = "ABC" }),
		"upper-case key":    changed(func(m *Manifest) { m.Entries[0].Key = strings.ToUpper(m.Entries[0].Key) }),
		"key not hex":       changed(func(m *Manifest) { m.Entries[0].Key = strings.Repeat("g", 64) }),
		"key leaves folder": changed(func(m *Manifest) { m.Entries[0].Key = "../" + m.Entries[0].Key[3:] }),
		"file without key":  changed(func(m *Manifest) { m.Entries[0].Key = "" }),
		"folder with key":   changed(func(m *Manifest) { m.Entries[1].Key = m.Entries[0].Key }),
		"folder and link":   changed(func(m *Manifest) { m.Entries[1].Target = "a.css" }),
		"negative size":     changed(func(m *Manifest) { m.Entries[0].Size = -1 }),
		"absolute target":   changed(func(m *Manifest) { m.Entries[2].Target = "/etc/passwd" }),
		"escaping target":   changed(func(m *Manifest) { m.Entries[2].Target = "../x" }),
		"large settings":    changed(func(m *Manifest) { m.Config = make([]byte, maxSettingsBytes+1) }),
		"50,001 entries": changed(func(m *Manifest) {
			m.Entries = make([]ManifestEntry, MaxEntries+1)
			for i := range m.Entries {
				m.Entries[i] = ManifestEntry{Path: fmt.Sprintf("d%06d", i), Dir: true}
			}
		}),
		"packed over the bound":   padded(maxManifestPacked, gzip.NoCompression),
		"unpacked over the bound": padded(maxManifestBytes, gzip.BestSpeed),
	}
	file := rid(1) + ".manifest"
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, file), content(t), 0o644))
			_, err := readManifest(openHome(t, dir), file, rid(1))
			require.ErrorIs(t, err, errManifestDamaged)
		})
	}
	for name, put := range map[string]func(p string) error{
		"a folder": func(p string) error { return os.Mkdir(p, 0o755) },
		"a link":   func(p string) error { return os.Symlink("other", p) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, put(filepath.Join(dir, file)))
			_, err := readManifest(openHome(t, dir), file, rid(1))
			require.ErrorIs(t, err, errManifestDamaged)
		})
	}
}

func TestManifestHoldsAsManyEntriesAsAVersion(t *testing.T) {
	root := openHome(t, t.TempDir())
	m := sampleManifest()
	m.Entries = make([]ManifestEntry, MaxEntries)
	for i := range m.Entries {
		m.Entries[i] = ManifestEntry{Path: fmt.Sprintf("d%06d", i), Dir: true}
	}
	require.NoError(t, writeManifest(root, "x.manifest", m))
	got, err := readManifest(root, "x.manifest", rid(1))
	require.NoError(t, err)
	assert.Len(t, got.Entries, MaxEntries)
}

// scanFolder scans the folder dir.
func scanFolder(t *testing.T, dir string, known map[string]string) (*Manifest, error) {
	t.Helper()
	return scanManifest(openHome(t, dir), known)
}

func TestScanManifest(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "a", "empty"), 0o755))
	for name, body := range map[string]string{"index.html": "hi", "a/x.js": "js", "a.css": "css", ".env": ""} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644))
	}
	require.NoError(t, os.Symlink("../a.css", filepath.Join(dir, "a", "link")))

	m, err := scanFolder(t, dir, nil)
	require.NoError(t, err)
	assert.Equal(t, &Manifest{Format: 1, Entries: []ManifestEntry{
		{Path: ".env", Key: keyOf(".env", "")},
		{Path: "a", Dir: true},
		{Path: "a.css", Size: 3, Key: keyOf("a.css", "css")},
		{Path: "a/empty", Dir: true},
		{Path: "a/link", Target: "../a.css"},
		{Path: "a/x.js", Size: 2, Key: keyOf("a/x.js", "js")},
		{Path: "index.html", Size: 2, Key: keyOf("index.html", "hi")},
	}}, m)
}

// What a manifest cannot hold must not make the whole of it unreadable.
func TestScanManifestMarksWhatItLeavesOut(t *testing.T) {
	for name, put := range map[string]func(dir string) error{
		"absolute link":           func(d string) error { return os.Symlink("/etc/passwd", filepath.Join(d, "x")) },
		"escaping link":           func(d string) error { return os.Symlink("../x", filepath.Join(d, "x")) },
		"backslash in the name":   func(d string) error { return os.WriteFile(filepath.Join(d, `a\b`), nil, 0o644) },
		"control character":       func(d string) error { return os.Mkdir(filepath.Join(d, "a\nb"), 0o755) },
		"neither file nor folder": func(d string) error { return syscall.Mkfifo(filepath.Join(d, "pipe"), 0o644) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "index.html"), []byte("hi"), 0o644))
			require.NoError(t, put(dir))
			m, err := scanFolder(t, dir, nil)
			require.NoError(t, err)
			assert.True(t, m.Incomplete)
			assert.Equal(t, []ManifestEntry{{Path: "index.html", Size: 2, Key: keyOf("index.html", "hi")}}, m.Entries)
		})
	}
}

func TestScanManifestUsesKnownKeys(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a file of mode 0000")
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.css"), []byte("css"), 0o000))
	known := keyOf("a.css", "something else")

	m, err := scanFolder(t, dir, map[string]string{"a.css": known})
	require.NoError(t, err)
	assert.Equal(t, []ManifestEntry{{Path: "a.css", Size: 3, Key: known}}, m.Entries)

	// Without the key the file must be read, and leaving it out would lose it.
	_, err = scanFolder(t, dir, nil)
	require.ErrorIs(t, err, fs.ErrPermission)
	// Deploying again would not help, so it is not the customer's mistake.
	requireFailure(t, err)
}

// Only a file that did change asks for another deploy.
func TestFileKeyOfAChangedFile(t *testing.T) {
	for name, change := range map[string]func(p string) error{
		"longer": func(p string) error { return os.WriteFile(p, []byte("longer"), 0o644) },
		"replaced": func(p string) error {
			if err := os.WriteFile(p+".new", []byte("css"), 0o644); err != nil {
				return err
			}
			return os.Rename(p+".new", p)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "a.css")
			require.NoError(t, os.WriteFile(p, []byte("css"), 0o644))
			info, err := os.Lstat(p)
			require.NoError(t, err)
			require.NoError(t, change(p))
			_, err = fileKey(openHome(t, dir), "a.css", info)
			requireCode(t, err, CodeChecksumMismatch)
		})
	}
}

// The tenant can fill a version by hand, with more than any archive holds.
func TestScanManifestRefusesOversizedFolder(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "sparse"))
	require.NoError(t, err)
	require.NoError(t, f.Truncate(int64(MaxExtractedBytes)+1))
	require.NoError(t, f.Close())
	_, err = scanFolder(t, dir, map[string]string{"sparse": keyOf("sparse", "")})
	requireCode(t, err, CodeLimitExceeded)
}
