package sitefs

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Archives for the tests are generated, so every case states what it holds.

var archiveTime = time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)

// entry is one entry of a generated archive. typ is a tar type flag; zero
// is a regular file. mode zero means the usual 0644 or 0755.
type entry struct {
	name string
	body string
	typ  byte
	link string
	mode int64
}

func file(name, body string) entry      { return entry{name: name, body: body} }
func dir(name string) entry             { return entry{name: name, typ: tar.TypeDir} }
func symlink(name, target string) entry { return entry{name: name, typ: tar.TypeSymlink, link: target} }

func zipOf(t testing.TB, members ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, m := range members {
		h := &zip.FileHeader{Name: m.name, Method: zip.Deflate, Modified: archiveTime}
		body := m.body
		switch m.typ {
		case tar.TypeDir:
			h.Method = zip.Store
			h.SetMode(fs.ModeDir | perm(m.mode, 0o755))
		case tar.TypeSymlink:
			h.SetMode(fs.ModeSymlink | 0o777)
			body = m.link
		case tar.TypeChar:
			h.SetMode(fs.ModeDevice | fs.ModeCharDevice | 0o644)
		case tar.TypeFifo:
			h.SetMode(fs.ModeNamedPipe | 0o644)
		case 0:
			h.SetMode(perm(m.mode, 0o644))
		default:
			t.Fatalf("a zip cannot hold type %q", m.typ)
		}
		w, err := zw.CreateHeader(h)
		require.NoError(t, err)
		_, err = io.WriteString(w, body)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func tarGzOf(t testing.TB, members ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Typeflag: m.typ, Linkname: m.link, ModTime: archiveTime, Mode: m.mode}
		switch m.typ {
		case 0:
			h.Typeflag = tar.TypeReg
			h.Size = int64(len(m.body))
			if h.Mode == 0 {
				h.Mode = 0o644
			}
		case tar.TypeDir:
			if h.Mode == 0 {
				h.Mode = 0o755
			}
		case tar.TypeXGlobalHeader:
			h = &tar.Header{Typeflag: m.typ, PAXRecords: map[string]string{"comment": m.body}}
		}
		require.NoError(t, tw.WriteHeader(h))
		if h.Typeflag == tar.TypeReg {
			_, err := io.WriteString(tw, m.body)
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func perm(mode int64, fallback fs.FileMode) fs.FileMode {
	if mode == 0 {
		return fallback
	}
	return fs.FileMode(mode) & fs.ModePerm
}

type format struct {
	name  string
	build func(testing.TB, ...entry) []byte
}

var formats = []format{{"zip", zipOf}, {"tar.gz", tarGzOf}}

// archiveFile stores data in a file of its own and opens it read-only, as
// the agent hands the worker a staged upload.
func archiveFile(t testing.TB, data []byte) *os.File {
	t.Helper()
	p := filepath.Join(t.TempDir(), "upload")
	require.NoError(t, os.WriteFile(p, data, 0o600))
	f, err := os.Open(p)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// tarBlock returns a ustar header block, for archives tar.Writer refuses to
// write.
func tarBlock(name string, typeflag byte, size int) []byte {
	b := make([]byte, 512)
	copy(b[0:], name)
	copy(b[100:], "0000644\x00")
	copy(b[108:], "0000000\x00")
	copy(b[116:], "0000000\x00")
	copy(b[124:], fmt.Sprintf("%011o\x00", size))
	copy(b[136:], "00000000000\x00")
	b[156] = typeflag
	copy(b[257:], "ustar\x00")
	copy(b[263:], "00")
	copy(b[148:], "        ")
	sum := 0
	for _, c := range b {
		sum += int(c)
	}
	copy(b[148:], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

// tarData pads body to whole blocks.
func tarData(body string) []byte {
	b := []byte(body)
	if r := len(b) % 512; r != 0 {
		b = append(b, make([]byte, 512-r)...)
	}
	return b
}

func paxRecord(key, value string) string {
	rest := " " + key + "=" + value + "\n"
	for digits := 1; ; digits++ {
		n := len(rest) + digits
		if len(fmt.Sprint(n)) == digits {
			return fmt.Sprint(n) + rest
		}
	}
}

// rawTarGz gzips blocks and ends the tar.
func rawTarGz(t testing.TB, blocks ...[]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	for _, b := range blocks {
		_, err := gz.Write(b)
		require.NoError(t, err)
	}
	_, err := gz.Write(make([]byte, 1024))
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

// rawZipEntry adds an entry whose header states sizes and method as given,
// whatever the data is.
func rawZipEntry(t testing.TB, zw *zip.Writer, name string, method uint16, body []byte, declared uint64) {
	t.Helper()
	var comp bytes.Buffer
	if method == zip.Deflate {
		fw, err := flate.NewWriter(&comp, flate.BestCompression)
		require.NoError(t, err)
		_, err = fw.Write(body)
		require.NoError(t, err)
		require.NoError(t, fw.Close())
	} else {
		comp.Write(body)
	}
	w, err := zw.CreateRaw(&zip.FileHeader{
		Name: name, Method: method, CRC32: crc32.ChecksumIEEE(body),
		CompressedSize64: uint64(comp.Len()), UncompressedSize64: declared,
	})
	require.NoError(t, err)
	_, err = w.Write(comp.Bytes())
	require.NoError(t, err)
}

func rawZip(t testing.TB, add func(*zip.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add(zw)
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// overlappingZip lists the data of index.html a second time as other.html.
func overlappingZip(t testing.TB) []byte {
	t.Helper()
	data := zipOf(t, file("index.html", "<h1>home</h1>"))
	end := bytes.LastIndex(data, []byte("PK\x05\x06"))
	require.Positive(t, end)
	size := binary.LittleEndian.Uint32(data[end+12:])
	off := binary.LittleEndian.Uint32(data[end+16:])
	central := data[off : off+size]
	twin := bytes.Replace(central, []byte("index.html"), []byte("other.html"), 1)
	out := append([]byte(nil), data[:off+size]...)
	out = append(out, twin...)
	eocd := append([]byte(nil), data[end:]...)
	binary.LittleEndian.PutUint16(eocd[8:], 2)
	binary.LittleEndian.PutUint16(eocd[10:], 2)
	binary.LittleEndian.PutUint32(eocd[12:], 2*size)
	return append(out, eocd...)
}

// twinLastRecord lists the data of the last entry of the zip a second
// time, under name.
func twinLastRecord(t testing.TB, data []byte, old, name string) []byte {
	t.Helper()
	require.Len(t, name, len(old))
	end := bytes.LastIndex(data, []byte("PK\x05\x06"))
	require.Positive(t, end)
	size := binary.LittleEndian.Uint32(data[end+12:])
	off := binary.LittleEndian.Uint32(data[end+16:])
	central := data[off : off+size]
	last := bytes.LastIndex(central, []byte("PK\x01\x02"))
	require.GreaterOrEqual(t, last, 0)
	twin := bytes.Replace(central[last:], []byte(old), []byte(name), 1)
	out := append([]byte(nil), data[:off+size]...)
	out = append(out, twin...)
	eocd := append([]byte(nil), data[end:]...)
	records := binary.LittleEndian.Uint16(eocd[10:]) + 1
	binary.LittleEndian.PutUint16(eocd[8:], records)
	binary.LittleEndian.PutUint16(eocd[10:], records)
	binary.LittleEndian.PutUint32(eocd[12:], size+uint32(len(twin)))
	return append(out, eocd...)
}

// wrappedZip holds two entries that read one 1 MiB stream: each claims a
// compressed size that wraps around to zero when added to its offset.
func wrappedZip(t testing.TB) []byte {
	t.Helper()
	body := make([]byte, 1<<20)
	var comp bytes.Buffer
	fw, err := flate.NewWriter(&comp, flate.BestCompression)
	require.NoError(t, err)
	_, err = fw.Write(body)
	require.NoError(t, err)
	require.NoError(t, fw.Close())
	const placeholder = uint64(0x0123456789abcdef)
	data := rawZip(t, func(zw *zip.Writer) {
		rawZipEntry(t, zw, "index.html", zip.Store, []byte("home"), 4)
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name: "a.bin", Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(body),
			CompressedSize64: placeholder, UncompressedSize64: uint64(len(body)),
		})
		require.NoError(t, err)
		_, err = w.Write(comp.Bytes())
		require.NoError(t, err)
	})
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	off, err := zr.File[1].DataOffset()
	require.NoError(t, err)
	var from, to [8]byte
	binary.LittleEndian.PutUint64(from[:], placeholder)
	binary.LittleEndian.PutUint64(to[:], -uint64(off))
	data = bytes.ReplaceAll(data, from[:], to[:])
	return twinLastRecord(t, data, "a.bin", "b.bin")
}

// manyFiles returns index.html and n-1 more empty files.
func manyFiles(n int) []entry {
	members := []entry{file("index.html", "<h1>home</h1>")}
	for i := 1; i < n; i++ {
		members = append(members, file(fmt.Sprintf("f/%05d", i), ""))
	}
	return members
}

// The scan of a .tar.gz keeps at most two settings files, however many
// folders hold one.
func TestScanTarGzKeepsFewSettingsFiles(t *testing.T) {
	members := []entry{file("index.html", "home")}
	for i := range 3000 {
		members = append(members, file(fmt.Sprintf("d%04d/pidgin.toml", i), strings.Repeat("#", 1000)))
	}
	src, _, err := open(archiveFile(t, tarGzOf(t, members...)), Limits{}.bounded())
	require.NoError(t, err)
	tarSrc, ok := src.(*tarSource)
	require.True(t, ok)
	require.LessOrEqual(t, len(slices.Collect(maps.Keys(tarSrc.bodies))), 2, "bodies kept")
}

// Copies of pidgin.toml at the top are kept once: the second is refused as
// a duplicate, and keeping each would let a small archive fill the memory
// of the worker during the scan.
func TestScanTarGzKeepsOneTopSettingsFile(t *testing.T) {
	members := []entry{file("index.html", "home")}
	for range 200 {
		members = append(members, file("pidgin.toml", "#"+strings.Repeat(" ", 60_000)+"\n"))
	}
	data := tarGzOf(t, members...)
	src, _, err := open(archiveFile(t, data), Limits{}.bounded())
	require.NoError(t, err)
	tarSrc, ok := src.(*tarSource)
	require.True(t, ok)
	require.Len(t, slices.Collect(maps.Keys(tarSrc.bodies)), 1, "bodies kept")

	_, err = extractInto(t, t.TempDir(), archiveFile(t, data), Limits{})
	var mistake *Error
	require.ErrorAs(t, err, &mistake)
	require.Equal(t, CodeBadArchive, mistake.Code)
	require.Contains(t, mistake.Message, `"pidgin.toml" is in the archive twice`)
}

// The tar reader returns names cut out of the whole header record. What the
// scan keeps must not hold on to that record: it can be 1 MiB for a name of
// a few bytes, and costs the archive next to nothing.
func TestScanTarGzKeepsNoHeaders(t *testing.T) {
	const n = 100
	comment := paxRecord("comment", strings.Repeat("c", 1<<20-200))
	blocks := [][]byte{tarBlock("index.html", '0', 4), tarData("home")}
	for i := range n {
		recs := comment + paxRecord("path", fmt.Sprintf("f%d", i))
		typ := byte('0')
		if i%2 == 1 {
			recs, typ = comment+paxRecord("linkpath", "index.html"), '2'
		}
		blocks = append(blocks, tarBlock("PaxHeaders/x", 'x', len(recs)), tarData(recs), tarBlock(fmt.Sprintf("b%d", i), typ, 0))
	}
	archive := archiveFile(t, rawTarGz(t, blocks...))
	blocks = nil
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	src, members, err := open(archive, Limits{}.bounded())
	require.NoError(t, err)
	require.Len(t, members, n+1)
	require.Less(t, heap()-before, int64(20<<20), "bytes kept by the scan")
	runtime.KeepAlive(src)
	runtime.KeepAlive(members)
}

func TestQuote(t *testing.T) {
	assert := require.New(t)
	assert.Equal(`"index.html"`, quote("index.html"))
	assert.Equal(`"a\x00b\n"`, quote("a\x00b\n"))
	assert.Equal(`"caf\xe9"`, quote("caf\xe9"))
	long := strings.Repeat("é", 70)
	assert.Equal(`"`+strings.Repeat("é", 64)+`..."`, quote(long))
	assert.Equal(`"`+strings.Repeat("x", 64)+`"`, quote(strings.Repeat("x", 64)))
}
