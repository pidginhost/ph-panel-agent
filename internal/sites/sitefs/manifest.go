package sitefs

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ManifestEntry is one file, folder or link of a version.
type ManifestEntry struct {
	Path   string `json:"p"`
	Dir    bool   `json:"d,omitempty"`
	Size   int64  `json:"s,omitempty"`
	Key    string `json:"k,omitempty"` // regular files
	Target string `json:"t,omitempty"` // symlinks
}

// Manifest lists what a version holds, so it can be built again from the
// files of the live version and the objects.
type Manifest struct {
	Format     int       `json:"format"` // 1
	ID         string    `json:"id"`
	Created    time.Time `json:"created"`  // when it was published
	Replaced   time.Time `json:"replaced"` // when it stopped being live; zero for a live one
	Incomplete bool      `json:"incomplete,omitempty"`
	// Config is pidgin.toml, nil when the version has none. An empty file
	// is not nil, so the tag has no omitempty.
	Config  []byte          `json:"config"`
	Entries []ManifestEntry `json:"entries"` // sorted by Path
}

const manifestFormat = 1

// A manifest lies in the home, where the tenant can put anything, so both
// its sizes are bounded before it is believed.
const (
	maxManifestPacked = 16 << 20
	maxManifestBytes  = 64 << 20
)

var errManifestDamaged = errors.New("damaged revision manifest")

// readManifest reads the manifest name of version id. The error is either
// fs.ErrNotExist or errManifestDamaged. A file that cannot be read counts
// as damaged: what it names is unknown all the same.
func readManifest(dir *os.Root, name, id string) (*Manifest, error) {
	m, err := decodeManifest(dir, name)
	if err == nil {
		err = m.check(id)
	}
	switch {
	case err == nil:
		return m, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("read manifest %s: %w", name, err)
	}
	return nil, fmt.Errorf("read manifest %s: %w: %w", name, errManifestDamaged, err)
}

// boundedEntries stops decoding at the first entry too many. A small file
// can hold millions of them, far more memory than its size suggests.
type boundedEntries []ManifestEntry

func (b *boundedEntries) UnmarshalJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start == nil { // null
		return err
	}
	if start != json.Delim('[') {
		return errors.New("entries are not a list")
	}
	*b = boundedEntries{}
	for d.More() {
		if len(*b) == MaxEntries {
			return errors.New("too many entries")
		}
		var e ManifestEntry
		if err := d.Decode(&e); err != nil {
			return err
		}
		*b = append(*b, e)
	}
	return nil
}

func decodeManifest(dir *os.Root, name string) (*Manifest, error) {
	info, err := dir.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a file")
	}
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxManifestPacked {
		return nil, errors.New("not a file of a manifest's size")
	}
	z, err := gzip.NewReader(io.LimitReader(f, maxManifestPacked+1))
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(z, maxManifestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxManifestBytes {
		return nil, errors.New("too large once unpacked")
	}
	// The outer Entries hides the one of Manifest.
	var m struct {
		Manifest
		Entries boundedEntries `json:"entries"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	m.Manifest.Entries = m.Entries
	return &m.Manifest, nil
}

// check refuses what no run of ours writes. Whoever builds a version from a
// manifest relies on it: paths stay inside the version and keys inside the
// object folder.
func (m *Manifest) check(id string) error {
	switch {
	case m.Format != manifestFormat:
		return fmt.Errorf("format %d", m.Format)
	case m.ID != id:
		return fmt.Errorf("it is of version %s", quote(m.ID))
	case len(m.Config) > maxSettingsBytes:
		return errors.New("the settings are too large")
	case len(m.Entries) > MaxEntries:
		return errors.New("too many entries")
	}
	last := ""
	for _, e := range m.Entries {
		if clean, err := cleanPath(e.Path); err != nil || clean != e.Path || e.Path == "" {
			return fmt.Errorf("path %s", quote(e.Path))
		}
		// Strictly rising, so no path is listed twice.
		if e.Path <= last {
			return fmt.Errorf("path %s is out of order", quote(e.Path))
		}
		last = e.Path
		if err := e.check(); err != nil {
			return fmt.Errorf("entry %s: %w", quote(e.Path), err)
		}
	}
	return nil
}

func (e ManifestEntry) check() error {
	switch {
	case e.Size < 0:
		return errors.New("negative size")
	case e.Dir && (e.Key != "" || e.Target != ""):
		return errors.New("a folder with contents")
	case e.Target != "" && e.Key != "":
		return errors.New("a link with a key")
	case e.Target != "":
		return checkTarget(e.Path, e.Path, e.Target)
	case !e.Dir && !validKey(e.Key):
		return errors.New("not a key")
	}
	return nil
}

// writeManifest stores m as name, whole or not at all. One that reading
// would call damaged, or past the bounds, is refused: it would keep every
// object.
func writeManifest(dir *os.Root, name string, m *Manifest) error {
	if err := m.check(m.ID); err != nil {
		return fmt.Errorf("check manifest %s: %w", name, err)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("encode manifest %s: %w", name, err)
	}
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, err = z.Write(raw)
	if err := errors.Join(err, z.Close()); err != nil {
		return fmt.Errorf("pack manifest %s: %w", name, err)
	}
	if len(raw) > maxManifestBytes || packed.Len() > maxManifestPacked {
		return fmt.Errorf("manifest %s would be too large", name)
	}
	tmp := tmpPrefix + name
	// What a killed run left behind.
	if err := dir.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove temporary manifest %s: %w", name, err)
	}
	if err := writeSynced(dir, tmp, packed.Bytes()); err != nil {
		return errors.Join(fmt.Errorf("write manifest %s: %w", name, err), dir.RemoveAll(tmp))
	}
	if err := rename(dir, tmp, name); err != nil {
		return errors.Join(fmt.Errorf("move manifest %s into place: %w", name, err), dir.RemoveAll(tmp))
	}
	// Files are moved or removed on the strength of a manifest, so its name
	// must survive a crash too.
	if err := syncDirectory(dir, "."); err != nil {
		return fmt.Errorf("sync folder of manifest %s: %w", name, err)
	}
	return nil
}

// writeBody writes a small file of ours. Tests replace it to run out of space.
var writeBody = (*os.File).Write

func writeSynced(dir *os.Root, name string, body []byte) error {
	f, err := createFile(dir, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = writeBody(f, body)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if err == nil {
		err = flush(f)
	}
	return errors.Join(err, closeFile(f))
}

// scanManifest lists the version in folder v; the caller fills in all but
// the format and the entries. known maps a path to its key and saves
// reading that file. What a manifest cannot hold, such as a pipe or a link
// out of the version, is left out and marks it incomplete. A file that
// cannot be read is an error, as leaving it out would lose it.
func scanManifest(v *os.Root, known map[string]string) (*Manifest, error) {
	m := &Manifest{Format: manifestFormat}
	dirs := []string{""}
	left := MaxEntries
	remaining := MaxExtractedBytes
	for i := 0; i < len(dirs); i++ {
		parent := dirs[i]
		name := parent
		if name == "" {
			name = "."
		}
		err := visitFolder(v, name, left, func(d fs.DirEntry) error {
			left--
			p := join(parent, d.Name())
			if clean, err := cleanPath(p); err != nil || clean != p {
				m.Incomplete = true
				return nil //nolint:nilerr // the mark says it is left out
			}
			info, err := d.Info()
			if err != nil {
				return fmt.Errorf("inspect %s: %w", p, err)
			}
			e := ManifestEntry{Path: p}
			switch {
			case info.IsDir():
				e.Dir = true
				dirs = append(dirs, p)
			case info.Mode()&fs.ModeSymlink != 0:
				if e.Target, err = v.Readlink(p); err != nil {
					return fmt.Errorf("read link %s: %w", p, err)
				}
				if checkTarget(p, p, e.Target) != nil {
					m.Incomplete = true
					return nil //nolint:nilerr // the mark says it is left out
				}
			case info.Mode().IsRegular():
				// Bounds the reading too: a sparse file can claim any size.
				if !fitsBytes(info.Size(), remaining) {
					return tooLarge(Limits{ExtractedBytes: MaxExtractedBytes})
				}
				remaining -= uint64(info.Size()) // #nosec G115 -- size validated above
				e.Size = info.Size()
				if e.Key = known[p]; e.Key == "" {
					if e.Key, err = fileKey(v, p, info); err != nil {
						return err
					}
				}
			default:
				m.Incomplete = true
				return nil
			}
			m.Entries = append(m.Entries, e)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(m.Entries, func(a, b ManifestEntry) int { return strings.Compare(a.Path, b.Path) })
	return m, nil
}

// fileKey reads file name of v, which info describes, and returns its key.
// Only a file that is no longer that one counts as changed. Any other
// failure would come again on the next deploy, so it keeps its cause.
func fileKey(v *os.Root, name string, info fs.FileInfo) (string, error) {
	return keyAs(v, name, name, info)
}

// keyAs is fileKey of a file that belongs at path p of a version, whatever
// its name in v.
func keyAs(v *os.Root, name, p string, info fs.FileInfo) (string, error) {
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	f, err := v.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	opened, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	if !os.SameFile(info, opened) || opened.Size() != info.Size() {
		return "", baseChanged()
	}
	h := fileHash(p)
	n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", name, err)
	}
	if n != info.Size() {
		return "", baseChanged()
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
