package sitefs

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// Inventory holds fixed-width SHA-256(path || NUL || contents) records.
// The names themselves never cross the worker boundary. A match is a hint:
// the worker verifies the selected bytes again as it builds the new tree.
type Inventory struct {
	Base     string `json:"base"`
	Hashes   []byte `json:"hashes"`
	Complete bool   `json:"complete"`
	hasIndex bool
}

func fileHash(name string) hash.Hash {
	h := sha256.New()
	h.Write([]byte(name + "\x00"))
	return h
}

func inventory(home *os.Root, domain string) (*Inventory, error) {
	s, err := openSite(home, domain)
	if err != nil {
		return nil, err
	}
	defer s.close()
	return s.inventory()
}

func (s *site) inventory() (*Inventory, error) {
	inv := &Inventory{Base: s.links().Current}
	if inv.Base == "" {
		return inv, nil
	}
	v, err := openFolder(s.releases, inv.Base, inv.Base)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return nil, baseChanged()
	}
	defer v.Close() //nolint:errcheck // read-only
	inv.Complete = true
	t := tally{inventory: inv}
	if err = t.walk(v, ""); err != nil {
		return nil, err
	}
	// Only a complete, directly publishable build may skip a deploy.
	// In particular, never infer equality from a truncated directory scan.
	if t.full() || !inv.hasIndex || !inv.Complete {
		inv.Complete = false
		return inv, nil
	}
	raw, err := s.settings(inv.Base)
	if err != nil {
		return nil, err
	}
	if raw != nil {
		cfg, parseErr := siteconfig.Parse(raw)
		if parseErr != nil || cfg.Publish != "" || len(cfg.Exclude) > 0 {
			inv.Complete = false
			return inv, nil
		}
		h := fileHash("pidgin.toml")
		h.Write(raw)
		inv.Hashes = h.Sum(inv.Hashes)
	}
	return inv, nil
}

func (inv *Inventory) add(v *os.Root, name string, size int64) error {
	if settingsCandidate(name) || len(name) > maxPathBytes || leftOut(name) || name == "_redirects" || name == "_headers" {
		inv.Complete = false
		return nil
	}
	if name == "index.html" {
		inv.hasIndex = true
	}
	f, err := referenceFile(v, name, size)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read-only
	h := fileHash(name)
	if n, err := io.Copy(h, io.LimitReader(f, size+1)); err != nil || n != size {
		return baseChanged()
	}
	inv.Hashes = h.Sum(inv.Hashes)
	return nil
}

func baseChanged() error {
	return refuse(CodeChecksumMismatch, "The live files changed. Refresh the build inventory and deploy again.")
}

// The root is a specific live release. Reject devices, links and a swap
// between inspection and open. A FIFO introduced during open must not hang.
func referenceFile(root *os.Root, name string, size int64) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return nil, baseChanged()
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, baseChanged()
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != size {
		_ = f.Close() // read-only
		return nil, baseChanged()
	}
	return f, nil
}

func isIncremental(f *os.File) bool {
	var magic [4]byte
	if f == nil {
		return false
	}
	_, err := f.ReadAt(magic[:], 0)
	return err == nil && string(magic[:]) == "PHD1"
}

var cloneRange = tryCloneRange

type referenceReader struct {
	io.Reader
	file    *os.File
	limited *io.LimitedReader
	size    int64
	hash    hash.Hash // of what was read
	sum     []byte    // what it has to be
}

// verified reports whether all of the file was read and is what the upload
// names.
func (r *referenceReader) verified() bool {
	return r.limited.N == 1 && bytes.Equal(r.sum, r.hash.Sum(nil))
}

// A successful clone still needs a digest check. Hash the destination,
// never a second read of a source that might have changed meanwhile.
func (r *referenceReader) clone(dst *os.File) bool {
	if !cloneRange(dst, r.file, r.size) {
		return false
	}
	r.limited.R = io.NewSectionReader(dst, 0, r.size+1)
	return true
}

type incrementalSource struct {
	*zipSource
	root    *os.Root
	members []member
	refs    map[int][]byte
}

// PHD1 is deliberately outside the ZIP. A legacy extractor must reject
// the whole upload rather than publish an empty file for every reference.
func openIncremental(home *os.Root, domain string, archive *os.File, lim Limits, keeps bool) (*incrementalSource, error) {
	var header [40]byte
	if _, err := archive.ReadAt(header[:], 0); err != nil {
		return nil, damagedZip()
	}
	base := string(header[4:])
	if !ValidReleaseID(base) {
		return nil, damagedZip()
	}
	s, err := openSiteOf(home, domain, keeps)
	if err != nil {
		return nil, err
	}
	defer s.close()
	if s.links().Current != base {
		return nil, baseChanged()
	}
	stat, err := archive.Stat()
	if err != nil {
		return nil, err
	}
	size := stat.Size() - int64(len(header))
	src, members, err := scanZip(io.NewSectionReader(archive, int64(len(header)), size), size, lim)
	if err != nil {
		return nil, err
	}
	z := &incrementalSource{zipSource: src, members: members, refs: make(map[int][]byte)}
	for i, f := range z.zr.File {
		m := &members[i]
		if m.kind != kindFile || m.path != f.Name {
			return nil, damagedZip()
		}
		if f.Comment == "" {
			continue
		}
		digest, raw, ok := strings.Cut(f.Comment, ":")
		sum, decodeErr := hex.DecodeString(digest)
		n, sizeErr := strconv.ParseUint(raw, 10, 64)
		if !ok || decodeErr != nil || len(sum) != sha256.Size || sizeErr != nil || n > lim.ExtractedBytes ||
			f.Method != zip.Store || m.size != 0 || f.CompressedSize64 != 0 || settingsCandidate(m.path) {
			return nil, damagedAt(m.path)
		}
		m.size = n
		z.refs[i] = sum
	}
	z.root, err = openFolder(s.releases, base, base)
	if err != nil {
		return nil, err
	}
	if z.root == nil {
		return nil, baseChanged()
	}
	return z, nil
}

// links reports whether member i, published as rel, should become a link. Only a
// file at the same path is one: a key belongs to a path.
func (z *incrementalSource) links(i int, rel string) bool {
	if z.refs[i] == nil || z.members[i].path != rel {
		return false
	}
	info, err := z.root.Lstat(rel)
	return err == nil && linkable(info)
}

func (z *incrementalSource) each(want func(int) bool, fn func(int, io.Reader) error) error {
	for i, m := range z.members {
		sum, reuse := z.refs[i]
		if !reuse || !want(i) {
			continue
		}
		if err := z.reuse(i, m, sum, fn); err != nil {
			return err
		}
	}
	return z.zipSource.each(func(i int) bool { return z.refs[i] == nil && want(i) }, fn)
}

func (z *incrementalSource) reuse(i int, m member, sum []byte, fn func(int, io.Reader) error) error {
	size := int64(m.size) // #nosec G115 -- every reference is bounded by MaxExtractedBytes
	f, err := referenceFile(z.root, m.path, size)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read-only
	h := fileHash(m.path)
	r := &io.LimitedReader{R: f, N: size + 1}
	body := &referenceReader{Reader: io.TeeReader(r, h), file: f, limited: r, size: size, hash: h, sum: sum}
	if err = fn(i, body); err != nil {
		return err
	}
	if !body.verified() {
		return baseChanged()
	}
	return nil
}
