package sitefs

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The archive is hostile: every name, type, size and link it holds is
// checked before anything is written, and what it claims is never trusted
// for what is written.

const (
	// maxNameBytes is NAME_MAX, the longest name of one file or folder.
	maxNameBytes = 255
	// maxPathBytes keeps every path of a version, with the home, the site
	// folder and the release id in front, well below PATH_MAX.
	maxPathBytes = 1024
	// maxRawPath is the longest name looked at: one may hold "./" and
	// doubled slashes that cleaning removes, and a tar can hold names of
	// 1 MiB.
	maxRawPath = 4096
	// maxDepth is how many names, folders included, one path may have. A
	// path of 1,024 bytes holds 500, and every file reached through them
	// costs a lookup of each.
	maxDepth = 64
	// maxLinkTarget is the longest target a link can have: PATH_MAX less the
	// NUL that ends it.
	maxLinkTarget = 4095
	// maxLinkBytes bounds the targets of all links together: they are kept
	// until the files are written, and at the most entries of the longest
	// target they would take 200 MiB. A site's links are far shorter.
	maxLinkBytes = 4 << 20
	// maxSettingsBytes is the size limit of pidgin.toml; one byte more is
	// read so the parser can tell the customer.
	maxSettingsBytes = 64 << 10
	// zipListBudget bounds what the zip reader loads for its list of files.
	// It keeps every name and allocates a record per entry, so a list of
	// tiny entries filling the archive could take gigabytes before the entry
	// limit could be checked. 16 MiB leaves room for 50,000 entries whose
	// paths average about 280 bytes.
	zipListBudget = 16 << 20
	// zipEndSearch is what the zip reader reads at the end of the archive
	// to find its list, on top of the list itself.
	zipEndSearch = 128 << 10
	// tarEntryOverhead is what one tar entry may add to the stream besides
	// its data: its header, a long name or PAX records, and padding. All
	// entries share what that allows: the tar reader parses headers of up to
	// 1 MiB, any number of them for one entry.
	tarEntryOverhead = 4 << 10
	// tarTrailer is what may follow the end of a tar: blocking and the
	// gzip trailer of concatenated streams.
	tarTrailer = 1 << 20
)

// kind is what an entry of the archive is.
type kind uint8

const (
	// kindOther holds nothing to extract, such as git's global header.
	kindOther kind = iota
	kindFile
	kindDir
	kindLink
)

// member is one entry of the archive with its name checked.
type member struct {
	// path is the cleaned name, with / between names; "" is the top of
	// the archive itself.
	path string
	kind kind
	// size is what the header claims, for files.
	size uint64
	// target is where a link points, as written.
	target string
}

// source is an archive open for the second pass.
type source interface {
	// settings returns the body of member i, at most maxSettingsBytes+1
	// bytes of it. Only a pidgin.toml at the top or one folder below is
	// available.
	settings(i int) ([]byte, error)
	// each calls fn, in archive order, with the body of every file want
	// accepts. An error of fn is returned as it is.
	each(want func(i int) bool, fn func(i int, body io.Reader) error) error
}

var (
	// ErrZipList reports a zip whose list of files is over its budget.
	ErrZipList    = errors.New("zip list of files over its budget")
	errTarHeaders = errors.New("tar stream over its limit for headers")
)

// open recognises the archive by its content and lists its members.
func open(archive *os.File, lim Limits) (source, []member, error) {
	info, err := archive.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("stat archive: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("archive is not a regular file")
	}
	magic := make([]byte, 4)
	if _, err := archive.ReadAt(magic, 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("read archive: %w", err)
	}
	switch {
	case bytes.Equal(magic, []byte("PK\x03\x04")), bytes.Equal(magic, []byte("PK\x05\x06")):
		return scanZip(archive, info.Size(), lim)
	case magic[0] == 0x1f && magic[1] == 0x8b:
		return scanTarGz(archive, lim)
	}
	return nil, nil, refuse(CodeBadArchive, "The archive is neither a .zip nor a .tar.gz file.")
}

// cleanPath checks a name of the archive and returns it with / between
// names, without empty or "." names.
func cleanPath(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", refuse(CodeBadArchive, "The name %s is not valid UTF-8; rename the file.", quote(raw))
	}
	if len(raw) > maxRawPath {
		return "", tooLongPath(raw)
	}
	if strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", refuse(CodeBadArchive, "The name %s holds a control character; rename the file.", quote(raw))
	}
	// Archives made on Windows may separate names with backslashes.
	s := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasPrefix(s, "/") || len(s) >= 2 && s[1] == ':' && isASCIILetter(s[0]) && (len(s) == 2 || s[2] == '/') {
		return "", refuse(CodeBadArchive, "%s is an absolute path; archive the site with paths relative to its folder.", quote(raw))
	}
	parts := strings.Split(s, "/")
	kept := parts[:0]
	for _, p := range parts {
		switch {
		case p == "" || p == ".":
			continue
		case p == "..":
			return "", refuse(CodeBadArchive, "%s leads out of its folder with \"..\"; archive the site with plain relative paths.", quote(raw))
		case len(p) > maxNameBytes:
			return "", refuse(CodeBadArchive, "%s has a name longer than 255 bytes.", quote(raw))
		}
		kept = append(kept, p)
	}
	out := strings.Join(kept, "/")
	if len(out) > maxPathBytes {
		return "", tooLongPath(raw)
	}
	if len(kept) > maxDepth {
		return "", refuse(CodeLimitExceeded, "%s lies too deep: a path may not have more than %d names, folders included.", quote(raw), maxDepth)
	}
	return out, nil
}

func tooLongPath(raw string) error {
	return refuse(CodeBadArchive, "%s is longer than 1,024 bytes.", quote(raw))
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// named checks the name of an entry of the given kind.
func named(raw string, k kind) (member, error) {
	p, err := cleanPath(raw)
	if err != nil {
		return member{}, err
	}
	if p == "" && k != kindDir {
		return member{}, refuse(CodeBadArchive, "An entry of the archive has no name (%s).", quote(raw))
	}
	return member{path: p, kind: k}, nil
}

// settingsCandidate reports whether p may turn out to be the settings file:
// at the top, or in a top folder that is removed.
func settingsCandidate(p string) bool {
	dir, name, ok := strings.Cut(p, "/")
	return p == "pidgin.toml" || ok && dir != "" && name == "pidgin.toml"
}

func damagedZip() error {
	return refuse(CodeBadArchive, "The .zip archive is damaged or incomplete; create it again.")
}

func damagedTar() error {
	return refuse(CodeBadArchive, "The .tar.gz archive is damaged or incomplete; create it again.")
}

func damagedAt(p string) error {
	return refuse(CodeBadArchive, "The archive is damaged at %s; create it again.", quote(p))
}

func tooManyEntries(lim Limits) error {
	return refuse(CodeLimitExceeded, "The archive holds more than %s entries, folders included, the most a site may have.", formatCount(uint64(lim.Entries))) // #nosec G115 -- bounded() keeps Entries in [1, MaxEntries]
}

// linkBudget counts the targets of an archive's links.
type linkBudget int

func (b *linkBudget) add(target string) error {
	*b += linkBudget(len(target))
	if *b > maxLinkBytes {
		return refuse(CodeLimitExceeded, "The targets of the archive's links take more than %s; use fewer links or shorter targets.", formatBytes(maxLinkBytes))
	}
	return nil
}

// budgetReaderAt fails reads past a budget while it is on.
type budgetReaderAt struct {
	r          io.ReaderAt
	left       int64
	maxRecords uint64
	on         bool
}

func (b *budgetReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if b.on {
		if int64(len(p)) > b.left {
			return 0, ErrZipList
		}
		b.left -= int64(len(p))
	}
	n, err := b.r.ReadAt(p, off)
	// archive/zip reads the fixed ZIP64 end record before allocating its
	// file slice. Check that very read, since a tenant can modify the file
	// between a separate preflight and zip.NewReader. The ordinary 16-bit
	// count is already small.
	const zip64EndLen = 56
	if b.on && n == zip64EndLen && string(p[:4]) == "PK\x06\x06" &&
		binary.LittleEndian.Uint64(p[32:40]) > b.maxRecords {
		return 0, ErrZipList
	}
	return n, err
}

// NewZipReader is zip.NewReader for a hostile archive: it fails with
// ErrZipList when the list of files takes more than listBudget bytes, which
// the reader would load whole, at several times that size.
func NewZipReader(archive io.ReaderAt, size, listBudget int64) (*zip.Reader, error) {
	// Each central directory record takes at least 46 bytes.
	const recordBytes = 46
	if listBudget < 0 || listBudget > math.MaxInt64-zipEndSearch {
		return nil, ErrZipList
	}
	budget := &budgetReaderAt{r: archive, left: listBudget + zipEndSearch,
		maxRecords: uint64(listBudget) / recordBytes, on: true}
	zr, err := zip.NewReader(budget, size)
	budget.on = false
	return zr, err
}

type zipSource struct{ zr *zip.Reader }

func scanZip(archive io.ReaderAt, size int64, lim Limits) (*zipSource, []member, error) {
	zr, err := NewZipReader(archive, size, zipListBudget)
	switch {
	case errors.Is(err, ErrZipList):
		return nil, nil, refuse(CodeLimitExceeded, "The list of files in the .zip archive is larger than %s; archive fewer files or use shorter names.", formatBytes(zipListBudget))
	case err != nil && !errors.Is(err, zip.ErrInsecurePath):
		// Names are checked below, with a message that names them.
		return nil, nil, damagedZip()
	}
	if len(zr.File) > lim.Entries {
		return nil, nil, tooManyEntries(lim)
	}
	members := make([]member, len(zr.File))
	type span struct {
		start, end uint64
		path       string
	}
	var spans []span
	var links linkBudget
	for i, f := range zr.File {
		m, err := zipMember(f)
		if err != nil {
			return nil, nil, err
		}
		if m.kind != kindDir {
			// Names, sizes and methods come from the list of files; the
			// local header of an entry only says where its data starts. Two
			// entries reading the same data would let a small archive
			// unpack to far more than it holds, so they are refused. A size
			// that reaches past the end of the archive is refused first, so
			// the end of the data cannot wrap around.
			off, err := f.DataOffset()
			if err != nil || off < 0 || off > size {
				return nil, nil, damagedAt(m.path)
			}
			if rest := uint64(size - off); f.CompressedSize64 > rest { // #nosec G115 -- 0 <= off <= size
				return nil, nil, damagedAt(m.path)
			}
			spans = append(spans, span{uint64(off), uint64(off) + f.CompressedSize64, m.path})
		}
		if m.kind == kindLink {
			if m.target, err = readLinkTarget(f, m.path); err != nil {
				return nil, nil, err
			}
			if err := links.add(m.target); err != nil {
				return nil, nil, err
			}
		}
		members[i] = m
	}
	slices.SortFunc(spans, func(a, b span) int { return compareUint(a.start, b.start) })
	for i := 1; i < len(spans); i++ {
		// Every entry has a local header of at least 30 bytes before its
		// data. Ends are within the archive, so the sum cannot wrap.
		if spans[i].start < spans[i-1].end+30 {
			return nil, nil, refuse(CodeBadArchive, "The .zip archive is damaged: %s and %s share their data.", quote(spans[i-1].path), quote(spans[i].path))
		}
	}
	return &zipSource{zr: zr}, members, nil
}

func compareUint(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func zipMember(f *zip.File) (member, error) {
	mode := f.Mode()
	var k kind
	switch {
	case mode&fs.ModeSymlink != 0:
		k = kindLink
	case mode&(fs.ModeDevice|fs.ModeCharDevice|fs.ModeNamedPipe|fs.ModeSocket|fs.ModeIrregular) != 0:
		return member{}, refuse(CodeBadArchive, "%s is a device, pipe or socket; a site holds only files, folders and links.", quote(f.Name))
	case mode.IsDir() || strings.HasSuffix(f.Name, "/") || strings.HasSuffix(f.Name, `\`):
		k = kindDir
	default:
		k = kindFile
	}
	m, err := named(f.Name, k)
	if err != nil {
		return member{}, err
	}
	if k == kindDir {
		return m, nil
	}
	// Bit 0 marks an encrypted entry, bit 6 strong encryption.
	if f.Flags&0x41 != 0 {
		return member{}, refuse(CodeBadArchive, "%s is encrypted; create the archive without a password.", quote(f.Name))
	}
	if f.Method != zip.Store && f.Method != zip.Deflate {
		return member{}, refuse(CodeBadArchive, "%s uses a compression method other than deflate; create the archive with the usual zip settings.", quote(f.Name))
	}
	m.size = f.UncompressedSize64
	return m, nil
}

func readLinkTarget(f *zip.File, p string) (string, error) {
	rc, err := f.Open()
	if err != nil {
		return "", damagedAt(p)
	}
	defer rc.Close() //nolint:errcheck // read-only
	target, err := io.ReadAll(io.LimitReader(rc, maxLinkTarget+1))
	if err != nil {
		return "", damagedAt(p)
	}
	if len(target) > maxLinkTarget {
		return "", refuse(CodeBadArchive, "The link %s has a target longer than 4,095 bytes.", quote(p))
	}
	return string(target), nil
}

func (z *zipSource) settings(i int) ([]byte, error) {
	rc, err := z.zr.File[i].Open()
	if err != nil {
		return nil, damagedAt(z.zr.File[i].Name)
	}
	defer rc.Close() //nolint:errcheck // read-only
	body, err := io.ReadAll(io.LimitReader(rc, maxSettingsBytes+1))
	if err != nil {
		return nil, damagedAt(z.zr.File[i].Name)
	}
	return body, nil
}

func (z *zipSource) each(want func(i int) bool, fn func(i int, body io.Reader) error) error {
	for i, f := range z.zr.File {
		if !want(i) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return damagedAt(f.Name)
		}
		err = fn(i, rc)
		closeErr := rc.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return damagedAt(f.Name)
		}
	}
	return nil
}

// tarReader bounds what comes out of the gzip: left is what the headers may
// still take and the data of the files seen so far, data what files may still
// claim.
type tarReader struct {
	r          io.Reader
	left, data uint64
}

func (c *tarReader) Read(p []byte) (int, error) {
	if uint64(len(p)) > c.left {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	got := uint64(n) // #nosec G115 -- n is a byte count, never negative
	if got > c.left {
		return 0, errTarHeaders
	}
	c.left -= got
	return n, err
}

// admit lets the data of a file of the given size through, and reports
// whether the files so far stay within the limit.
func (c *tarReader) admit(size uint64) bool {
	if size > c.data {
		return false
	}
	c.data -= size
	c.left += size
	return true
}

type tarSource struct {
	archive *os.File
	lim     Limits
	members []member
	// bodies holds the settings candidates, read during the scan.
	bodies map[int][]byte
}

// stream opens the tar inside the gzip from the start of the archive. The
// whole stream, entries the deploy skips included, is bounded so a gzip bomb
// costs bounded time in each pass.
func (s *tarSource) stream() (*tar.Reader, *tarReader, error) {
	if _, err := s.archive.Seek(0, io.SeekStart); err != nil {
		return nil, nil, fmt.Errorf("rewind archive: %w", err)
	}
	// Concatenated gzip streams are read as one, as gzip(1) does.
	gz, err := gzip.NewReader(bufio.NewReader(s.archive))
	if err != nil {
		return nil, nil, damagedTar()
	}
	headers := uint64(s.lim.Entries)*tarEntryOverhead + tarTrailer // #nosec G115 -- bounded() keeps Entries in [1, MaxEntries]
	limited := &tarReader{r: gz, left: headers, data: s.lim.ExtractedBytes}
	return tar.NewReader(limited), limited, nil
}

func (s *tarSource) streamError(err error) error {
	if errors.Is(err, errTarHeaders) {
		return refuse(CodeLimitExceeded, "The .tar.gz archive holds too much besides its files; create it again with the usual tar settings.")
	}
	return damagedTar()
}

func scanTarGz(archive *os.File, lim Limits) (source, []member, error) {
	s := &tarSource{archive: archive, lim: lim, bodies: map[int][]byte{}}
	tr, limited, err := s.stream()
	if err != nil {
		return nil, nil, err
	}
	// Only pidgin.toml at the top, or in the one top folder that is not
	// left out anyway, can become the settings file (see topFolder). Once a
	// second such folder holds one, no top folder is removed and only the
	// file at the top can matter. Each is kept once: a second copy of the
	// same path is refused as a duplicate after the scan. So at most two
	// bodies are kept, whatever the number and order of the entries.
	keptTop := false
	folder, folderEntry, twoFolders := "", 0, false
	var links linkBudget
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return nil, nil, s.streamError(err)
		}
		if len(s.members) == lim.Entries {
			return nil, nil, tooManyEntries(lim)
		}
		m, err := tarMember(hdr)
		if err != nil {
			return nil, nil, err
		}
		if !limited.admit(m.size) {
			return nil, nil, refuse(CodeLimitExceeded, "The archive unpacks to more than %s.", formatBytes(lim.ExtractedBytes))
		}
		if err := links.add(m.target); err != nil {
			return nil, nil, err
		}
		keep := false
		if m.kind == kindFile && settingsCandidate(m.path) {
			dir, _, _ := strings.Cut(m.path, "/")
			switch {
			case m.path == "pidgin.toml":
				keep, keptTop = !keptTop, true
			case twoFolders || leftOutName(dir) || dir == folder:
				// Nothing to keep; a second copy in the kept folder is
				// refused as a duplicate path later.
			case folder == "":
				folder, folderEntry, keep = dir, len(s.members), true
			default:
				twoFolders = true
				delete(s.bodies, folderEntry)
			}
		}
		if keep {
			body, err := io.ReadAll(io.LimitReader(tr, maxSettingsBytes+1))
			if err != nil {
				return nil, nil, s.streamError(err)
			}
			s.bodies[len(s.members)] = body
		}
		s.members = append(s.members, m)
	}
	// Read to the end so gzip checks every stream's checksum.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return nil, nil, s.streamError(err)
	}
	return s, s.members, nil
}

func tarMember(hdr *tar.Header) (member, error) {
	if hdr.Typeflag == tar.TypeGNUSparse || hasSparseRecords(hdr.PAXRecords) {
		return member{}, refuse(CodeBadArchive, "%s is stored as a sparse file; create the archive without the sparse option.", quote(hdr.Name))
	}
	var k kind
	switch hdr.Typeflag {
	case tar.TypeXGlobalHeader:
		return member{kind: kindOther}, nil
	case tar.TypeReg:
		k = kindFile
	case tar.TypeDir:
		k = kindDir
	case tar.TypeSymlink:
		k = kindLink
	case tar.TypeLink:
		return member{}, refuse(CodeBadArchive, "%s is a hard link; archive the file itself.", quote(hdr.Name))
	case tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return member{}, refuse(CodeBadArchive, "%s is a device, pipe or socket; a site holds only files, folders and links.", quote(hdr.Name))
	default:
		return member{}, refuse(CodeBadArchive, "%s has an entry type a deploy does not take; a site holds only files, folders and links.", quote(hdr.Name))
	}
	m, err := named(hdr.Name, k)
	if err != nil {
		return member{}, err
	}
	// The reader cuts names and targets out of the text of the whole header,
	// which a piece of it would keep in memory.
	m.path = strings.Clone(m.path)
	switch k {
	case kindFile:
		m.size = uint64(hdr.Size) // #nosec G115 -- the tar reader refuses negative sizes
	case kindLink:
		if len(hdr.Linkname) > maxLinkTarget {
			return member{}, refuse(CodeBadArchive, "The link %s has a target longer than 4,095 bytes.", quote(m.path))
		}
		m.target = strings.Clone(hdr.Linkname)
	}
	return m, nil
}

func hasSparseRecords(records map[string]string) bool {
	for k := range records {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}

func (s *tarSource) settings(i int) ([]byte, error) {
	body, ok := s.bodies[i]
	if !ok {
		return nil, fmt.Errorf("settings file %s was not kept during the scan", s.members[i].path)
	}
	return body, nil
}

func (s *tarSource) each(want func(i int) bool, fn func(i int, body io.Reader) error) error {
	tr, limited, err := s.stream()
	if err != nil {
		return err
	}
	for i := 0; ; i++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			if i != len(s.members) {
				return errors.New("archive changed between its two readings")
			}
			break
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return s.streamError(err)
		}
		// The archive is the agent's own file, but the plan is only valid
		// for what the first reading saw.
		m, err := tarMember(hdr)
		if err != nil || i >= len(s.members) || m.path != s.members[i].path || m.kind != s.members[i].kind || m.size != s.members[i].size || !limited.admit(m.size) {
			return errors.New("archive changed between its two readings")
		}
		if want(i) {
			if err := fn(i, tr); err != nil {
				return err
			}
		}
	}
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return s.streamError(err)
	}
	return nil
}
