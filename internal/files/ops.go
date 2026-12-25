package files

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// FileEntry represents a directory listing entry.
type FileEntry struct {
	Name    string
	Path    string
	IsDir   bool
	Size    int64
	Mode    os.FileMode
	ModTime int64 // unix timestamp
}

type BrowseOptions struct {
	StaticProfile bool
	Offset        int
	Limit         int
	HideHidden    bool
}

// Browse lists the contents of a directory within baseDir.
func Browse(baseDir, relPath string) ([]FileEntry, error) {
	entries, _, err := BrowsePage(baseDir, relPath, BrowseOptions{})
	return entries, err
}

// BrowsePage lists a directory and applies offset/limit after optional
// hidden-file filtering. The returned total is the filtered total before
// pagination. The directory is resolved like every file manager path, see
// resolveEntry, and its entries are described without following them.
func BrowsePage(baseDir, relPath string, opts BrowseOptions) (_ []FileEntry, _ int, err error) {
	dir, err := openDirTarget(baseDir, relPath)
	if err != nil {
		return nil, 0, fmt.Errorf("read dir: %w", err)
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	names, err := dir.ReadDirNames()
	if err != nil {
		return nil, 0, fmt.Errorf("read dir: %w", err)
	}
	parent := cleanRemotePath(relPath)
	var result []FileEntry
	for _, name := range names {
		if opts.HideHidden && strings.HasPrefix(name, ".") {
			continue
		}
		info, err := dir.Lstat(name)
		if err != nil {
			continue
		}
		// Older nodes seeded public_html for PHP. Hide only a proven-empty
		// directory before pagination. Keep files, links and unreadable entries.
		if opts.StaticProfile && parent == "." && name == "public_html" && info.IsDir() && dir.EmptySubdir(name) {
			continue
		}
		result = append(result, entryFromInfo(name, remoteJoin(parent, name), info))
	}
	total := len(result)
	if opts.Offset > 0 {
		if opts.Offset >= total {
			return []FileEntry{}, total, nil
		}
		result = result[opts.Offset:]
	}
	if opts.Limit > 0 && len(result) > opts.Limit {
		result = result[:opts.Limit]
	}
	return result, total, nil
}

// openDirTarget opens the directory relPath names below baseDir.
func openDirTarget(baseDir, relPath string) (*tenantfs.Dir, error) {
	dir, name, err := resolveEntry(baseDir, relPath, true, 0)
	if err != nil || name == "" {
		return dir, err
	}
	child, err := dir.OpenDir(name)
	if err := errors.Join(err, dir.Close()); err != nil {
		return nil, errors.Join(err, child.Close())
	}
	return child, nil
}

// ReadFile opens a file for reading within baseDir.
func ReadFile(baseDir, relPath string) (io.ReadCloser, error) {
	return OpenConfined(baseDir, relPath, os.O_RDONLY, 0)
}

// uploadTempPrefix starts the name of the temporary file a write fills
// before it is renamed over its target.
const uploadTempPrefix = ".phpanel-upload-"

// WriteFile replaces the file at relPath below baseDir with data, or creates
// it. The content goes to a new temporary file beside the target, created
// without following links, and is synced and renamed over the target only
// once data has been read to its end. Any error, including one from data,
// leaves the target as it was and removes the temporary file. A replaced
// file keeps its permission bits; a new file gets 0644. Symbolic links inside
// the home are followed, see openWriteTarget.
func WriteFile(baseDir, relPath string, data io.Reader) (err error) {
	dir, name, err := openWriteTarget(baseDir, relPath)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	return replaceTarget(dir, name, relPath, data)
}

// replaceTarget replaces or creates the entry name in dir with data, see
// WriteFile.
func replaceTarget(dir *tenantfs.Dir, name, relPath string, data io.Reader) error {
	perm := os.FileMode(0o644)
	info, err := dir.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case info.IsRegular():
		perm = info.Mode.Perm()
	case info.IsDir():
		return fmt.Errorf("write %s: is a directory", relPath)
	default:
		return fmt.Errorf("write %s: %w", relPath, ErrNotRegularFile)
	}
	return dir.ReplaceFile(name, tenantfs.ReplaceOptions{
		TempPrefix: uploadTempPrefix,
		Perm:       perm,
		Sync:       true,
	}, func(w io.Writer) error {
		_, err := io.Copy(w, data)
		return err
	})
}

// DeletePath removes a file or directory within baseDir. A link in the
// last position is removed itself, and nothing below a directory is
// reached through a link.
func DeletePath(baseDir, relPath string) (err error) {
	if relPath == "" || relPath == "." {
		return fmt.Errorf("cannot delete tenant root")
	}
	dir, name, err := resolveEntry(baseDir, relPath, false, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	if name == "" {
		return fmt.Errorf("cannot delete tenant root")
	}
	return dir.RemoveAll(name)
}

// MovePath renames/moves a file within baseDir. A link at either path is
// moved or replaced itself.
func MovePath(baseDir, srcRel, dstRel string) (err error) {
	srcDir, srcName, err := resolveEntry(baseDir, srcRel, false, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, srcDir.Close()) }()
	dstDir, dstName, err := resolveEntry(baseDir, dstRel, false, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dstDir.Close()) }()
	if srcName == "" || dstName == "" {
		return fmt.Errorf("cannot move the tenant root")
	}
	return srcDir.RenameTo(srcName, dstDir, dstName)
}

// CopyPath copies a file within baseDir. The destination is written like
// WriteFile writes it, so a copy that fails part way leaves it as it was.
func CopyPath(baseDir, srcRel, dstRel string) error {
	src, err := ReadFile(baseDir, srcRel)
	if err != nil {
		return err
	}
	defer src.Close()
	return WriteFile(baseDir, dstRel, src)
}

// StatPath returns metadata for a single file or directory within
// baseDir. Symlinks inside the home are followed (file-manager UI shows
// the target type, not the symlink itself).
func StatPath(baseDir, relPath string) (_ FileEntry, err error) {
	dir, name, err := resolveEntry(baseDir, relPath, true, 0)
	if err != nil {
		return FileEntry{}, fmt.Errorf("stat: %w", err)
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	var info tenantfs.Info
	if name == "" {
		info, err = dir.Stat()
	} else {
		info, err = dir.Lstat(name)
	}
	if err != nil {
		return FileEntry{}, fmt.Errorf("stat: %w", err)
	}
	clean := cleanRemotePath(relPath)
	return entryFromInfo(entryDisplayName(baseDir, clean, name), clean, info), nil
}

// MkdirPath creates a directory + any missing parents within
// baseDir. Idempotent — already-existing directories return nil.
func MkdirPath(baseDir, relPath string, mode os.FileMode) (err error) {
	if mode == 0 {
		mode = 0755
	}
	dir, name, err := resolveEntry(baseDir, relPath, true, mode)
	if err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	if name == "" {
		return nil
	}
	child, err := dir.EnsureDir(name, mode)
	if err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	return child.Close()
}

// ChmodPath changes permissions on a file or directory within baseDir,
// through a descriptor of the entry it resolves to.
func ChmodPath(baseDir, relPath string, mode os.FileMode) error {
	return chmodPath(baseDir, relPath, mode)
}

// DiskUsage returns the total size of all files under baseDir.
func DiskUsage(baseDir string) (uint64, error) {
	var total uint64
	err := filepath.Walk(baseDir, func(_ string, info os.FileInfo, err error) error {
		if err != nil {
			return nil //nolint:nilerr // intentionally skip inaccessible files
		}
		if !info.IsDir() {
			total += uint64(info.Size()) // #nosec G115 -- FileInfo.Size() is non-negative int64 for regular files
		}
		return nil
	})
	return total, err
}

// Search recursively finds files or directories whose base name
// contains pattern. Returned paths are relative to baseDir and use
// slash separators so panel-side clients can display them directly.
// The walk enters directories only, never a link, like filepath.WalkDir.
func Search(baseDir, relPath, pattern string, maxResults int) (_ []FileEntry, err error) {
	dir, name, err := resolveEntry(baseDir, relPath, true, 0)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	pattern = strings.ToLower(pattern)
	entries := make([]FileEntry, 0)
	clean := cleanRemotePath(relPath)
	display := entryDisplayName(baseDir, clean, name)
	add := func(name, rel string, info tenantfs.Info) bool {
		if strings.Contains(strings.ToLower(name), pattern) {
			entries = append(entries, entryFromInfo(name, rel, info))
		}
		return maxResults > 0 && len(entries) >= maxResults
	}
	start := dir
	if name == "" {
		info, err := dir.Stat()
		if err != nil {
			return nil, err
		}
		if add(display, clean, info) {
			return entries, nil
		}
	} else {
		info, err := dir.Lstat(name)
		if err != nil {
			return nil, err
		}
		if add(display, clean, info) || !info.IsDir() {
			return entries, nil
		}
		if start, err = dir.OpenDir(name); err != nil {
			return nil, err
		}
		defer func() { err = errors.Join(err, start.Close()) }()
	}
	var walk func(d *tenantfs.Dir, rel string) (bool, error)
	walk = func(d *tenantfs.Dir, rel string) (bool, error) {
		// Like filepath.WalkDir with an error-skipping callback: an
		// unreadable directory or vanished entry is skipped.
		names, err := d.ReadDirNames()
		if err != nil {
			return false, nil //nolint:nilerr // an unreadable directory is skipped, as filepath.WalkDir callers skip it
		}
		for _, name := range names {
			info, err := d.Lstat(name)
			if err != nil {
				continue
			}
			childRel := remoteJoin(rel, name)
			if add(name, childRel, info) {
				return true, nil
			}
			if !info.IsDir() {
				continue
			}
			child, err := d.OpenDir(name)
			if err != nil {
				continue
			}
			done, walkErr := walk(child, childRel)
			if err := errors.Join(walkErr, child.Close()); err != nil || done {
				return done, err
			}
		}
		return false, nil
	}
	_, err = walk(start, clean)
	return entries, err
}

// archiveTempPrefix starts the name of the file an archive is written to
// before it is renamed over its destination.
const archiveTempPrefix = ".phpanel-archive-"

// CreateArchive writes a zip or tar.gz archive inside baseDir using
// source paths that are also confined to baseDir. Sources are read through
// descriptors of the entries they resolve to; a link inside a source tree
// is refused, as before.
func CreateArchive(baseDir string, relPaths []string, destRel, format string) (err error) {
	if len(relPaths) == 0 {
		return fmt.Errorf("paths required")
	}
	if format != "zip" && format != "tar.gz" {
		return fmt.Errorf("unsupported format: %s", format)
	}
	destDir, destName, err := resolveEntry(baseDir, destRel, true, 0o755)
	if err != nil {
		return fmt.Errorf("create archive parent: %w", err)
	}
	defer func() { err = errors.Join(err, destDir.Close()) }()
	if destName == "" {
		return fmt.Errorf("archive destination %s is a directory", destRel)
	}
	destInfo, err := destDir.Stat()
	if err != nil {
		return err
	}
	tmp, tmpName, err := destDir.CreateTemp(archiveTempPrefix, 0o600)
	if err != nil {
		return err
	}
	closed, installed := false, false
	defer func() {
		if !closed {
			err = errors.Join(err, tmp.Close())
		}
		if !installed {
			if removeErr := destDir.Remove(tmpName); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	// Only this output and its destination are excluded. A matching
	// prefix does not prove that another entry is temporary.
	skip := func(d *tenantfs.Dir, name string) (bool, error) {
		if name != destName && name != tmpName {
			return false, nil
		}
		info, err := d.Stat()
		return err == nil && tenantfs.SameFile(info, destInfo), err
	}
	var archive archiveWriter
	if format == "zip" {
		archive = newZipArchive(tmp)
	} else {
		archive = newTarGzArchive(tmp)
	}
	for _, src := range relPaths {
		if err := walkArchiveSource(baseDir, src, skip, archive.add); err != nil {
			return errors.Join(err, archive.close())
		}
	}
	if err := errors.Join(archive.close(), tmp.Chmod(0o600)); err != nil {
		return err
	}
	closed = true
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := destDir.Rename(tmpName, destName); err != nil {
		return err
	}
	installed = true
	return nil
}

// archiveWriter adds entries to a zip or tar.gz stream. add gets the
// entry's archive name, its metadata, and for a regular file its content.
type archiveWriter interface {
	add(name string, info os.FileInfo, content io.Reader) error
	close() error
}

type zipArchive struct{ zw *zip.Writer }

func newZipArchive(w io.Writer) *zipArchive { return &zipArchive{zw: zip.NewWriter(w)} }

func (a *zipArchive) add(name string, info os.FileInfo, content io.Reader) error {
	header, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	header.Name = name
	if info.IsDir() {
		header.Name = strings.TrimRight(header.Name, "/") + "/"
	} else {
		header.Method = zip.Deflate
	}
	fw, err := a.zw.CreateHeader(header)
	if err != nil || content == nil {
		return err
	}
	_, err = io.Copy(fw, content)
	return err
}

func (a *zipArchive) close() error { return a.zw.Close() }

type tarGzArchive struct {
	gw *gzip.Writer
	tw *tar.Writer
}

func newTarGzArchive(w io.Writer) *tarGzArchive {
	gw := gzip.NewWriter(w)
	return &tarGzArchive{gw: gw, tw: tar.NewWriter(gw)}
}

func (a *tarGzArchive) add(name string, info os.FileInfo, content io.Reader) error {
	header, err := tar.FileInfoHeader(info, "")
	if err != nil {
		return err
	}
	header.Name = name
	if err := a.tw.WriteHeader(header); err != nil || content == nil {
		return err
	}
	// A file can grow while it is read; its entry holds what the header says.
	// tar reports one that shrank.
	_, err = io.Copy(a.tw, io.LimitReader(content, header.Size))
	return err
}

func (a *tarGzArchive) close() error { return errors.Join(a.tw.Close(), a.gw.Close()) }

// walkArchiveSource adds sourceRel and, for a directory, everything below
// it. Archive names start at the source's own name, or at its contents for
// the home itself.
func walkArchiveSource(baseDir, sourceRel string, skip func(*tenantfs.Dir, string) (bool, error), add func(string, os.FileInfo, io.Reader) error) (err error) {
	dir, name, err := resolveEntry(baseDir, sourceRel, false, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	if name == "" {
		return addArchiveTree(dir, ".", skip, add)
	}
	if skipped, err := skip(dir, name); err != nil || skipped {
		return err
	}
	archiveName := path.Base(cleanRemotePath(sourceRel))
	if archiveName == ".." {
		archiveName = name
	}
	return addArchiveEntry(dir, name, archiveName, skip, add)
}

// addArchiveEntry adds the entry name of dir under archiveName.
func addArchiveEntry(dir *tenantfs.Dir, name, archiveName string, skip func(*tenantfs.Dir, string) (bool, error), add func(string, os.FileInfo, io.Reader) error) error {
	info, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	switch {
	case info.IsDir():
		child, err := dir.OpenDir(name)
		if err != nil {
			return err
		}
		stat, err := child.File()
		if err != nil {
			return errors.Join(err, child.Close())
		}
		dirInfo, err := stat.Stat()
		if err := errors.Join(err, stat.Close()); err != nil {
			return errors.Join(err, child.Close())
		}
		err = add(archiveName, dirInfo, nil)
		if err == nil {
			err = addArchiveTree(child, archiveName, skip, add)
		}
		return errors.Join(err, child.Close())
	case info.IsRegular():
		file, _, err := dir.OpenFile(name)
		if err != nil {
			return err
		}
		fileInfo, err := file.Stat()
		if err == nil {
			err = add(archiveName, fileInfo, file)
		}
		return errors.Join(err, file.Close())
	default:
		return fmt.Errorf("unsupported archive entry type: %s", archiveName)
	}
}

// addArchiveTree adds every entry of dir below archive name prefix.
func addArchiveTree(dir *tenantfs.Dir, prefix string, skip func(*tenantfs.Dir, string) (bool, error), add func(string, os.FileInfo, io.Reader) error) error {
	names, err := dir.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		skipped, err := skip(dir, name)
		if err != nil {
			return err
		}
		if skipped {
			continue
		}
		if err := addArchiveEntry(dir, name, remoteJoin(prefix, name), skip, add); err != nil {
			return err
		}
	}
	return nil
}

// ExtractArchive extracts a zip or tar.gz archive into destRel while
// rejecting absolute, parent-traversal, and symlink entries. The archive is
// opened like ReadFile opens a file, and every entry is written through the
// confined directory and file operations.
func ExtractArchive(baseDir, archiveRel, destRel string) (err error) {
	if _, err := ConfinePath(baseDir, destRel); err != nil {
		return err
	}
	lower := strings.ToLower(archiveRel)
	zipped := strings.HasSuffix(lower, ".zip")
	if !zipped && !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") {
		return fmt.Errorf("unsupported archive format: %s", path.Base(archiveRel))
	}
	archive, err := OpenConfined(baseDir, archiveRel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, archive.Close()) }()
	info, err := archive.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", archiveRel, ErrNotRegularFile)
	}
	if err := MkdirPath(baseDir, destRel, 0o755); err != nil {
		return fmt.Errorf("create extraction root: %w", err)
	}
	if zipped {
		return extractZipArchive(baseDir, archive, info.Size(), destRel)
	}
	return extractTarGzArchive(baseDir, archive, destRel)
}

// archiveListBudget bounds the zip listing and the list of directories
// awaiting their final permissions, including in a streaming tar extraction.
// It takes about five times its size in memory, outside the tenant's memory
// limit. 64 MiB is room for 400,000 files with paths of 100 bytes.
const archiveListBudget = 64 << 20

// archiveDirs creates the directories an archive names. One whose stored mode
// keeps its owner from adding files gets that mode in finish, after the last
// entry.
type archiveDirs struct {
	baseDir   string
	later     []archiveDirMode
	listBytes int
}

type archiveDirMode struct {
	rel     string
	mode    os.FileMode
	created os.FileInfo
}

func (d *archiveDirs) add(rel string, mode os.FileMode) error {
	const ownerAll = 0o700
	if mode&ownerAll == ownerAll {
		return MkdirPath(d.baseDir, rel, mode)
	}
	if _, err := StatPath(d.baseDir, rel); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return err
		}
		return MkdirPath(d.baseDir, rel, mode)
	}
	// Charge a record as well as the path, as for a zip directory entry.
	const recordBytes = 46
	if len(rel) > archiveListBudget-d.listBytes-recordBytes {
		return errors.New("too many directory permissions to restore")
	}
	if err := MkdirPath(d.baseDir, rel, mode|ownerAll); err != nil {
		return err
	}
	dir, err := OpenConfined(d.baseDir, rel, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	info, err := dir.Stat()
	if err := errors.Join(err, dir.Close()); err != nil {
		return err
	}
	d.later = append(d.later, archiveDirMode{rel, mode, info})
	d.listBytes += len(rel) + recordBytes
	return nil
}

// finish applies modes inside out, even after an extraction error. Keep
// trying the other directories if one has disappeared or been replaced.
func (d *archiveDirs) finish() error {
	var first error
	for _, dir := range slices.Backward(d.later) {
		if err := dir.restore(d.baseDir); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (m archiveDirMode) restore(baseDir string) (err error) {
	dir, err := OpenConfined(baseDir, m.rel, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	info, err := dir.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, m.created) {
		return fmt.Errorf("archive directory %s was replaced", m.rel)
	}
	return dir.Chmod(m.mode)
}

func extractZipArchive(baseDir string, archive io.ReaderAt, size int64, destRel string) (retErr error) {
	zr, err := sitefs.NewZipReader(archive, size, archiveListBudget)
	if errors.Is(err, sitefs.ErrZipList) {
		return errors.New("the zip archive holds too many files; split it into smaller archives")
	}
	if err != nil {
		return err
	}

	dirs := archiveDirs{baseDir: baseDir}
	defer func() { retErr = errors.Join(retErr, dirs.finish()) }()
	for _, f := range zr.File {
		if f.FileInfo().Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsupported archive entry type: %s", f.Name)
		}
		targetRel, err := archiveTarget(destRel, f.Name)
		if err != nil {
			return err
		}
		mode := f.Mode().Perm()
		if f.FileInfo().IsDir() {
			if mode == 0 {
				mode = 0755
			}
			if err := dirs.add(targetRel, mode); err != nil {
				return err
			}
			continue
		}
		if mode == 0 {
			mode = 0644
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		writeErr := WriteFile(baseDir, targetRel, rc)
		closeErr := rc.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
		if err := ChmodPath(baseDir, targetRel, mode); err != nil {
			return err
		}
	}
	return nil
}

func extractTarGzArchive(baseDir string, archive io.Reader, destRel string) (retErr error) {
	input := bufio.NewReader(archive)
	gr, err := gzip.NewReader(input)
	if err != nil {
		return err
	}
	defer gr.Close() //nolint:errcheck

	gr.Multistream(false)
	stream := &gzipMembers{input: input, member: gr}
	tr := tar.NewReader(stream)
	dirs := archiveDirs{baseDir: baseDir}
	defer func() { retErr = errors.Join(retErr, dirs.finish()) }()
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if header.Typeflag == tar.TypeXGlobalHeader {
			// git archive starts with one; it holds no file.
			continue
		}
		targetRel, err := archiveTarget(destRel, header.Name)
		if err != nil {
			return err
		}
		switch header.Typeflag {
		case tar.TypeDir:
			mode := tarEntryPerm(header.Mode, 0o755)
			if err := dirs.add(targetRel, mode); err != nil {
				return err
			}
		case tar.TypeReg:
			mode := tarEntryPerm(header.Mode, 0o644)
			if err := WriteFile(baseDir, targetRel, tr); err != nil {
				return err
			}
			if err := ChmodPath(baseDir, targetRel, mode); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported archive entry type: %s", header.Name)
		}
	}
	// A tar end marker can precede the gzip checksum.
	if _, err := io.Copy(io.Discard, stream); err != nil { // #nosec G110 -- discarded in the tenant's own worker
		return fmt.Errorf("the archive is damaged: %w", err)
	}
	return nil
}

// gzipMembers accepts padding only after a complete gzip member. With
// automatic multistream decoding a short suffix and a truncated checksum
// both report unexpected EOF. A tar entry may span several members.
type gzipMembers struct {
	input  *bufio.Reader
	member *gzip.Reader
}

func (g *gzipMembers) Read(p []byte) (int, error) {
	for {
		n, err := g.member.Read(p)
		if err != io.EOF {
			return n, err
		}
		magic, err := g.input.Peek(2)
		if err != nil {
			return n, err
		}
		if magic[0] != 0x1f || magic[1] != 0x8b {
			return n, io.EOF
		}
		if err := g.member.Reset(g.input); err != nil {
			return n, err
		}
		g.member.Multistream(false)
		if n > 0 {
			return n, nil
		}
	}
}

func tarEntryPerm(mode int64, fallback os.FileMode) os.FileMode {
	if mode < 0 {
		return fallback
	}
	perm := os.FileMode(mode & 0o777).Perm() // #nosec G115 -- tar permissions are masked to low permission bits before conversion.
	if perm == 0 {
		return fallback
	}
	return perm
}

// archiveTarget maps an entry name to its path. The top of the archive, "./",
// is the destination itself.
func archiveTarget(destRel, name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	if name == "" || path.IsAbs(name) {
		return "", fmt.Errorf("invalid file path in archive: %s", name)
	}
	cleanName := path.Clean(name)
	if cleanName == ".." || strings.HasPrefix(cleanName, "../") {
		return "", fmt.Errorf("invalid file path in archive: %s", name)
	}
	return remoteJoin(destRel, cleanName), nil
}

func entryFromInfo(name, rel string, info tenantfs.Info) FileEntry {
	return FileEntry{
		Name:    name,
		Path:    rel,
		IsDir:   info.IsDir(),
		Size:    info.Size,
		Mode:    info.Mode,
		ModTime: info.ModTime.Unix(),
	}
}

func entryDisplayName(baseDir, rel, resolvedName string) string {
	name := path.Base(rel)
	if name != "." && name != ".." {
		return name
	}
	if resolvedName != "" {
		return resolvedName
	}
	return filepath.Base(baseDir)
}

// Lexical parent removal can change the target after a directory symlink.
// Keep parent components and literal backslashes in paths returned to clients.
func cleanRemotePath(p string) string {
	parts := strings.Split(p, "/")
	kept := parts[:0]
	for _, part := range parts {
		if part != "" && part != "." {
			kept = append(kept, part)
		}
	}
	if len(kept) == 0 {
		return "."
	}
	return strings.Join(kept, "/")
}

func remoteJoin(elem ...string) string {
	return cleanRemotePath(strings.Join(elem, "/"))
}
