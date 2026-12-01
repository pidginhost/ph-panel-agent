package mail

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// Allow tar blocking-factor padding without unbounded decompression after
// the archive's end marker. Normal tar writers pad to much smaller records.
const mailboxArchiveMaxPadding = 1024 * 1024

// ExportMailboxArchive opens address's mailbox and writes its archive; see
// Mailbox.ExportArchive.
func (p *Provisioner) ExportMailboxArchive(ctx context.Context, address string, w io.Writer) error {
	m, err := p.OpenMailbox(address)
	if err != nil {
		return err
	}
	return errors.Join(m.ExportArchive(ctx, w), m.Close())
}

// ExportArchive writes a gzip-compressed tar archive of the mailbox's
// Maildir contents. Entries are always relative to the mailbox root. The
// Maildir was reached from the tenant home without following symlinks and
// belongs to the mailbox uid; inside it, symlinks and other special files are
// skipped and every file is read through a descriptor opened with O_NOFOLLOW,
// so an unexpected filesystem object cannot pull data from outside the
// mailbox into the archive.
func (m *Mailbox) ExportArchive(ctx context.Context, w io.Writer) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	if err := m.writeArchive(ctx, tw); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		return err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return fmt.Errorf("close mailbox tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("close mailbox gzip: %w", err)
	}
	return nil
}

func (m *Mailbox) writeArchive(ctx context.Context, tw *tar.Writer) error {
	if m.root == nil {
		return writeEmptyMaildirArchive(tw)
	}
	return writeMailboxArchiveDir(ctx, m.root, "", m.storage.uid, tw)
}

// writeMailboxArchiveDir archives the entries of dir under prefix in lexical
// order. An entry that disappears while the walk runs (Dovecot moves and
// expunges messages concurrently) or turns into a link is skipped.
func writeMailboxArchiveDir(ctx context.Context, dir *tenantfs.Dir, prefix string, uid int, tw *tar.Writer) error {
	names, err := dir.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		archiveName, err := safeMailboxArchiveName(path.Join(prefix, name))
		if err != nil {
			return err
		}
		info, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			err = writeMailboxArchiveSubdir(ctx, dir, name, archiveName, uid, tw)
		case info.IsRegular():
			err = writeMailboxArchiveEntry(dir, name, archiveName, uid, tw)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func writeMailboxArchiveSubdir(ctx context.Context, dir *tenantfs.Dir, name, archiveName string, uid int, tw *tar.Writer) error {
	child, err := dir.OpenDir(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, tenantfs.ErrSymlink) {
		return nil
	}
	if err != nil {
		return err
	}
	info, err := child.Stat()
	if err != nil {
		return errors.Join(err, child.Close())
	}
	if info.UID != uid {
		return errors.Join(fmt.Errorf("refusing to export %s: directory is not owned by the mailbox uid", child.Path()), child.Close())
	}
	if err := tw.WriteHeader(&tar.Header{Name: archiveName + "/", Mode: 0o700, Typeflag: tar.TypeDir}); err != nil {
		return errors.Join(err, child.Close())
	}
	return errors.Join(writeMailboxArchiveDir(ctx, child, archiveName, uid, tw), child.Close())
}

// writeMailboxArchiveEntry archives one regular file. Its header comes from
// fstat on the opened descriptor and exactly that many bytes are copied, so
// the archive describes the file that was read.
func writeMailboxArchiveEntry(dir *tenantfs.Dir, name, archiveName string, uid int, tw *tar.Writer) (err error) {
	f, info, err := dir.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, tenantfs.ErrSymlink) || errors.Is(err, tenantfs.ErrNotRegular) {
		return nil
	}
	if err != nil {
		return err
	}
	filePath := filepath.Join(dir.Path(), name)
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close mailbox file %s: %w", filePath, closeErr))
		}
	}()
	// A foreign inode can have only one name after its original name is
	// removed. Link counts do not establish ownership or permission to read.
	if info.UID != uid {
		return fmt.Errorf("refusing to export %s: file is not owned by the mailbox uid", filePath)
	}
	if err := tw.WriteHeader(&tar.Header{Name: archiveName, Mode: int64(info.Mode.Perm()), Size: info.Size}); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, info.Size); err != nil {
		return fmt.Errorf("read mailbox file %s: %w", filePath, err)
	}
	return nil
}

func writeEmptyMaildirArchive(tw *tar.Writer) error {
	for _, name := range []string{"cur/", "new/", "tmp/"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o700, Typeflag: tar.TypeDir}); err != nil {
			return err
		}
	}
	return nil
}

// ImportMailboxArchive opens address's mailbox for import and extracts the
// archive into it; see Mailbox.ImportArchive.
func (p *Provisioner) ImportMailboxArchive(ctx context.Context, address string, r io.Reader) error {
	m, err := p.OpenMailboxForImport(address)
	if err != nil {
		return err
	}
	return errors.Join(m.ImportArchive(ctx, r), m.Close())
}

// MailboxOwner names the tenant a mailbox import is made for: its home and
// the uid and gid its mail belongs to. Username additionally binds the
// aggregate to that tenant's fragment when supplied by a state-aware caller.
type MailboxOwner struct {
	Username string
	Home     string
	UID      int
	GID      int
}

// ImportTenantMailboxArchive is ImportMailboxArchive for an import made on
// one tenant's behalf, such as a migration. The mailbox address must be
// provisioned in owner's home with owner's uid and gid; another tenant's
// mailbox is refused before its Maildir is opened. A privileged import also
// requires ids in the host's tenant range before any ownership handoff.
func (p *Provisioner) ImportTenantMailboxArchive(ctx context.Context, owner MailboxOwner, address string, r io.Reader) error {
	m, err := p.OpenTenantMailboxForImport(owner, address)
	if err != nil {
		return err
	}
	return errors.Join(m.ImportArchive(ctx, r), m.Close())
}

// OpenTenantMailboxForImport is OpenMailboxForImport for an import made on
// owner's behalf; see ImportTenantMailboxArchive.
func (p *Provisioner) OpenTenantMailboxForImport(owner MailboxOwner, address string) (*Mailbox, error) {
	if os.Geteuid() == 0 {
		// Equality with a passwd row is not identity validation: system ids
		// grant host-service ownership, and wider ints can wrap in chown.
		if err := platform.CheckTenantIDs(owner.UID, owner.GID); err != nil {
			return nil, fmt.Errorf("import tenant mailbox: %w", err)
		}
	}
	var storage mailboxStorage
	var err error
	if owner.Username != "" {
		storage, err = p.tenantMailboxStorage(owner.Username, address)
	} else {
		storage, err = p.mailboxStorage(address)
	}
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(owner.Home) || storage.tenantHome != filepath.Clean(owner.Home) || storage.uid != owner.UID || storage.gid != owner.GID {
		return nil, fmt.Errorf("mailbox %q does not belong to the tenant it is imported for", address)
	}
	return p.openForImport(storage)
}

// ArchiveLimits bound what one mailbox archive may expand to: the total
// size of its regular files and the number of its entries. The compressed
// stream says nothing about either; a few megabytes of gzip can declare a
// terabyte file.
type ArchiveLimits struct {
	MaxBytes   int64 `json:"max_bytes"`
	MaxEntries int64 `json:"max_entries"`
}

// DefaultArchiveLimits apply when the tenant has no disk or inode quota to
// derive them from.
var DefaultArchiveLimits = ArchiveLimits{MaxBytes: 256 << 30, MaxEntries: 4_000_000}

// ArchiveLimitsFor derives limits from a tenant's disk quota and inode hard
// limit, falling back to DefaultArchiveLimits for a zero (unlimited) one.
// An archive can never usefully exceed the tenant's whole quota.
func ArchiveLimitsFor(diskQuotaBytes, inodesHard uint64) ArchiveLimits {
	limits := DefaultArchiveLimits
	if diskQuotaBytes > 0 && diskQuotaBytes < math.MaxInt64 {
		limits.MaxBytes = int64(diskQuotaBytes) // #nosec G115 -- checked below MaxInt64 above
	}
	if inodesHard > 0 && inodesHard < math.MaxInt64 {
		limits.MaxEntries = int64(inodesHard) // #nosec G115 -- checked below MaxInt64 above
	}
	return limits
}

// ArchiveWorker extracts archive into the open Maildir maildir as the
// mailbox owner (uid and gid, whose home is home), by calling
// ExtractMaildirArchive in a process running as that owner.
type ArchiveWorker func(ctx context.Context, maildir *os.File, home string, uid, gid int, archive io.Reader, limits ArchiveLimits) error

// ImportArchive extracts a gzip-compressed tar archive into the mailbox
// root within DefaultArchiveLimits; see ImportArchiveWithin.
func (m *Mailbox) ImportArchive(ctx context.Context, r io.Reader) error {
	return m.ImportArchiveWithin(ctx, r, DefaultArchiveLimits)
}

// ImportArchiveWithin extracts a gzip-compressed tar archive into the
// mailbox root, refusing it once its entries pass limits. A root agent
// does not write the archive itself: root's CAP_SYS_RESOURCE ignores a VFS
// disk quota, so an archive written as root could fill the home
// filesystem. It hands the open Maildir to the archive worker, which
// writes as the mailbox owner, so the kernel charges every block and inode
// to the owner's quota. Without a worker a root agent refuses the import.
func (m *Mailbox) ImportArchiveWithin(ctx context.Context, r io.Reader, limits ArchiveLimits) error {
	if m.root == nil {
		return fmt.Errorf("mailbox %s was not opened for import", m.storage.address)
	}
	if os.Geteuid() != 0 {
		return importMaildirArchive(ctx, m.root, m.storage.uid, m.storage.gid, r, limits)
	}
	if m.worker == nil {
		return fmt.Errorf("mailbox %s: a root agent imports mail only through the archive worker", m.storage.address)
	}
	maildir, err := m.root.File()
	if err != nil {
		return fmt.Errorf("hand mailbox %s to the archive worker: %w", m.storage.address, err)
	}
	defer maildir.Close() //nolint:errcheck
	return m.worker(ctx, maildir, m.storage.tenantHome, m.storage.uid, m.storage.gid, r, limits)
}

// ExtractMaildirArchive is the archive worker's half of ImportArchiveWithin.
// It runs as the mailbox owner (uid and gid) on the Maildir the agent
// opened. Existing files with the same relative path are replaced; other
// files are left intact so a partial mailbox migration does not delete live
// mail. Every directory and file is created relative to the Maildir
// descriptor, which the agent reached from the tenant home without following
// symlinks; a symlink where the archive needs a directory or a file is
// refused.
func ExtractMaildirArchive(ctx context.Context, maildir *tenantfs.Dir, uid, gid int, r io.Reader, limits ArchiveLimits) error {
	return importMaildirArchive(ctx, maildir, uid, gid, r, limits)
}

func importMaildirArchive(ctx context.Context, root *tenantfs.Dir, uid, gid int, r io.Reader, limits ArchiveLimits) error {
	if limits.MaxBytes < 0 || limits.MaxEntries <= 0 {
		return fmt.Errorf("mailbox archive limits are not set")
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("read mailbox gzip: %w", err)
	}
	defer gz.Close() //nolint:errcheck
	tr := tar.NewReader(gz)
	var entries, written int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read mailbox tar: %w", err)
		}
		if entries++; entries > limits.MaxEntries {
			return fmt.Errorf("mailbox archive has more than %d entries", limits.MaxEntries)
		}
		name, err := safeMailboxArchiveName(hdr.Name)
		if err != nil {
			return err
		}
		parts := strings.Split(name, "/")
		switch hdr.Typeflag {
		case tar.TypeDir:
			dir, err := ensureTenantSubdirs(root, maildirPerm, uid, gid, parts...)
			if err != nil {
				return err
			}
			if err := dir.Close(); err != nil {
				return err
			}
		case tar.TypeReg:
			// The declared size is what the tar reader yields, sparse
			// entries expanded, so it is checked before any byte is written.
			if hdr.Size < 0 || hdr.Size > limits.MaxBytes-written {
				return fmt.Errorf("mailbox archive expands past %d bytes", limits.MaxBytes)
			}
			written += hdr.Size
			if err := importMailboxFile(root, parts, tr, hdr.Mode, uid, gid); err != nil {
				return err
			}
		default:
			continue
		}
	}
	// tar EOF can precede the gzip checksum and trailer. Read through bounded
	// trailing padding to detect corruption, truncation and transport errors.
	// All imported entries already have their owner; never chown unrelated
	// inodes, whose other names a tenant can change.
	if _, err := io.CopyN(io.Discard, gz, mailboxArchiveMaxPadding+1); err == nil {
		return fmt.Errorf("mailbox archive exceeds trailing padding limit")
	} else if !errors.Is(err, io.EOF) {
		return fmt.Errorf("finish mailbox gzip: %w", err)
	}
	return ctx.Err()
}

// importMailboxFile writes one archive entry below root, creating its parent
// directories for the mailbox owner.
func importMailboxFile(root *tenantfs.Dir, parts []string, r io.Reader, mode int64, uid, gid int) error {
	name := parts[len(parts)-1]
	if len(parts) == 1 {
		return writeImportedMailboxFile(root, name, r, mode, uid, gid)
	}
	dir, err := ensureTenantSubdirs(root, maildirPerm, uid, gid, parts[:len(parts)-1]...)
	if err != nil {
		return err
	}
	return errors.Join(writeImportedMailboxFile(dir, name, r, mode, uid, gid), dir.Close())
}

// writeImportedMailboxFile replaces name in dir with the archive entry. A
// symlink at name is refused rather than silently replaced, so a tenant sees
// why the import stopped.
func writeImportedMailboxFile(dir *tenantfs.Dir, name string, r io.Reader, mode int64, uid, gid int) error {
	info, err := dir.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case info.IsSymlink():
		return fmt.Errorf("%w %q", tenantfs.ErrSymlink, filepath.Join(dir.Path(), name))
	}
	return replaceTenantFile(dir, name, ".phpanel-mailbox-import-", mailboxArchiveFilePerm(mode), uid, gid, false, func(w io.Writer) error {
		_, err := io.Copy(w, r)
		return err
	})
}

func mailboxArchiveFilePerm(mode int64) os.FileMode {
	if mode < 0 {
		return 0o600
	}
	perm := os.FileMode(mode & 0o777).Perm() // #nosec G115 -- archive mode is masked to permission bits before conversion.
	if perm == 0 {
		return 0o600
	}
	perm &= 0o600
	if perm == 0 {
		return 0o600
	}
	return perm
}

func safeMailboxArchiveName(raw string) (string, error) {
	name := strings.ReplaceAll(raw, "\\", "/")
	name = strings.TrimPrefix(name, "./")
	name = strings.Trim(name, "/")
	if name == "" || name == "." {
		return "", fmt.Errorf("unsafe archive path %q", raw)
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(name)))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") || filepath.IsAbs(clean) {
		return "", fmt.Errorf("unsafe archive path %q", raw)
	}
	return clean, nil
}
