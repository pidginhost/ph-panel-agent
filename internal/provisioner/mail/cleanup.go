package mail

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

type MailboxUsage struct {
	Address       string
	TotalBytes    uint64
	TotalMessages uint64
	Folders       []MailboxFolderUsage
}

type MailboxFolderUsage struct {
	Folder      string
	DisplayName string
	Bytes       uint64
	Messages    uint64
}

type CleanupResult struct {
	RemovedMessages uint64
	RemovedBytes    uint64
	Usage           MailboxUsage
}

// MailboxUsage opens address's mailbox and counts it; see Mailbox.Usage.
func (p *Provisioner) MailboxUsage(ctx context.Context, address string) (MailboxUsage, error) {
	return withMailbox(ctx, p, address, func(m *Mailbox) (MailboxUsage, error) {
		return m.Usage(ctx)
	})
}

// Usage counts the messages and bytes in each folder of the mailbox. The
// Maildir was reached from the tenant home without following symlinks and
// belongs to the mailbox uid; folders whose cur or new directory is a link
// are not counted.
func (m *Mailbox) Usage(ctx context.Context) (MailboxUsage, error) {
	if err := ctx.Err(); err != nil {
		return MailboxUsage{}, err
	}
	usage := MailboxUsage{Address: m.storage.address}
	if m.root == nil {
		return usage, nil
	}
	if err := scanMailboxUsage(ctx, m.root, m.storage.uid, &usage); err != nil {
		return MailboxUsage{}, err
	}
	return usage, nil
}

// withMailbox runs op on address's mailbox and closes it. A canceled ctx
// stops before the mailbox is looked up.
func withMailbox[T any](ctx context.Context, p *Provisioner, address string, op func(*Mailbox) (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	m, err := p.OpenMailbox(address)
	if err != nil {
		return zero, err
	}
	result, err := op(m)
	if err := errors.Join(err, m.Close()); err != nil {
		return zero, err
	}
	return result, nil
}

func scanMailboxUsage(ctx context.Context, root *tenantfs.Dir, uid int, usage *MailboxUsage) error {
	folders, err := mailboxFolders(ctx, root)
	if err != nil {
		return err
	}
	for _, folder := range folders {
		fu, ok, err := scanMailboxFolder(ctx, root, folder, uid)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		usage.TotalBytes += fu.Bytes
		usage.TotalMessages += fu.Messages
		usage.Folders = append(usage.Folders, fu)
	}
	return nil
}

func (p *Provisioner) EmptyMailboxFolder(ctx context.Context, address, folder string) (CleanupResult, error) {
	return withMailbox(ctx, p, address, func(m *Mailbox) (CleanupResult, error) {
		return m.EmptyFolder(ctx, folder)
	})
}

func (p *Provisioner) DeleteMailboxMessagesOlderThan(ctx context.Context, address, folder string, cutoff time.Time) (CleanupResult, error) {
	if cutoff.IsZero() {
		return CleanupResult{}, fmt.Errorf("cutoff is required")
	}
	return withMailbox(ctx, p, address, func(m *Mailbox) (CleanupResult, error) {
		return m.DeleteMessagesOlderThan(ctx, folder, cutoff)
	})
}

// EmptyFolder removes every message from one folder of the mailbox.
func (m *Mailbox) EmptyFolder(ctx context.Context, folder string) (CleanupResult, error) {
	return m.cleanup(ctx, folder, time.Time{})
}

// DeleteMessagesOlderThan removes the messages in one folder of the mailbox
// last modified before cutoff.
func (m *Mailbox) DeleteMessagesOlderThan(ctx context.Context, folder string, cutoff time.Time) (CleanupResult, error) {
	if cutoff.IsZero() {
		return CleanupResult{}, fmt.Errorf("cutoff is required")
	}
	return m.cleanup(ctx, folder, cutoff)
}

// cleanup removes messages from one folder of the mailbox. Every directory
// below the Maildir is opened without following a symlink, and messages are
// unlinked relative to their open folder directory, so a link planted
// anywhere in the mailbox cannot make root delete files outside it.
func (m *Mailbox) cleanup(ctx context.Context, folder string, cutoff time.Time) (CleanupResult, error) {
	if err := ctx.Err(); err != nil {
		return CleanupResult{}, err
	}
	folderInfo, err := resolveMailboxFolder(folder)
	if err != nil {
		return CleanupResult{}, err
	}
	var result CleanupResult
	if m.root != nil {
		if err := removeMailboxMessages(ctx, m.root, folderInfo, m.storage.uid, cutoff, &result); err != nil {
			return CleanupResult{}, err
		}
	}
	usage, err := m.Usage(ctx)
	if err != nil {
		return CleanupResult{}, err
	}
	result.Usage = usage
	return result, nil
}

func removeMailboxMessages(ctx context.Context, root *tenantfs.Dir, folder mailboxFolder, uid int, cutoff time.Time, result *CleanupResult) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, err := openMailboxFolder(root, folder, uid)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open mailbox folder %s: %w", folder.name, err)
	}
	defer func() { err = errors.Join(err, closeUnlessStart(parent, root)) }()
	for _, sub := range []string{"cur", "new"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		dir, err := openOwnedMailboxDir(parent, sub, uid)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read mailbox folder %s: %w", folder.name, err)
		}
		removeErr := removeFolderMessages(ctx, dir, cutoff, result)
		if err := errors.Join(removeErr, dir.Close()); err != nil {
			return fmt.Errorf("clean mailbox folder %s: %w", folder.name, err)
		}
	}
	return nil
}

func removeFolderMessages(ctx context.Context, dir *tenantfs.Dir, cutoff time.Time, result *CleanupResult) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	names, err := dir.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsRegular() {
			continue
		}
		if !cutoff.IsZero() && !info.ModTime.Before(cutoff) {
			continue
		}
		if err := dir.Remove(name); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return fmt.Errorf("remove mailbox message: %w", err)
		}
		result.RemovedMessages++
		result.RemovedBytes += uint64(info.Size) // #nosec G115 -- regular file size is non-negative.
	}
	return nil
}

// mailboxFolder is one Maildir folder. entry is the folder's directory below
// the Maildir, empty for INBOX, which is the Maildir itself.
type mailboxFolder struct {
	name        string
	displayName string
	entry       string
}

// openMailboxFolder pins the folder for both cur and new. INBOX borrows root;
// callers close the result with closeUnlessStart to keep root alive.
func openMailboxFolder(root *tenantfs.Dir, folder mailboxFolder, uid int) (*tenantfs.Dir, error) {
	if folder.entry == "" {
		return root, nil
	}
	return openOwnedMailboxDir(root, folder.entry, uid)
}

// openOwnedMailboxDir checks ownership through the opened descriptor before
// inspecting its contents. Checking only the Maildir root would let a tenant
// move a foreign, inaccessible directory underneath it and have root enter it.
func openOwnedMailboxDir(parent *tenantfs.Dir, name string, uid int) (*tenantfs.Dir, error) {
	dir, err := parent.OpenDir(name)
	if err != nil {
		return nil, err
	}
	info, err := dir.Stat()
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	if info.UID != uid {
		return nil, errors.Join(fmt.Errorf("mailbox directory %s is not owned by the mailbox uid", dir.Path()), dir.Close())
	}
	return dir, nil
}

func mailboxFolders(ctx context.Context, root *tenantfs.Dir) ([]mailboxFolder, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	folders := []mailboxFolder{{name: "INBOX", displayName: "INBOX"}}
	entries, err := root.ReadDirNames()
	if err != nil {
		return nil, fmt.Errorf("read mailbox home: %w", err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(entry, ".") {
			continue
		}
		name := strings.TrimPrefix(entry, ".")
		if !safeMailboxFolderName(name) {
			continue
		}
		// Type, ownership and cur/new are checked on the descriptors used to
		// scan, not on a path that will be reopened after validation.
		folders = append(folders, mailboxFolder{name: name, displayName: name, entry: entry})
	}
	sort.Slice(folders, func(i, j int) bool { return folders[i].name < folders[j].name })
	return folders, nil
}

// scanMailboxFolder returns ok=false for linked or incomplete named folders,
// discarding all partial counts. INBOX also skips links but may be missing a
// cur or new directory before its first delivery.
func scanMailboxFolder(ctx context.Context, root *tenantfs.Dir, folder mailboxFolder, uid int) (usage MailboxFolderUsage, ok bool, err error) {
	if err := ctx.Err(); err != nil {
		return usage, false, err
	}
	usage = MailboxFolderUsage{Folder: folder.name, DisplayName: folder.displayName}
	parent, err := openMailboxFolder(root, folder, uid)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, tenantfs.ErrSymlink) || errors.Is(err, unix.ENOTDIR) {
		return usage, false, nil
	}
	if err != nil {
		return usage, false, fmt.Errorf("open mailbox folder %s: %w", folder.name, err)
	}
	defer func() { err = errors.Join(err, closeUnlessStart(parent, root)) }()
	for _, sub := range []string{"cur", "new"} {
		if err := ctx.Err(); err != nil {
			return usage, false, err
		}
		dir, err := openOwnedMailboxDir(parent, sub, uid)
		if errors.Is(err, tenantfs.ErrSymlink) || (folder.entry != "" && errors.Is(err, unix.ENOTDIR)) {
			return usage, false, nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			if folder.entry != "" {
				return usage, false, nil
			}
			continue
		}
		if err != nil {
			return usage, false, fmt.Errorf("read mailbox folder %s: %w", folder.name, err)
		}
		countErr := countFolderMessages(ctx, dir, &usage)
		if err := errors.Join(countErr, dir.Close()); err != nil {
			return usage, false, fmt.Errorf("read mailbox folder %s: %w", folder.name, err)
		}
	}
	return usage, true, nil
}

func countFolderMessages(ctx context.Context, dir *tenantfs.Dir, usage *MailboxFolderUsage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	names, err := dir.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsRegular() {
			continue
		}
		usage.Messages++
		usage.Bytes += uint64(info.Size) // #nosec G115 -- regular file size is non-negative.
	}
	return nil
}

func resolveMailboxFolder(raw string) (mailboxFolder, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return mailboxFolder{}, fmt.Errorf("folder is required")
	}
	if strings.EqualFold(name, "INBOX") {
		return mailboxFolder{name: "INBOX", displayName: "INBOX"}, nil
	}
	if !safeMailboxFolderName(name) {
		return mailboxFolder{}, fmt.Errorf("invalid mailbox folder")
	}
	return mailboxFolder{name: name, displayName: name, entry: "." + name}, nil
}

func safeMailboxFolderName(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	return !strings.ContainsAny(value, `/\:`) && !strings.Contains(value, "..")
}
