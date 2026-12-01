package mail

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// mailboxStorage locates one mailbox's Maildir. tenantHome is the anchor
// every storage operation walks down from; maildir is the same location as
// a path, for messages only.
type mailboxStorage struct {
	address    string
	tenantHome string
	domain     string
	local      string
	maildir    string
	uid        int
	gid        int
}

func (p *Provisioner) mailboxStorage(address string) (mailboxStorage, error) {
	canonical, _, _, ok := splitAddress(address)
	if !ok {
		return mailboxStorage{}, fmt.Errorf("invalid email address %q", address)
	}
	return lookupDovecotPasswdMailbox(filepath.Join(p.dataDir, "passwd"), canonical)
}

func lookupDovecotPasswdMailbox(path, address string) (mailboxStorage, error) {
	f, err := os.Open(path) // #nosec G304 -- path is an aggregate or tenant fragment under the agent-managed mail state root.
	if err != nil {
		if os.IsNotExist(err) {
			return mailboxStorage{}, fmt.Errorf("mailbox %q is not provisioned", address)
		}
		return mailboxStorage{}, fmt.Errorf("read dovecot passwd %s: %w", path, err)
	}
	defer f.Close() //nolint:errcheck

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 8)
		if len(parts) == 0 || strings.ToLower(strings.TrimSpace(parts[0])) != address {
			continue
		}
		if len(parts) < 8 {
			return mailboxStorage{}, fmt.Errorf("dovecot passwd row for %q is malformed", address)
		}
		uid, err := strconv.Atoi(parts[2])
		if err != nil || uid <= 0 {
			return mailboxStorage{}, fmt.Errorf("dovecot passwd row for %q has invalid uid", address)
		}
		gid, err := strconv.Atoi(parts[3])
		if err != nil || gid <= 0 {
			return mailboxStorage{}, fmt.Errorf("dovecot passwd row for %q has invalid gid", address)
		}
		home, err := normalizeDovecotPasswdHome(parts[5])
		if err != nil {
			return mailboxStorage{}, fmt.Errorf("dovecot passwd row for %q has invalid home: %w", address, err)
		}
		_, domain, local, ok := splitAddress(address)
		if !ok {
			return mailboxStorage{}, fmt.Errorf("invalid email address %q", address)
		}
		tenantHome, err := mailboxTenantHome(home, domain, local)
		if err != nil {
			return mailboxStorage{}, fmt.Errorf("dovecot passwd row for %q has invalid home: %w", address, err)
		}
		return mailboxStorage{
			address:    address,
			tenantHome: tenantHome,
			domain:     domain,
			local:      local,
			maildir:    filepath.Join(home, "Maildir"),
			uid:        uid,
			gid:        gid,
		}, nil
	}
	if err := scanner.Err(); err != nil {
		return mailboxStorage{}, fmt.Errorf("scan dovecot passwd %s: %w", path, err)
	}
	return mailboxStorage{}, fmt.Errorf("mailbox %q is not provisioned", address)
}

// tenantMailboxStorage binds the published mailbox to the tenant whose lock
// the caller holds. Desired state may name a new owner after a failed apply
// while the aggregate still points to the previous owner's home and IDs.
func (p *Provisioner) tenantMailboxStorage(username, address string) (mailboxStorage, error) {
	if err := platform.ValidateUsername(username); err != nil {
		return mailboxStorage{}, err
	}
	storage, err := p.mailboxStorage(address)
	if err != nil {
		return mailboxStorage{}, err
	}
	owned, err := lookupDovecotPasswdMailbox(filepath.Join(p.tenantDir(username), dovecotPasswdFile), storage.address)
	if err != nil {
		return mailboxStorage{}, fmt.Errorf("read tenant mailbox ownership: %w", err)
	}
	if owned != storage {
		return mailboxStorage{}, fmt.Errorf("mailbox %q does not belong to tenant %q in the published mail state", address, username)
	}
	return storage, nil
}

func normalizeDovecotPasswdHome(home string) (string, error) {
	home = strings.TrimSpace(home)
	if home == "" {
		return "", fmt.Errorf("home is empty")
	}
	if !filepath.IsAbs(home) {
		return "", fmt.Errorf("home must be absolute")
	}
	for _, r := range home {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("home contains a control character")
		}
	}
	home = filepath.Clean(home)
	if home == string(filepath.Separator) {
		return "", fmt.Errorf("home must not be filesystem root")
	}
	return home, nil
}

// mailboxTenantHome recovers the tenant home from a passwd-file home, which the
// agent writes as <tenant home>/Maildir/<domain>/<local>. Mailbox storage is
// reached by walking down from the tenant home, so a row of any other shape is
// refused rather than trusted as a starting point.
func mailboxTenantHome(home, domain, local string) (string, error) {
	domainDir := filepath.Dir(home)
	maildirRoot := filepath.Dir(domainDir)
	if filepath.Base(home) != local || filepath.Base(domainDir) != domain || filepath.Base(maildirRoot) != tenantMaildirRoot {
		return "", fmt.Errorf("home is not <tenant home>/Maildir/<domain>/<local>")
	}
	return normalizeMailHomeBase(filepath.Dir(maildirRoot))
}

// maildirPath lists the entries below the tenant home that lead to the
// mailbox's Maildir.
func (s mailboxStorage) maildirPath() []string {
	return append(dovecotHomePath(s.domain, s.local), "Maildir")
}

// open opens the mailbox's Maildir for reading or cleanup without following
// a symlink anywhere below the tenant home. ok is false when the mailbox has
// no Maildir yet. The Maildir must belong to the mailbox's own uid: a
// directory owned by anyone else is not this mailbox's data.
func (s mailboxStorage) open() (*tenantfs.Dir, bool, error) {
	dir, ok, err := openTenantPath(s.tenantHome, s.maildirPath()...)
	if err != nil {
		return nil, false, fmt.Errorf("open mailbox %s: %w", s.address, err)
	}
	if !ok {
		return nil, false, nil
	}
	info, err := dir.Stat()
	if err != nil {
		return nil, false, errors.Join(err, dir.Close())
	}
	if info.UID != s.uid {
		return nil, false, errors.Join(
			fmt.Errorf("mailbox %s Maildir %s is owned by uid %d, not the mailbox uid %d", s.address, dir.Path(), info.UID, s.uid),
			dir.Close(),
		)
	}
	return dir, true, nil
}

// Mailbox is one mailbox held open for export, import, usage or cleanup.
// root is a descriptor for its Maildir, nil while the mailbox has none yet.
// Its operations reach the mailbox only below that descriptor, so once it is
// open they need neither the passwd-file nor the tenant lock: a concurrent
// removal or deprovision can empty the tree but cannot point the operation
// at another one.
type Mailbox struct {
	storage mailboxStorage
	root    *tenantfs.Dir
	// worker extracts archives as the mailbox owner; see ImportArchive.
	worker ArchiveWorker
}

// OpenMailbox resolves address from the passwd-file and opens its Maildir.
func (p *Provisioner) OpenMailbox(address string) (*Mailbox, error) {
	storage, err := p.mailboxStorage(address)
	if err != nil {
		return nil, err
	}
	return storage.openMailbox()
}

// OpenMailboxForTenant checks the tenant's fragment against the published
// mailbox before opening it, creating storage only for an import. The caller
// holds that tenant's lock through this call, but may release it on return.
func (p *Provisioner) OpenMailboxForTenant(username, address string, importing bool) (*Mailbox, error) {
	storage, err := p.tenantMailboxStorage(username, address)
	if err != nil {
		return nil, err
	}
	if importing {
		return p.openForImport(storage)
	}
	return storage.openMailbox()
}

func (s mailboxStorage) openMailbox() (*Mailbox, error) {
	root, _, err := s.open()
	if err != nil {
		return nil, err
	}
	return &Mailbox{storage: s, root: root}, nil
}

// OpenMailboxForImport is OpenMailbox for an import: it creates the Maildir
// and its cur, new and tmp directories for the mailbox owner when missing.
func (p *Provisioner) OpenMailboxForImport(address string) (*Mailbox, error) {
	storage, err := p.mailboxStorage(address)
	if err != nil {
		return nil, err
	}
	return p.openForImport(storage)
}

// openForImport opens storage for an import that extracts through the
// provisioner's archive worker.
func (p *Provisioner) openForImport(storage mailboxStorage) (*Mailbox, error) {
	m, err := storage.openForImport()
	if err != nil {
		return nil, err
	}
	m.worker = p.archiveWorker
	return m, nil
}

// Close releases the Maildir descriptor.
func (m *Mailbox) Close() error {
	return closeTenantDir(m.root)
}

func (s mailboxStorage) openForImport() (*Mailbox, error) {
	root, err := s.ensure()
	if err != nil {
		return nil, err
	}
	return &Mailbox{storage: s, root: root}, nil
}

// ensure opens the mailbox's Maildir for import, creating it and its
// cur/new/tmp subdirectories as needed and handing every directory from the
// tenant Maildir root down to the mailbox owner.
func (s mailboxStorage) ensure() (*tenantfs.Dir, error) {
	dir, err := ensureTenantPath(s.tenantHome, maildirPerm, s.uid, s.gid, s.maildirPath()...)
	if err != nil {
		return nil, fmt.Errorf("create mailbox %s: %w", s.address, err)
	}
	for _, sub := range []string{"cur", "new", "tmp"} {
		child, err := ensureTenantSubdirs(dir, maildirPerm, s.uid, s.gid, sub)
		if err == nil {
			err = child.Close()
		}
		if err != nil {
			return nil, errors.Join(fmt.Errorf("create mailbox %s: %w", s.address, err), dir.Close())
		}
	}
	return dir, nil
}
