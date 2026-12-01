// Package migrate lists legacy vmail-owned Maildir trees
// (`/var/mail/vhosts/<domain>/<user>/`) and moves caller-selected
// mailboxes into the tenant home
// (`/home/<tenant>/Maildir/<domain>/<user>/`) with the tenant uid/gid.
//
// The runner is idempotent: a tenant already on the new layout
// returns "already migrated" and the bootstrap reconciler skips it.
// A migration that fails between copy and delete leaves the legacy
// tree intact; the next run re-tries.
//
// The tenant owns its home and can swap any entry in it while a move runs,
// so everything below the home is reached through internal/tenantfs
// descriptors and nothing there is followed, blocked on, or chowned by path.
package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// Stages at which testHook runs during a mailbox move.
const (
	stageTempReady = "temp-ready" // temp tree created, nothing copied yet; path is the mailbox home
	stageCompare   = "compare"    // an existing destination file is about to be compared; path is that file
	stageCommitted = "committed"  // temp tree renamed into place, not yet handed over; path is the mailbox home
	stageMove      = "move"       // a message is about to be moved into a destination directory; path is that directory
	stageRead      = "read"       // source file opened and sized, before copying; path is the source file
)

// testHook, when a test sets it, runs at each stage of a mailbox move so the
// test can act as the tenant between two steps. It is nil in production.
var testHook func(stage, path string)

func runTestHook(stage, path string) {
	if testHook != nil {
		testHook(stage, path)
	}
}

// LegacyMailRoot is where the old mail provisioner kept Maildir trees.
const LegacyMailRoot = "/var/mail/vhosts"

// Outcome is the result class of one tenant migration.
type Outcome string

const (
	OutcomeMigrated        Outcome = "migrated"
	OutcomeAlreadyMigrated Outcome = "already_migrated"
	OutcomeNoLegacyMaildir Outcome = "no_legacy_maildir"
	OutcomeFailed          Outcome = "failed"
)

// Result reports one tenant's migration. Domain + LocalParts are
// the caller-selected legacy Maildirs the runner moved into the new
// layout.
type Result struct {
	TenantID string
	Username string
	Outcome  Outcome
	Moved    []MovedMailbox
	Warnings []Warning
	Err      error
}

// Warning is a non-fatal migration condition surfaced to the caller.
type Warning struct {
	Path    string
	Message string
}

// MailboxRef identifies one legacy mailbox selected by the bootstrap
// reconciler after it cross-references ListLegacyMaildirs with desired
// tenant state.
type MailboxRef struct {
	Domain    string
	LocalPart string
}

// LegacyMaildir is one candidate Maildir found below LegacyMailRoot.
// The runner intentionally does not attach tenant identity here; the
// bootstrap reconciler owns that desired-state join.
type LegacyMaildir struct {
	Domain    string
	LocalPart string
	Path      string
}

// MovedMailbox is one Maildir relocation event. Bytes counts the file
// content copied from the legacy Maildir.
type MovedMailbox struct {
	Domain    string
	LocalPart string
	From      string
	To        string
	Bytes     int64
}

// ServiceReloader is the seam that lets the runner ask the agent to
// reload Dovecot + Postfix after every tenant migration succeeds.
// Production wires the existing exec.Run("systemctl", "reload", ...)
// path; tests inject a stub that records calls.
type ServiceReloader interface {
	ReloadDovecot(ctx context.Context) error
	ReloadPostfix(ctx context.Context) error
}

// Runner performs the move. It is constructed once at agent startup
// and called from the bootstrap reconciler for every selected mailbox
// that still has a legacy Maildir on disk.
type Runner struct {
	legacyRoot string
	reloader   ServiceReloader
}

// New constructs a Runner pointing at the legacy mail root.
// reloader is optional; nil means no Dovecot/Postfix reload after
// migrate (caller handles it).
func New(reloader ServiceReloader) *Runner {
	return &Runner{legacyRoot: LegacyMailRoot, reloader: reloader}
}

// WithLegacyRoot overrides the legacy root for tests.
func (r *Runner) WithLegacyRoot(path string) *Runner {
	r.legacyRoot = path
	return r
}

// ListLegacyMaildirs returns every candidate `<domain>/<local>/Maildir`
// below the legacy root. It deliberately does not try to infer tenant
// ownership from the legacy filesystem; callers must filter these
// candidates through desired state before passing MailboxRef values to
// Migrate.
func (r *Runner) ListLegacyMaildirs(ctx context.Context) ([]LegacyMaildir, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := os.Lstat(r.legacyRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat %s: %w", r.legacyRoot, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("legacy mail root %s must not be a symlink", r.legacyRoot)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("legacy mail root %s is not a directory", r.legacyRoot)
	}

	domains, err := os.ReadDir(r.legacyRoot)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", r.legacyRoot, err)
	}
	var out []LegacyMaildir
	for _, d := range domains {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !d.IsDir() || !safeSegment(d.Name()) {
			continue
		}
		domain := d.Name()
		domainPath := filepath.Join(r.legacyRoot, domain)
		locals, err := os.ReadDir(domainPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", domainPath, err)
		}
		for _, l := range locals {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !l.IsDir() || !safeSegment(l.Name()) {
				continue
			}
			candidate := filepath.Join(domainPath, l.Name(), "Maildir")
			exists, err := legacyMaildirExists(candidate)
			if err != nil {
				return nil, err
			}
			if exists {
				out = append(out, LegacyMaildir{Domain: domain, LocalPart: l.Name(), Path: candidate})
			}
		}
	}
	return out, nil
}

// Migrate runs the move for caller-selected mailboxes belonging to one
// tenant identified by the state-store TenantIdentity. Returns one of
// the OutcomeXxx classifications and never panics on disk errors.
//
// The runner does NOT pause Dovecot/Postfix beyond the per-tenant reload that
// follows the move. Startup calls it before the agent accepts provisioning
// RPCs, and the existing-destination merge preflight refuses conflicts before
// exposing copied legacy files under Dovecot's live Maildir path.
func (r *Runner) Migrate(ctx context.Context, id state.TenantIdentity, mailboxes []MailboxRef) Result {
	res := Result{TenantID: id.TenantID, Username: id.Username}
	normalized, err := validateIdentity(id)
	if err != nil {
		res.Outcome = OutcomeFailed
		res.Err = err
		return res
	}
	id = normalized

	if len(mailboxes) == 0 {
		res.Outcome = OutcomeNoLegacyMaildir
		return res
	}

	movedAny := false
	alreadyMigrated := 0
	missing := 0
	for _, ref := range mailboxes {
		if err := ctx.Err(); err != nil {
			res.Outcome = OutcomeFailed
			res.Err = err
			return res
		}
		m, exists, err := r.legacyMaildirForRef(ref)
		if err != nil {
			res.Outcome = OutcomeFailed
			res.Err = err
			return res
		}
		if !exists {
			ok, err := hasMaildirLayout(id.HomeDir, m)
			if err != nil {
				res.Outcome = OutcomeFailed
				res.Err = err
				return res
			}
			if ok {
				alreadyMigrated++
			} else {
				missing++
			}
			continue
		}
		moved, warnings, err := r.moveOneMailbox(ctx, m, id)
		if err != nil {
			res.Outcome = OutcomeFailed
			res.Err = err
			return res
		}
		res.Moved = append(res.Moved, moved)
		res.Warnings = append(res.Warnings, warnings...)
		movedAny = true
	}

	if !movedAny && alreadyMigrated > 0 && missing == 0 {
		res.Outcome = OutcomeAlreadyMigrated
		return res
	}
	if !movedAny {
		res.Outcome = OutcomeNoLegacyMaildir
		return res
	}

	if r.reloader != nil {
		if err := r.reloader.ReloadDovecot(ctx); err != nil {
			slog.Warn("migrate: dovecot reload failed (non-fatal)",
				"tenant", id.Username, "error", err)
		}
		if err := r.reloader.ReloadPostfix(ctx); err != nil {
			slog.Warn("migrate: postfix reload failed (non-fatal)",
				"tenant", id.Username, "error", err)
		}
	}

	res.Outcome = OutcomeMigrated
	return res
}

func (r *Runner) legacyMaildirForRef(ref MailboxRef) (LegacyMaildir, bool, error) {
	if !safeSegment(ref.Domain) {
		return LegacyMaildir{}, false, fmt.Errorf("migrate: invalid mailbox domain %q", ref.Domain)
	}
	if !safeSegment(ref.LocalPart) {
		return LegacyMaildir{}, false, fmt.Errorf("migrate: invalid mailbox local part %q", ref.LocalPart)
	}
	path := filepath.Join(r.legacyRoot, ref.Domain, ref.LocalPart, "Maildir")
	exists, err := legacyMaildirExists(path)
	if err != nil {
		return LegacyMaildir{}, false, err
	}
	return LegacyMaildir{Domain: ref.Domain, LocalPart: ref.LocalPart, Path: path}, exists, nil
}

// A mailbox home holds its Maildir under maildirName; a move assembles it
// under tempMaildirName first. Files being copied into the temp tree carry
// copyTempPrefix until they are renamed to their own name; Dovecot ignores
// dot-files in a Maildir.
const (
	maildirName     = "Maildir"
	tempMaildirName = "Maildir.migrating"
	copyTempPrefix  = ".phpanel-migrate-"
)

// moveOneMailbox copies one legacy Maildir into the tenant's mailbox home and
// commits it there. The mailbox home belongs to the tenant, who can rename,
// replace or link any entry in it while this runs, so every step below the
// tenant home works through directory descriptors (internal/tenantfs): the
// temp tree is written through the descriptor it was created with, merged
// files are linked exclusively into held destination directories, and only
// directories the agent created are handed to the tenant.
func (r *Runner) moveOneMailbox(ctx context.Context, m LegacyMaildir, id state.TenantIdentity) (_ MovedMailbox, _ []Warning, err error) {
	if err := ctx.Err(); err != nil {
		return MovedMailbox{}, nil, err
	}
	legacyParent, legacy, err := r.openLegacyMaildir(m)
	if err != nil {
		return MovedMailbox{}, nil, err
	}
	defer func() { err = errors.Join(err, legacy.Close(), legacyParent.Close()) }()
	mbox, err := openMailboxHome(id, m)
	if err != nil {
		return MovedMailbox{}, nil, err
	}
	defer func() { err = errors.Join(err, mbox.Close()) }()

	// The agent runs this startup pass before it accepts provisioning RPCs.
	// Removing this tenant-scoped temp path is therefore cleanup from a prior
	// crashed run, not a race with another agent migration.
	if err := mbox.RemoveAll(tempMaildirName); err != nil {
		return MovedMailbox{}, nil, fmt.Errorf("remove stale temp maildir: %w", err)
	}
	temp, err := mbox.EnsureDir(tempMaildirName, 0o700)
	if err != nil {
		return MovedMailbox{}, nil, fmt.Errorf("create temp maildir: %w", err)
	}
	defer func() { err = errors.Join(err, temp.Close()) }()
	runTestHook(stageTempReady, mbox.Path())

	copied, warnings, err := copyTree(ctx, legacy, temp, id)
	if err != nil {
		err = fmt.Errorf("copy %s -> %s: %w", m.Path, temp.Path(), err)
	} else {
		err = commitMaildir(ctx, mbox, temp, id)
	}
	if err == nil {
		err = requireMailboxHome(id, m, mbox)
	}
	if err != nil {
		if cleanupErr := mbox.RemoveAll(tempMaildirName); cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("remove temp maildir: %w", cleanupErr))
		}
		return MovedMailbox{}, warnings, err
	}

	for _, warning := range warnings {
		slog.Warn("migrate: unsupported Maildir entry skipped",
			"path", warning.Path, "warning", warning.Message)
	}
	if len(warnings) == 0 {
		// Best-effort legacy cleanup. A failure here leaves stale data
		// at /var/mail/vhosts but does not corrupt the new layout.
		if err := legacyParent.RemoveAll(maildirName); err != nil {
			slog.Warn("migrate: legacy maildir cleanup failed (non-fatal)",
				"path", m.Path, "error", err)
		}
	} else {
		warnings = append(warnings, Warning{
			Path:    m.Path,
			Message: "legacy Maildir retained because unsupported entries were skipped",
		})
	}
	return MovedMailbox{
		Domain:    m.Domain,
		LocalPart: m.LocalPart,
		From:      m.Path,
		To:        filepath.Join(mbox.Path(), maildirName),
		Bytes:     copied,
	}, warnings, nil
}

// openLegacyMaildir opens the selected legacy Maildir and the directory that
// holds it, which removes it once the move is done. The legacy tree is
// vmail's, not the tenant's, but it is walked the same way, so a link or FIFO
// in it is skipped or refused, never followed or opened.
func (r *Runner) openLegacyMaildir(m LegacyMaildir) (*tenantfs.Dir, *tenantfs.Dir, error) {
	root, err := tenantfs.OpenRoot(r.legacyRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("open legacy mail root: %w", err)
	}
	parent, err := root.OpenPath(m.Domain, m.LocalPart)
	if err = errors.Join(err, root.Close()); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("open legacy mailbox %s: %w", m.Path, err), parent.Close())
	}
	maildir, err := parent.OpenDir(maildirName)
	if err != nil {
		return nil, nil, errors.Join(fmt.Errorf("open legacy maildir %s: %w", m.Path, err), parent.Close())
	}
	return parent, maildir, nil
}

// openMailboxHome opens <home>/Maildir/<domain>/<local>, creating what is
// missing, and reconciles each of those three directories to mode 0700 and
// the tenant through its own descriptor.
func openMailboxHome(id state.TenantIdentity, m LegacyMaildir) (*tenantfs.Dir, error) {
	home, err := openTenantHome(id)
	if err != nil {
		return nil, err
	}
	mbox, err := home.EnsurePath(0o700, func(d *tenantfs.Dir) error { return ownPrivateDir(d, id) }, maildirName, m.Domain, m.LocalPart)
	if err = errors.Join(err, home.Close()); err != nil {
		return nil, errors.Join(fmt.Errorf("prepare mailbox home: %w", err), mbox.Close())
	}
	return mbox, nil
}

// requireMailboxHome refuses to retire the legacy copy if any ancestor of
// the held mailbox was moved or replaced during the commit.
func requireMailboxHome(id state.TenantIdentity, m LegacyMaildir, held *tenantfs.Dir) (err error) {
	home, err := tenantfs.OpenRoot(id.HomeDir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, home.Close()) }()
	parent, err := home.OpenPath(maildirName, m.Domain)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, parent.Close()) }()
	return requireEntry(parent, m.LocalPart, held)
}

// openTenantHome opens the tenant home, recreating a missing one in its
// existing parent the way the system provisioner does: the parent is host
// configuration and trusted, the home entry is created and opened without
// following a link, and the new home is handed to the tenant through its
// descriptor.
func openTenantHome(id state.TenantIdentity) (*tenantfs.Dir, error) {
	home, err := tenantfs.OpenRoot(id.HomeDir)
	if err == nil {
		return home, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("open tenant home: %w", err)
	}
	parent, err := tenantfs.OpenRoot(filepath.Dir(id.HomeDir))
	if err != nil {
		return nil, fmt.Errorf("open tenant home parent: %w", err)
	}
	home, err = parent.EnsureDir(filepath.Base(id.HomeDir), 0o750)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("create tenant home: %w", err), parent.Close())
	}
	if err := errors.Join(home.EnsureOwner(id.UID, id.GID), parent.Close()); err != nil {
		return nil, errors.Join(fmt.Errorf("hand tenant home over: %w", err), home.Close())
	}
	return home, nil
}

// ownPrivateDir gives a mailbox directory mode 0700 and the tenant as owner
// through its descriptor. A directory cannot be hard-linked, so the
// descriptor names only this entry.
func ownPrivateDir(d *tenantfs.Dir, id state.TenantIdentity) error {
	if err := d.Chmod(0o700); err != nil {
		return err
	}
	return d.EnsureOwner(id.UID, id.GID)
}

// copyTree copies the legacy Maildir src into the temp tree dst and returns
// the bytes copied. Directories are created 0700 and stay the agent's until
// the commit hands them over, so the tenant cannot reach anything in the temp
// tree before then. Files are written by temporary file and rename, 0600 and
// already the tenant's. Links and special files are skipped with a warning.
func copyTree(ctx context.Context, src, dst *tenantfs.Dir, id state.TenantIdentity) (int64, []Warning, error) {
	var warnings []Warning
	copied, err := copyDir(ctx, src, dst, id, &warnings)
	return copied, warnings, err
}

func copyDir(ctx context.Context, src, dst *tenantfs.Dir, id state.TenantIdentity, warnings *[]Warning) (int64, error) {
	// EnsureDir may open an entry planted between cleanup, mkdir and open.
	// Never adopt a tenant-owned or accessible tree as private staging.
	info, err := dst.Stat()
	if err != nil {
		return 0, err
	}
	if info.UID != os.Geteuid() || info.Mode.Perm()&0o077 != 0 {
		return 0, fmt.Errorf("staging directory %s is not private to the agent", dst.Path())
	}
	existing, err := dst.ReadDirNames()
	if err != nil {
		return 0, err
	}
	if len(existing) != 0 {
		return 0, fmt.Errorf("staging directory %s is not empty", dst.Path())
	}
	if err := dst.Chmod(0o700); err != nil {
		return 0, err
	}
	names, err := src.ReadDirNames()
	if err != nil {
		return 0, err
	}
	var total int64
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		info, err := src.Lstat(name)
		if err != nil {
			return total, err
		}
		var n int64
		switch {
		case info.IsDir():
			n, err = copySubdir(ctx, src, dst, name, id, warnings)
		case info.IsSymlink():
			*warnings = append(*warnings, Warning{
				Path:    filepath.Join(src.Path(), name),
				Message: "skipped symlink; Dovecot Maildir should contain only directories and regular files",
			})
		case !info.IsRegular():
			*warnings = append(*warnings, Warning{
				Path:    filepath.Join(src.Path(), name),
				Message: fmt.Sprintf("skipped unsupported Maildir entry type %s", info.Mode.Type()),
			})
		default:
			n, err = copyFile(ctx, src, dst, name, id)
		}
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func copySubdir(ctx context.Context, src, dst *tenantfs.Dir, name string, id state.TenantIdentity, warnings *[]Warning) (n int64, err error) {
	from, err := src.OpenDir(name)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, from.Close()) }()
	to, err := dst.EnsureDir(name, 0o700)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, to.Close()) }()
	return copyDir(ctx, from, to, id, warnings)
}

// copyFile copies the regular file name from src into dst by temporary file
// and rename. The copy is 0600, given to the tenant through its descriptor,
// and synced before it appears under its name.
func copyFile(ctx context.Context, src, dst *tenantfs.Dir, name string, id state.TenantIdentity) (n int64, err error) {
	in, info, err := src.OpenFile(name)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	err = dst.ReplaceFile(name, tenantfs.ReplaceOptions{
		TempPrefix: copyTempPrefix,
		Perm:       0o600,
		Chown:      func(f *os.File) error { return f.Chown(id.UID, id.GID) },
		Sync:       true,
	}, func(w io.Writer) error {
		runTestHook(stageRead, in.Name())
		if err := ctx.Err(); err != nil {
			return err
		}
		var copyErr error
		n, copyErr = io.CopyN(w, contextReader{ctx: ctx, reader: in}, info.Size)
		if copyErr != nil {
			return copyErr
		}
		return requireUnchangedFile(in, info)
	})
	return n, err
}

// contextReader checks between chunks, including for a single large mail
// file. CopyN bounds the work to the size observed at open, not a moving EOF.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func requireUnchangedFile(f *os.File, before tenantfs.Info) error {
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if after.Size() != before.Size || !after.ModTime().Equal(before.ModTime) {
		return fmt.Errorf("maildir file %s changed while reading", f.Name())
	}
	return nil
}

// commitMaildir makes the temp tree the mailbox's Maildir. With no Maildir
// there yet, the temp tree is renamed into place and, once the entry is
// confirmed to still name the tree the agent wrote, its directories are
// handed to the tenant. An existing Maildir is merged into instead: every
// file is checked against it first, so a conflict fails the move before
// anything is exposed, then the files are moved in and the temp tree removed.
// Cancellation retains the legacy tree; an idempotent retry completes any
// partial merge. A fresh tree is handed over completely before returning.
func commitMaildir(ctx context.Context, mbox, temp *tenantfs.Dir, id state.TenantIdentity) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	finalPath := filepath.Join(mbox.Path(), maildirName)
	info, err := mbox.Lstat(maildirName)
	if errors.Is(err, fs.ErrNotExist) {
		if err := mbox.Rename(tempMaildirName, maildirName); err != nil {
			return fmt.Errorf("commit maildir: %w", err)
		}
		runTestHook(stageCommitted, mbox.Path())
		if err := requireCommitted(mbox, temp); err != nil {
			return err
		}
		if err := handOverTree(temp, id); err != nil {
			return err
		}
		return requireCommitted(mbox, temp)
	}
	if err != nil {
		return fmt.Errorf("stat destination maildir %s: %w", finalPath, err)
	}
	if info.IsSymlink() {
		return fmt.Errorf("destination maildir %s must not be a symlink", finalPath)
	}
	if !info.IsDir() {
		return fmt.Errorf("destination maildir %s is not a directory", finalPath)
	}
	dest, err := mbox.OpenDir(maildirName)
	if err != nil {
		return fmt.Errorf("open destination maildir: %w", err)
	}
	defer func() { err = errors.Join(err, dest.Close()) }()
	if err := preflightMerge(ctx, temp, dest); err != nil {
		return fmt.Errorf("preflight merge %s -> %s: %w", temp.Path(), finalPath, err)
	}
	if err := mergeTree(ctx, temp, dest, id); err != nil {
		return fmt.Errorf("merge %s -> %s: %w", temp.Path(), finalPath, err)
	}
	if err := requireCommitted(mbox, dest); err != nil {
		return err
	}
	if err := mbox.RemoveAll(tempMaildirName); err != nil {
		return fmt.Errorf("remove committed temp maildir: %w", err)
	}
	return nil
}

// requireCommitted checks that the Maildir entry of mbox still names the
// directory the agent holds open as temp. The tenant owns mbox and can swap
// the entry at any moment; a substitute is not the migrated mail, so the
// move fails and the legacy Maildir is kept.
func requireCommitted(mbox, temp *tenantfs.Dir) error {
	return requireEntry(mbox, maildirName, temp)
}

func requireEntry(parent *tenantfs.Dir, name string, dir *tenantfs.Dir) error {
	entry, err := parent.Lstat(name)
	if err != nil {
		return fmt.Errorf("stat committed maildir: %w", err)
	}
	held, err := dir.Stat()
	if err != nil {
		return err
	}
	if !tenantfs.SameFile(entry, held) {
		return fmt.Errorf("maildir directory %s was replaced during the move", filepath.Join(parent.Path(), name))
	}
	return nil
}

// handOverTree gives dir and every directory below it to the tenant, deepest
// first, through descriptors reached from dir; the files are the tenant's
// already. The tenant cannot enter the tree until dir itself is handed over,
// so nothing in it can have been swapped.
func handOverTree(dir *tenantfs.Dir, id state.TenantIdentity) error {
	names, err := dir.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		info, err := dir.Lstat(name)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			continue
		}
		child, err := dir.OpenDir(name)
		if err != nil {
			return err
		}
		if err := errors.Join(handOverTree(child, id), child.Close()); err != nil {
			return err
		}
	}
	return dir.Chown(id.UID, id.GID)
}

// preflightMerge checks every entry of the temp tree against the destination
// before anything moves: a directory must meet a real directory or nothing,
// and a file nothing or a regular file with the same content.
func preflightMerge(ctx context.Context, temp, dest *tenantfs.Dir) error {
	names, err := temp.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := temp.Lstat(name)
		if err != nil {
			return err
		}
		target := filepath.Join(dest.Path(), name)
		existing, err := dest.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("stat %s: %w", target, err)
		}
		if info.IsDir() {
			if existing.IsSymlink() {
				return fmt.Errorf("destination maildir directory %s must not be a symlink", target)
			}
			if !existing.IsDir() {
				return fmt.Errorf("destination maildir directory %s already exists and is not a directory", target)
			}
			if err := preflightSubdir(ctx, temp, dest, name); err != nil {
				return err
			}
			continue
		}
		if !info.IsRegular() {
			return fmt.Errorf("temp maildir entry %s is not a regular file", filepath.Join(temp.Path(), name))
		}
		if !existing.IsRegular() {
			return fmt.Errorf("destination maildir entry %s already exists and is not a regular file", target)
		}
		runTestHook(stageCompare, target)
		if err := requireSameContents(ctx, temp, dest, name); err != nil {
			return err
		}
	}
	return nil
}

func preflightSubdir(ctx context.Context, temp, dest *tenantfs.Dir, name string) (err error) {
	from, err := temp.OpenDir(name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, from.Close()) }()
	to, err := dest.OpenDir(name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, to.Close()) }()
	return preflightMerge(ctx, from, to)
}

// mergeTree links the temp tree's files into the destination Maildir,
// creating missing directories and reconciling each destination directory
// to 0700 and the tenant through its descriptor. A file is linked from the
// temp directory into the destination directory the agent holds open, so it
// lands there even if the tenant has since renamed that directory or put a
// link at its name. Publication never replaces a concurrent delivery; a
// file that appeared since the preflight must match. Moved directories fail
// the commit so the legacy copy survives.
func mergeTree(ctx context.Context, temp, dest *tenantfs.Dir, id state.TenantIdentity) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ownPrivateDir(dest, id); err != nil {
		return err
	}
	names, err := temp.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		info, err := temp.Lstat(name)
		if err != nil {
			return err
		}
		if info.IsDir() {
			if err := mergeSubdir(ctx, temp, dest, name, id); err != nil {
				return err
			}
			continue
		}
		if !info.IsRegular() {
			return fmt.Errorf("temp maildir entry %s is not a regular file", filepath.Join(temp.Path(), name))
		}
		target := filepath.Join(dest.Path(), name)
		existing, err := dest.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			runTestHook(stageMove, dest.Path())
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := temp.LinkTo(name, dest, name); err != nil {
				if !errors.Is(err, fs.ErrExist) {
					return fmt.Errorf("publish %s: %w", target, err)
				}
				if err := requireSameContents(ctx, temp, dest, name); err != nil {
					return err
				}
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("stat %s: %w", target, err)
		}
		if !existing.IsRegular() {
			return fmt.Errorf("destination maildir entry %s already exists and is not a regular file", target)
		}
		if err := requireSameContents(ctx, temp, dest, name); err != nil {
			return err
		}
	}
	return nil
}

func mergeSubdir(ctx context.Context, temp, dest *tenantfs.Dir, name string, id state.TenantIdentity) (err error) {
	from, err := temp.OpenDir(name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, from.Close()) }()
	to, err := dest.EnsureDir(name, 0o700)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, to.Close()) }()
	if err := mergeTree(ctx, from, to, id); err != nil {
		return err
	}
	return requireEntry(dest, name, to)
}

// requireSameContents fails unless the destination file name holds the same
// bytes as the temp file of that name.
func requireSameContents(ctx context.Context, temp, dest *tenantfs.Dir, name string) error {
	target := filepath.Join(dest.Path(), name)
	same, err := sameFileContents(ctx, temp, dest, name)
	if err != nil {
		return fmt.Errorf("compare %s: %w", target, err)
	}
	if !same {
		return fmt.Errorf("destination maildir entry %s already exists with different content", target)
	}
	return nil
}

// sameFileContents compares the file name in two directories. Both are
// opened with O_NOFOLLOW|O_NONBLOCK and checked to be regular files through
// their descriptors, so a link or FIFO the tenant swapped in after an earlier
// check fails the comparison instead of being followed or blocking the
// agent's startup.
func sameFileContents(ctx context.Context, left, right *tenantfs.Dir, name string) (same bool, err error) {
	leftFile, leftInfo, err := left.OpenFile(name)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, leftFile.Close()) }()
	rightFile, rightInfo, err := right.OpenFile(name)
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, rightFile.Close()) }()
	if leftInfo.Size != rightInfo.Size {
		return false, nil
	}

	leftBuf := make([]byte, 32*1024)
	rightBuf := make([]byte, 32*1024)
	// A tenant can append while root reads. Compare only the observed size,
	// then reject changed files rather than chasing an unbounded EOF.
	for remaining := leftInfo.Size; remaining > 0; {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		n := min(int64(len(leftBuf)), remaining)
		if _, err := io.ReadFull(leftFile, leftBuf[:n]); err != nil {
			return false, err
		}
		if _, err := io.ReadFull(rightFile, rightBuf[:n]); err != nil {
			return false, err
		}
		if !bytes.Equal(leftBuf[:n], rightBuf[:n]) {
			return false, nil
		}
		remaining -= n
	}
	if err := errors.Join(ctx.Err(), requireUnchangedFile(leftFile, leftInfo), requireUnchangedFile(rightFile, rightInfo)); err != nil {
		return false, err
	}
	entry, err := right.Lstat(name)
	if err != nil {
		return false, err
	}
	return tenantfs.SameFile(entry, rightInfo), nil
}

func validateIdentity(id state.TenantIdentity) (state.TenantIdentity, error) {
	if id.UID <= 0 || id.GID <= 0 {
		return state.TenantIdentity{}, fmt.Errorf("migrate: tenant identity has invalid uid/gid")
	}
	if strings.TrimSpace(id.Username) == "" {
		return state.TenantIdentity{}, fmt.Errorf("migrate: tenant identity has empty username")
	}
	home, err := normalizeHomeDir(id.HomeDir)
	if err != nil {
		return state.TenantIdentity{}, err
	}
	id.HomeDir = home
	return id, nil
}

func normalizeHomeDir(home string) (string, error) {
	home = strings.TrimSpace(home)
	if home == "" {
		return "", fmt.Errorf("migrate: tenant home_dir is empty")
	}
	if !filepath.IsAbs(home) {
		return "", fmt.Errorf("migrate: tenant home_dir must be absolute (got %q)", home)
	}
	for _, r := range home {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("migrate: tenant home_dir contains a control character")
		}
	}
	home = filepath.Clean(home)
	if home == string(filepath.Separator) {
		return "", fmt.Errorf("migrate: tenant home_dir must not be filesystem root")
	}
	return home, nil
}

func safeSegment(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\:\x00") {
		return false
	}
	if strings.HasPrefix(name, ".") {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func legacyMaildirExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("stat legacy maildir %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("legacy maildir %s must not be a symlink", path)
	}
	if !info.IsDir() {
		return false, fmt.Errorf("legacy maildir %s is not a directory", path)
	}
	return true, nil
}

// hasMaildirLayout reports whether the mailbox m already has a Maildir with
// cur, new and tmp, walking to it from the tenant home without following a
// link at any step.
func hasMaildirLayout(homeDir string, m LegacyMaildir) (_ bool, err error) {
	home, err := tenantfs.OpenRoot(homeDir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open tenant home: %w", err)
	}
	defer func() { err = errors.Join(err, home.Close()) }()
	box, err := home.OpenPath(maildirName, m.Domain, m.LocalPart, maildirName)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open destination maildir: %w", err)
	}
	defer func() { err = errors.Join(err, box.Close()) }()
	for _, sub := range []string{"cur", "new", "tmp"} {
		subPath := filepath.Join(box.Path(), sub)
		info, err := box.Lstat(sub)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("stat destination maildir subdir %s: %w", subPath, err)
		}
		if info.IsSymlink() {
			return false, fmt.Errorf("destination maildir subdir %s must not be a symlink", subPath)
		}
		if !info.IsDir() {
			return false, fmt.Errorf("destination maildir subdir %s is not a directory", subPath)
		}
	}
	return true, nil
}
