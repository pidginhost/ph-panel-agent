package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// Default collection names seeded on first read. Apple Calendar /
// Apple Contacts / Thunderbird / DAVx5 all expect a non-empty
// collection list during their initial PROPFIND.
const (
	DefaultCalendarSlug    = "default"
	DefaultAddressbookSlug = "contacts"
)

// beforeReconcile, when set by a test, runs after an entry was opened and
// before its mode and owner are set: the window in which a tenant can swap
// the entry for a link.
var beforeReconcile func(path string)

func runBeforeReconcile(path string) {
	if beforeReconcile != nil {
		beforeReconcile(path)
	}
}

// EnsureDAVRoot creates the per-tenant DAV subtree under tenant home
// if missing and seeds the default collections. The function is
// idempotent: every missing directory is created and every existing
// node is reconciled to the private mode and tenant ownership.
//
// The supplied tenant identity carries the cleaned home directory
// and uid/gid resolved by the system provisioner. EnsureDAVRoot
// chowns each node to (uid, gid) so subsequent Dovecot process
// activity sees the tree owned by the tenant.
//
// It runs as root in a tree the tenant owns. The tenant home is the only
// path opened by name; every entry below it is reached one at a time
// without following links (internal/tenantfs), and modes and owners are
// set through the descriptor the entry was opened with, so a link swapped
// in after a check is never touched.
func EnsureDAVRoot(ctx context.Context, id state.TenantIdentity) (_ Paths, err error) {
	if err := ctx.Err(); err != nil {
		return Paths{}, err
	}
	if err := validateProvisionIdentity(id); err != nil {
		return Paths{}, err
	}
	paths, err := PathsFor(id.HomeDir)
	if err != nil {
		return Paths{}, err
	}
	home, err := tenantfs.OpenRoot(paths.TenantHome)
	if err != nil {
		return Paths{}, fmt.Errorf("dav/store: open tenant home: %w", err)
	}
	defer func() { err = errors.Join(err, home.Close()) }()

	dav, err := ensureTenantDir(home, DAVDir, id)
	if err != nil {
		return Paths{}, err
	}
	defer func() { err = errors.Join(err, dav.Close()) }()
	for _, c := range []struct{ subdir, slug string }{
		{CalendarsSubdir, DefaultCalendarSlug},
		{AddressbooksSubdir, DefaultAddressbookSlug},
	} {
		if err := ensureCollections(dav, c.subdir, c.slug, id); err != nil {
			return Paths{}, err
		}
	}
	if err := ensureTenantDirOnly(dav, MetaSubdir, id); err != nil {
		return Paths{}, err
	}
	if err := ensureTenantDirOnly(home, DraftBlobsDir, id); err != nil {
		return Paths{}, err
	}
	if err := EnsureRecipientHistory(ctx, dav, id); err != nil {
		return Paths{}, err
	}
	return paths, nil
}

// OpenCollections opens .dav/<subdir> below the tenant home without
// following links. Callers resolve and change collections relative to the
// returned directory, which they close.
func OpenCollections(paths Paths, subdir string) (*tenantfs.Dir, error) {
	return OpenTenantDir(paths, DAVDir, subdir)
}

// OpenTenantDir opens the directory reached from the tenant home through
// names, one entry at a time without following links. A missing entry
// satisfies errors.Is(err, fs.ErrNotExist). The caller closes the result.
func OpenTenantDir(paths Paths, names ...string) (dir *tenantfs.Dir, err error) {
	home, err := tenantfs.OpenRoot(paths.TenantHome)
	if err != nil {
		return nil, fmt.Errorf("dav/store: open tenant home: %w", err)
	}
	defer func() {
		if closeErr := home.Close(); closeErr != nil {
			err = errors.Join(err, closeErr, dir.Close())
			dir = nil
		}
	}()
	dir, err = home.OpenPath(names...)
	if err != nil {
		return nil, fmt.Errorf("dav/store: open %s: %w", filepath.Join(names...), err)
	}
	return dir, nil
}

// EnsureTenantDir opens the directory reached from the tenant home through
// names, creating missing entries, and gives every entry it walks mode 0700
// and the tenant's ownership through its descriptor, as EnsureDAVRoot does.
// The home itself is left as it is. The caller closes the result.
func EnsureTenantDir(paths Paths, id state.TenantIdentity, names ...string) (dir *tenantfs.Dir, err error) {
	if err := validateProvisionIdentity(id); err != nil {
		return nil, err
	}
	home, err := tenantfs.OpenRoot(paths.TenantHome)
	if err != nil {
		return nil, fmt.Errorf("dav/store: open tenant home: %w", err)
	}
	defer func() {
		if closeErr := home.Close(); closeErr != nil {
			err = errors.Join(err, closeErr, dir.Close())
			dir = nil
		}
	}()
	dir, err = home.EnsurePath(0o700, func(d *tenantfs.Dir) error { return reconcileTenantDir(d, id) }, names...)
	if err != nil {
		return nil, fmt.Errorf("dav/store: ensure %s: %w", filepath.Join(names...), err)
	}
	return dir, nil
}

// SeedCollection creates the collection slug in parent, a calendars or
// addressbooks directory, when it is missing, and reconciles it to the
// private mode and tenant ownership through its own descriptor. MKCALENDAR,
// MKCOL and the migration imports share it with EnsureDAVRoot's default
// collections.
func SeedCollection(parent *tenantfs.Dir, slug string, id state.TenantIdentity) error {
	if err := ValidateSlug(slug); err != nil {
		return err
	}
	return ensureTenantDirOnly(parent, slug, id)
}

// ensureCollections reconciles the collections directory subdir in dav and
// seeds its default collection slug through the same handle.
func ensureCollections(dav *tenantfs.Dir, subdir, slug string, id state.TenantIdentity) (err error) {
	dir, err := ensureTenantDir(dav, subdir, id)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	return SeedCollection(dir, slug, id)
}

// ensureTenantDirOnly is ensureTenantDir for a caller that does not use the
// directory afterwards.
func ensureTenantDirOnly(parent *tenantfs.Dir, name string, id state.TenantIdentity) error {
	dir, err := ensureTenantDir(parent, name, id)
	if err != nil {
		return err
	}
	return dir.Close()
}

// ensureTenantDir opens the directory name in parent, creating it with mode
// 0700 when missing, and reconciles it with reconcileTenantDir. The caller
// closes the result.
func ensureTenantDir(parent *tenantfs.Dir, name string, id state.TenantIdentity) (*tenantfs.Dir, error) {
	dir, err := parent.EnsureDir(name, 0o700)
	if err != nil {
		return nil, fmt.Errorf("dav/store: create %s: %w", filepath.Join(parent.Path(), name), err)
	}
	if err := reconcileTenantDir(dir, id); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return dir, nil
}

// reconcileTenantDir gives dir mode 0700 and the tenant's ownership through
// its descriptor. A directory cannot be hard-linked, so the descriptor
// names only this entry.
func reconcileTenantDir(dir *tenantfs.Dir, id state.TenantIdentity) error {
	runBeforeReconcile(dir.Path())
	if err := dir.Chmod(0o700); err != nil {
		return fmt.Errorf("dav/store: chmod %s: %w", dir.Path(), err)
	}
	if err := dir.EnsureOwner(id.UID, id.GID); err != nil {
		return fmt.Errorf("dav/store: chown %s: %w", dir.Path(), err)
	}
	return nil
}

// EnsureRecipientHistory creates the recipient history file in dav, the
// tenant's .dav directory, when it is missing and reconciles it to mode 0600
// and tenant ownership. Mode
// and owner go through the descriptor, and only onto a file this call
// created or one the tenant already owns: any other file at that name may
// be a hard link to a file the tenant must not get, so it is replaced with
// a new empty file instead of changed in place.
// Reconciliation takes the recipient recorder's sidecar lock before opening
// the file, so concurrent provisioners cannot mistake an incomplete ownership
// handoff for a foreign file or replace history while the recorder appends.
// Callers must not already hold that lock.
func EnsureRecipientHistory(ctx context.Context, dav *tenantfs.Dir, id state.TenantIdentity) (err error) {
	lock, err := lockFile(ctx, dav, RecipientHistoryFile+".lock", syscall.LOCK_EX, func(f *os.File) error {
		return f.Chown(id.UID, id.GID)
	})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeFileLock(lock)) }()

	f, info, created, err := dav.OpenOrCreate(RecipientHistoryFile, 0o600)
	if err != nil {
		return fmt.Errorf("dav/store: open %s: %w", filepath.Join(dav.Path(), RecipientHistoryFile), err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	runBeforeReconcile(f.Name())
	if !created && info.UID != id.UID {
		err := dav.ReplaceFile(RecipientHistoryFile, tenantfs.ReplaceOptions{
			TempPrefix: RecipientHistoryFile + ".tmp-",
			Perm:       0o600,
			Chown:      func(tmp *os.File) error { return tmp.Chown(id.UID, id.GID) },
		}, func(io.Writer) error { return nil })
		if err != nil {
			return fmt.Errorf("dav/store: replace %s: %w", f.Name(), err)
		}
		return nil
	}
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("dav/store: chmod %s: %w", f.Name(), err)
	}
	if info.UID != id.UID || info.GID != id.GID {
		if err := f.Chown(id.UID, id.GID); err != nil {
			return fmt.Errorf("dav/store: chown %s: %w", f.Name(), err)
		}
	}
	return nil
}

func validateProvisionIdentity(id state.TenantIdentity) error {
	if id.UID <= 0 || id.GID <= 0 {
		return fmt.Errorf("dav/store: tenant identity uid/gid must be positive (got uid=%d gid=%d)", id.UID, id.GID)
	}
	if id.HomeDir == "" {
		return errors.New("dav/store: tenant identity home_dir is empty")
	}
	if !filepath.IsAbs(id.HomeDir) {
		return fmt.Errorf("dav/store: tenant identity home_dir %q must be absolute", id.HomeDir)
	}
	return nil
}
