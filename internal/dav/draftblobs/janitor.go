package draftblobs

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// DefaultSweepInterval is how often the janitor wakes up to scan
// every tenant's `.draft-blobs/`. 24h matches the blob retention
// window: a blob older than 24h that no current draft references is
// considered abandoned and removed.
const DefaultSweepInterval = 24 * time.Hour

// DefaultBlobMaxAge is the floor below which a blob is always kept,
// regardless of reference state. This window covers the case where a
// draft creation lands the blob on disk before the index file that
// would reference it; the agent must not race ahead and delete the
// blob in that gap.
const DefaultBlobMaxAge = 24 * time.Hour

// DefaultLockWait bounds how long one tenant's sweep waits for its sweep
// lock and draft ref index. The tenant can hold either lock, so a tenant
// still locked after this long is skipped for the pass and the sweep moves
// on to the next one.
const DefaultLockWait = 30 * time.Second

// sweepLockName is the lockfile in `.draft-blobs/` the janitor takes
// for the duration of its sweep so a PUT in flight cannot lose to the
// janitor reading a stale directory listing and deciding an in-progress
// blob is abandoned.
const sweepLockName = ".sweep.lock"

// TenantLister enumerates the tenants the janitor should sweep. The
// production wiring iterates the state store's tenant identity bucket;
// tests inject a stub.
type TenantLister interface {
	ListTenants(ctx context.Context) ([]state.TenantIdentity, error)
}

// RefIndexReader returns the set of blob hashes the supplied tenant's
// drafts currently reference. Production wires draftimap.RefIndexReader,
// which reads the per-tenant `.dav/.meta/draft-blob-refs.json` index;
// tests inject a fake. An error means the references are unknown, and
// the janitor then removes nothing for that tenant.
type RefIndexReader interface {
	ReferencedBlobs(ctx context.Context, id state.TenantIdentity) (map[string]struct{}, error)
}

// JanitorConfig wires the janitor. Tenants and RefIndex are required;
// MaxAge, Interval, LockWait, Now and Logger default when zero.
type JanitorConfig struct {
	Tenants  TenantLister
	RefIndex RefIndexReader
	// MaxAge controls how old a blob must be before it becomes
	// eligible for removal. Defaults to DefaultBlobMaxAge.
	MaxAge time.Duration
	// Interval controls how often the sweep runs. Defaults to
	// DefaultSweepInterval.
	Interval time.Duration
	// LockWait bounds each tenant's wait for its locks. Defaults to
	// DefaultLockWait.
	LockWait time.Duration
	// Now overrides the wall clock; tests pin it for deterministic age
	// math.
	Now func() time.Time
	// Logger is the structured logger; nil falls back to a discard
	// handler so the janitor is silent in tests.
	Logger *slog.Logger
}

// Janitor is the background sweeper. Start spawns the loop; Stop (via
// context cancel) drains it.
type Janitor struct {
	cfg JanitorConfig
}

// NewJanitor builds a Janitor. The constructor validates the wiring;
// the loop itself only starts when Run is invoked.
func NewJanitor(cfg JanitorConfig) (*Janitor, error) {
	if cfg.Tenants == nil {
		return nil, errors.New("dav/draftblobs: janitor tenant lister required")
	}
	if cfg.RefIndex == nil {
		return nil, errors.New("dav/draftblobs: janitor ref index required")
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = DefaultBlobMaxAge
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultSweepInterval
	}
	if cfg.LockWait <= 0 {
		cfg.LockWait = DefaultLockWait
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewJSONHandler(discardWriter{}, nil))
	}
	return &Janitor{cfg: cfg}, nil
}

// Run loops until ctx is cancelled. The first sweep fires immediately
// so an agent restart does not have to wait one Interval before
// reclaiming disk.
func (j *Janitor) Run(ctx context.Context) {
	if j == nil {
		return
	}
	// Fire one sweep on start so disk is reclaimed promptly after a
	// daemon restart.
	if err := j.SweepOnce(ctx); err != nil {
		j.cfg.Logger.Warn("draftblobs janitor: initial sweep", "error", err)
	}
	ticker := time.NewTicker(j.cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := j.SweepOnce(ctx); err != nil {
				j.cfg.Logger.Warn("draftblobs janitor: sweep", "error", err)
			}
		}
	}
}

// SweepOnce runs a single pass over every tenant. The method is
// exported so an operator can trigger a sweep out-of-band (e.g. via a
// future debug RPC) and the tests can drive the same code path.
func (j *Janitor) SweepOnce(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tenants, err := j.cfg.Tenants.ListTenants(ctx)
	if err != nil {
		return fmt.Errorf("dav/draftblobs: list tenants: %w", err)
	}
	now := j.cfg.Now()
	var sweepErr error
	for _, id := range tenants {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := j.sweepTenant(ctx, id, now); err != nil {
			j.cfg.Logger.Warn("draftblobs janitor: tenant sweep", "tenant_id", id.TenantID, "error", err)
			sweepErr = errors.Join(sweepErr, fmt.Errorf("tenant %s: %w", id.TenantID, err))
		}
	}
	return sweepErr
}

func (j *Janitor) sweepTenant(ctx context.Context, id state.TenantIdentity, now time.Time) (err error) {
	paths, err := store.PathsFor(id.HomeDir)
	if err != nil {
		return fmt.Errorf("paths: %w", err)
	}
	// The directory is opened from the tenant home without following
	// links, and every entry below is inspected and removed through this
	// handle, so a link swapped in for it later cannot redirect a removal.
	dir, err := openBlobsDir(paths)
	if errors.Is(err, fs.ErrNotExist) {
		// First-request case: the provisioner has not seeded the
		// directory yet. Nothing to sweep.
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()

	// Hold the directory-level sweep lock so an in-flight PUT cannot
	// race a delete decision based on a stale directory listing. A draft
	// save holds it shared from checking its blobs until its references
	// are written (HoldBlobs), so references read under it are complete
	// for every blob the sweep can still see. Both lock waits are
	// bounded so a tenant holding a lock only skips its own sweep.
	lockCtx, cancel := context.WithTimeout(ctx, j.cfg.LockWait)
	defer cancel()
	lock, err := lockSweep(lockCtx, dir, id)
	if err != nil {
		return err
	}
	defer func() {
		if unlockErr := closeFlock(lock); unlockErr != nil {
			j.cfg.Logger.Warn("draftblobs janitor: release sweep lock", "tenant_id", id.TenantID, "error", unlockErr)
		}
	}()

	refs, err := j.cfg.RefIndex.ReferencedBlobs(lockCtx, id)
	if err != nil {
		return fmt.Errorf("ref index: %w", err)
	}

	names, err := dir.ReadDirNames()
	if err != nil {
		return fmt.Errorf("read blobs dir: %w", err)
	}
	runBlobHook("sweep")

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Skip sidecar lockfiles and the sweep lock itself.
		if strings.HasSuffix(name, blobLockSuffix) {
			continue
		}
		info, err := dir.Lstat(name)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				j.cfg.Logger.Warn("draftblobs janitor: stat entry", "tenant_id", id.TenantID, "name", name, "error", err)
			}
			continue
		}
		if !info.IsRegular() {
			// Links and other special files should never appear here;
			// leave them alone so an operator notices.
			continue
		}
		// Temp files in flight: stale ones older than the cap get reaped
		// so a crashed upload does not pin disk indefinitely, while a
		// concurrent upload keeps its fresh one.
		if strings.HasPrefix(name, blobTempPrefix) {
			if now.Sub(info.ModTime) > j.cfg.MaxAge {
				j.remove(dir, id, name)
			}
			continue
		}
		// Strict shape check: anything that does not look like a
		// SHA-256 hex digest is ignored (defence in depth; the handler
		// rejects them on the way in, but the janitor should not
		// touch unknown files either).
		if err := store.ValidateBlobHash(name); err != nil {
			continue
		}
		if _, referenced := refs[name]; referenced {
			continue
		}
		if now.Sub(info.ModTime) <= j.cfg.MaxAge {
			continue
		}
		if !j.remove(dir, id, name) {
			continue
		}
		// Also drop the per-blob sidecar lock so the dir does not
		// collect orphaned `.lock` files.
		j.remove(dir, id, name+blobLockSuffix)
	}
	return nil
}

// remove unlinks name from dir, logging a failure. A name that is already
// gone counts as removed.
func (j *Janitor) remove(dir *tenantfs.Dir, id state.TenantIdentity, name string) bool {
	if err := dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		j.cfg.Logger.Warn("draftblobs janitor: remove entry", "tenant_id", id.TenantID, "name", name, "error", err)
		return false
	}
	return true
}

// ErrBlobMissing reports an attachment hash with no blob on disk.
var ErrBlobMissing = errors.New("dav/draftblobs: blob missing")

// HoldBlobs takes the tenant's sweep lock shared and checks that a blob is
// on disk for every hash. Until release runs the janitor cannot remove any
// of them, so a caller can record references to them first: the janitor
// reads references only under the exclusive sweep lock. A hash with no
// regular file satisfies errors.Is(err, ErrBlobMissing). The wait for the
// lock ends with ctx. No hashes take no lock.
func HoldBlobs(ctx context.Context, paths store.Paths, id state.TenantIdentity, hashes []string) (release func() error, err error) {
	if len(hashes) == 0 {
		return func() error { return nil }, nil
	}
	dir, err := openBlobsDir(paths)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrBlobMissing
	}
	if err != nil {
		return nil, err
	}
	lock, err := lockSweepShared(ctx, dir, id)
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	release = func() error { return errors.Join(closeFlock(lock), dir.Close()) }
	for _, hash := range hashes {
		if err := store.ValidateBlobHash(hash); err != nil {
			return nil, errors.Join(err, release())
		}
		info, err := dir.Lstat(hash)
		switch {
		case errors.Is(err, fs.ErrNotExist), err == nil && !info.IsRegular():
			return nil, errors.Join(ErrBlobMissing, release())
		case err != nil:
			return nil, errors.Join(fmt.Errorf("dav/draftblobs: stat blob: %w", err), release())
		}
	}
	return release, nil
}

func lockSweep(ctx context.Context, dir *tenantfs.Dir, id state.TenantIdentity) (*os.File, error) {
	return lockFile(ctx, dir, sweepLockName, id, syscall.LOCK_EX)
}

func lockSweepShared(ctx context.Context, dir *tenantfs.Dir, id state.TenantIdentity) (*os.File, error) {
	return lockFile(ctx, dir, sweepLockName, id, syscall.LOCK_SH)
}

// StateTenantLister adapts the agent's *state.Store to TenantLister
// by iterating the TenantIdentityBucket. The janitor uses this in
// production wiring; tests inject a stub.
type StateTenantLister struct {
	store *state.Store
}

// NewStateTenantLister builds the production lister.
func NewStateTenantLister(s *state.Store) *StateTenantLister {
	return &StateTenantLister{store: s}
}

// ListTenants iterates every TenantIdentity row in the agent state
// store via ForEachTenantIdentity. Rows that fail validation (zero
// uid/gid, missing home) cannot reach the callback because the state
// store rejects them earlier; the janitor still defends against
// future drift by checking the basics before queuing a sweep.
func (l *StateTenantLister) ListTenants(ctx context.Context) ([]state.TenantIdentity, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if l == nil || l.store == nil {
		return nil, errors.New("dav/draftblobs: state store is nil")
	}
	var out []state.TenantIdentity
	err := l.store.ForEachTenantIdentity(func(id state.TenantIdentity) error {
		if id.UID <= 0 || id.GID <= 0 || strings.TrimSpace(id.HomeDir) == "" {
			return nil
		}
		out = append(out, id)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("dav/draftblobs: list tenant identities: %w", err)
	}
	return out, nil
}

// discardWriter is the io.Writer the default logger writes to.
type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
