package draftimap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"syscall"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// refsLockSuffix is appended to DraftBlobRefsFile to form the sidecar
// lockfile. A stable sidecar (instead of locking the data file
// directly) lets the writer atomically replace the data file without
// orphaning the lock.
const refsLockSuffix = ".lock"

// maxRefsFileBytes bounds how much of the ref index the agent reads or writes. The
// tenant can write the file; a real index holds a few hundred bytes per
// draft.
const maxRefsFileBytes = 16 << 20

// refsRecord is one entry in the on-disk
// .dav/.meta/draft-blob-refs.json index. The file is a JSON object
// keyed by draft_id; values carry the canonical revision plus the
// header previews the Index() call surfaces without re-fetching from
// IMAP.
//
// Fields:
//   - Revision    : "<uidvalidity>:<uid>" of the current IMAP message.
//   - Attachments : ordered list of SHA-256 hex hashes the draft body
//     references. Empty slice when the draft carries no attachments.
//   - Subject/ToPreview/CcPreview : truncated header previews stamped
//     by Save so Index() does not have to fetch the body. Optional.
//   - UpdatedAt   : RFC 3339 timestamp of the last Save that touched
//     this draft. Used by Index() to sort the recents list.
type refsRecord struct {
	Revision    string    `json:"revision"`
	Attachments []string  `json:"attachments"`
	UpdatedAt   time.Time `json:"updated_at"`
	Subject     string    `json:"subject,omitempty"`
	ToPreview   string    `json:"to_preview,omitempty"`
	CcPreview   string    `json:"cc_preview,omitempty"`
}

// refsIndex is the ref index reached through the tenant's .dav/.meta
// directory handle and held under its flock. The agent runs as root in a
// tree the tenant owns, so .meta is opened from the tenant home one entry
// at a time without following links, and the index and its lock are only
// ever opened, created or replaced relative to that handle.
type refsIndex struct {
	meta *tenantfs.Dir
	lock *os.File
	id   state.TenantIdentity
}

// openRefsIndex opens .dav/.meta and takes the ref index flock in mode,
// waiting no longer than ctx allows. With create, missing directories are
// created and every directory on the way is reconciled to mode 0700 and
// tenant ownership; without it, a missing directory satisfies
// errors.Is(err, fs.ErrNotExist).
func openRefsIndex(ctx context.Context, paths store.Paths, id state.TenantIdentity, mode int, create bool) (*refsIndex, error) {
	var (
		meta *tenantfs.Dir
		err  error
	)
	if create {
		meta, err = store.EnsureTenantDir(paths, id, store.DAVDir, store.MetaSubdir)
	} else {
		meta, err = store.OpenTenantDir(paths, store.DAVDir, store.MetaSubdir)
	}
	if err != nil {
		return nil, fmt.Errorf("dav/draftimap: open refs dir: %w", err)
	}
	lock, err := acquireRefsLock(ctx, meta, id, mode)
	if err != nil {
		return nil, errors.Join(err, meta.Close())
	}
	return &refsIndex{meta: meta, lock: lock, id: id}, nil
}

// release drops the flock and closes the handles.
func (x *refsIndex) release() error {
	if x == nil {
		return nil
	}
	return errors.Join(releaseRefsLock(x.lock), x.meta.Close())
}

// read loads the ref index. A missing file is an empty index; a link, a
// FIFO, any other non-regular file or one over maxRefsFileBytes is an
// error, found without blocking. The index is only ever changed by
// replacing it, never written through the inode found at its name, so a
// hard link planted there can at most be read, and must still parse as a
// ref index to have any effect.
func (x *refsIndex) read() (map[string]refsRecord, error) {
	runRefsHook("read")
	f, _, err := x.meta.OpenFile(store.DraftBlobRefsFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string]refsRecord{}, nil
		}
		return nil, fmt.Errorf("dav/draftimap: open refs file: %w", err)
	}
	defer f.Close() //nolint:errcheck // read-only cleanup; read errors are returned below.
	body, err := io.ReadAll(io.LimitReader(f, maxRefsFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("dav/draftimap: read refs file: %w", err)
	}
	if len(body) > maxRefsFileBytes {
		return nil, fmt.Errorf("dav/draftimap: refs file exceeds %d bytes", maxRefsFileBytes)
	}
	return decodeRefsFile(body)
}

// write atomically replaces the ref index with m: a new temporary file
// gets mode 0600 and the tenant's ownership through its descriptor, is
// synced and renamed over the index, whatever entry sits at that name.
func (x *refsIndex) write(m map[string]refsRecord) error {
	body, err := encodeRefsFile(m)
	if err != nil {
		return err
	}
	return x.replace(body)
}

// replace installs a body already checked by encodeRefsFile. Separating
// encoding from replacement lets callers reject an unwritable index before
// making any IMAP changes.
func (x *refsIndex) replace(body []byte) error {
	runRefsHook("write")
	err := x.meta.ReplaceFile(store.DraftBlobRefsFile, tenantfs.ReplaceOptions{
		TempPrefix: store.DraftBlobRefsFile + ".tmp-",
		Perm:       0o600,
		Chown:      func(f *os.File) error { return f.Chown(x.id.UID, x.id.GID) },
		Sync:       true,
	}, func(w io.Writer) error {
		_, err := w.Write(body)
		return err
	})
	if err != nil {
		return fmt.Errorf("dav/draftimap: replace refs file: %w", err)
	}
	return nil
}

// readRefs loads the current on-disk refs map under a shared flock so
// a parallel writer (this tenant, another agent process, the panel
// snapshot pass) cannot leave us with a half-written view. The shared
// flock is dropped before returning.
func (w *Wrapper) readRefs(ctx context.Context) (out map[string]refsRecord, err error) {
	x, err := openRefsIndex(ctx, w.paths, w.identity, syscall.LOCK_SH, true)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, x.release()) }()
	return x.read()
}

// lockRefsExclusive opens the ref index under an exclusive flock for a
// read-modify-write. The caller releases it.
func (w *Wrapper) lockRefsExclusive(ctx context.Context) (*refsIndex, error) {
	return openRefsIndex(ctx, w.paths, w.identity, syscall.LOCK_EX, true)
}

// writeRefsFile atomically replaces the refs file with m under the
// exclusive flock. The flock+temp-rename idiom defends against
// cross-process writers (one agent process, the panel snapshot reader, a
// manual operator).
func writeRefsFile(paths store.Paths, m map[string]refsRecord, id state.TenantIdentity) (err error) {
	x, err := openRefsIndex(context.Background(), paths, id, syscall.LOCK_EX, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, x.release()) }()
	return x.write(m)
}

// refsHook, when set by a test, runs at stage "read" right before the ref
// index is read and at stage "write" right before it is replaced: the
// windows in which a tenant can swap an entry for a link or a FIFO.
var refsHook func(stage string)

func runRefsHook(stage string) {
	if refsHook != nil {
		refsHook(stage)
	}
}

// encodeRefsFile produces stable JSON output (keys sorted) so a diff
// over the file across writes shows only the meaningful changes.
func encodeRefsFile(m map[string]refsRecord) ([]byte, error) {
	// Sort keys for deterministic output. json.Marshal of a map
	// sorts string keys already, but we copy into an ordered shape
	// to also normalise the inner attachments slice for callers that
	// hand us a non-canonical order.
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ordered := make(map[string]refsRecord, len(m))
	for _, k := range keys {
		rec := m[k]
		if rec.Attachments == nil {
			rec.Attachments = []string{}
		}
		ordered[k] = rec
	}
	body, err := json.MarshalIndent(ordered, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("dav/draftimap: marshal refs: %w", err)
	}
	if len(body)+1 > maxRefsFileBytes {
		return nil, fmt.Errorf("dav/draftimap: refs file exceeds %d bytes", maxRefsFileBytes)
	}
	return append(body, '\n'), nil
}

// decodeRefsFile is the inverse of encodeRefsFile. An existing empty file
// is corrupt, not proof of an empty index: writes always publish a complete
// JSON object by rename. Treating truncation as empty could delete live blobs.
func decodeRefsFile(body []byte) (map[string]refsRecord, error) {
	out := map[string]refsRecord{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("dav/draftimap: decode refs file: %w", err)
	}
	if out == nil {
		return nil, errors.New("dav/draftimap: refs file must contain a JSON object")
	}
	for k, rec := range out {
		if rec.Attachments == nil {
			rec.Attachments = []string{}
			out[k] = rec
		}
	}
	return out, nil
}

// acquireRefsLock takes an advisory flock on the sidecar lockfile in
// meta. Mirrors the recipient package's shape so the two locking domains
// (recipient history, draft refs) are independent and deadlock-free. The
// lockfile is opened or created without following a link, and only a
// lockfile this call created is handed to the tenant: an existing one may
// be a hard link to a file that must not change owner. The tenant can hold
// the lock indefinitely, so waiting for it stops when ctx ends.
func acquireRefsLock(ctx context.Context, meta *tenantfs.Dir, id state.TenantIdentity, mode int) (*os.File, error) {
	f, _, created, err := meta.OpenOrCreate(store.DraftBlobRefsFile+refsLockSuffix, 0o600)
	if err != nil {
		return nil, fmt.Errorf("dav/draftimap: open refs lock: %w", err)
	}
	if created {
		if err := f.Chown(id.UID, id.GID); err != nil {
			return nil, errors.Join(fmt.Errorf("dav/draftimap: chown refs lock %s: %w", f.Name(), err), f.Close())
		}
	}
	fd, err := safeFD(f)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if err := store.FlockContext(ctx, fd, mode); err != nil {
		return nil, errors.Join(fmt.Errorf("dav/draftimap: flock %s: %w", f.Name(), err), f.Close())
	}
	return f, nil
}

func releaseRefsLock(f *os.File) error {
	if f == nil {
		return nil
	}
	path := f.Name()
	fd, err := safeFD(f)
	if err != nil {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		return err
	}
	if err := syscall.Flock(fd, syscall.LOCK_UN); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		return fmt.Errorf("dav/draftimap: unlock refs lock %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("dav/draftimap: close refs lock %s: %w", path, err)
	}
	return nil
}

func safeFD(f *os.File) (int, error) {
	fd := f.Fd()
	if fd > uintptr(^uint(0)>>1) {
		return 0, fmt.Errorf("dav/draftimap: lock fd for %s overflows int", f.Name())
	}
	return int(fd), nil
}

// --- ref index reader for draftblobs.RefIndexReader ---

// RefIndexReader reads the per-tenant draft-blob-refs.json index and
// returns the union of every draft's attachment hashes. It satisfies
// draftblobs.RefIndexReader so the janitor sweep stops reaping a blob
// that is still pinned by a live draft.
type RefIndexReader struct {
	paths func(state.TenantIdentity) (store.Paths, error)
}

// PathsResolver maps a TenantIdentity to its resolved store.Paths.
// The production wiring passes a closure that delegates to
// store.PathsFor(id.HomeDir); tests inject the per-tempdir mapping
// they already built.
type PathsResolver func(state.TenantIdentity) (store.Paths, error)

// NewRefIndexReader constructs a reader. A nil resolver is reported
// by ReferencedBlobs; the production caller is expected to pass
// store.PathsFor wrapped in a closure.
func NewRefIndexReader(resolver PathsResolver) *RefIndexReader {
	return &RefIndexReader{paths: resolver}
}

// ReferencedBlobs returns the union of every draft's attachment
// hashes for the supplied tenant. An absent index file returns an
// empty set with no error; a corrupt one returns an error because the
// janitor must not silently delete blobs the index meant to keep.
func (r *RefIndexReader) ReferencedBlobs(ctx context.Context, id state.TenantIdentity) (out map[string]struct{}, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errors.New("dav/draftimap: nil ref index reader")
	}
	if r.paths == nil {
		return nil, errors.New("dav/draftimap: nil paths resolver")
	}
	paths, err := r.paths(id)
	if err != nil {
		return nil, fmt.Errorf("dav/draftimap: resolve paths for %s: %w", id.TenantID, err)
	}
	if paths.DraftBlobRefsFile == "" {
		return nil, errors.New("dav/draftimap: paths missing DraftBlobRefsFile")
	}
	// Read under a shared flock so a concurrent writer cannot serve us
	// a half-written file. A tenant whose .meta does not exist yet has
	// no drafts.
	x, err := openRefsIndex(ctx, paths, id, syscall.LOCK_SH, false)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]struct{}{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() {
		if releaseErr := x.release(); releaseErr != nil {
			out = nil
			err = errors.Join(err, releaseErr)
		}
	}()

	idx, err := x.read()
	if err != nil {
		return nil, err
	}
	union := make(map[string]struct{}, len(idx))
	for draftID, rec := range idx {
		if err := validateRefIndexRecord(draftID, rec); err != nil {
			return nil, err
		}
		for _, h := range rec.Attachments {
			union[h] = struct{}{}
		}
	}
	return union, nil
}

func validateRefIndexRecord(draftID string, rec refsRecord) error {
	if _, err := validateDraftID(draftID); err != nil {
		return fmt.Errorf("dav/draftimap: refs file draft_id invalid: %w", err)
	}
	if _, err := parseRevision(rec.Revision); err != nil {
		return fmt.Errorf("dav/draftimap: refs file revision invalid: %w", err)
	}
	if len(rec.Attachments) > maxAttachmentsPerDraft {
		return fmt.Errorf("dav/draftimap: refs file attachments exceed cap of %d", maxAttachmentsPerDraft)
	}
	for _, hash := range rec.Attachments {
		if err := store.ValidateBlobHash(hash); err != nil {
			return fmt.Errorf("dav/draftimap: refs file attachment hash invalid: %w", err)
		}
	}
	return nil
}
