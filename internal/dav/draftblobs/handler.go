// Package draftblobs serves per-tenant draft-attachment blobs over
// HTTP. Each blob is content-addressed by its SHA-256 hex digest and
// lives under `/home/<tenant>/.draft-blobs/<sha256>`. The handler is
// mounted under the agent's existing DAV listener (port 8843) and
// rides on the same Dovecot Basic auth + per-mailbox rate limiter
// chain; the resolved tenant identity is read from the request
// context via backend.AuthFromContext, so cross-tenant access is
// impossible — the path is always scoped to the authenticated
// mailbox's home directory.
//
// Routes:
//
//   - HEAD /api/drafts/blob/{sha256}  : 200 if present, 404 otherwise
//   - GET  /api/drafts/blob/{sha256}  : stream blob bytes, 404 otherwise
//   - PUT  /api/drafts/blob/{sha256}  : stream body to a temp file,
//     verify mid-stream SHA-256 against the URL segment, atomic
//     rename into place with mode 0600 owned by the tenant uid/gid.
//     Idempotent on the same hash; mismatched body returns 400.
//
// The handler NEVER trusts the URL hash as canonical: it always
// computes the SHA-256 of the streamed body and compares against the
// URL segment. A mismatch fails the upload with 400 and leaves no
// partial file on disk.
//
// Concurrency: each PUT takes a shared directory-level sweep lock plus
// an exclusive advisory flock on a per-blob sidecar lockfile so
// concurrent uploads of the same hash converge without losing data.
// The janitor takes the same directory-level lock exclusively, so it
// cannot race a concurrent PUT into deleting a fresh blob.
package draftblobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"syscall"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// RoutePrefix is the URL prefix the handler matches. The trailing
// slash form is what the listener mux uses; the canonical request
// path is `RoutePrefix + "<sha256>"`.
const RoutePrefix = "/api/drafts/blob/"

// maxBlobBytes caps a single draft blob upload. 50 MiB matches the
// outbound SMTP attachment cap webmail enforces in the panel; the
// agent rejects anything larger before it lands on disk.
const maxBlobBytes int64 = 50 * 1024 * 1024

// blobTempPrefix starts the name of an in-flight upload's temporary file.
// tenantfs appends 26 random characters, so two concurrent uploads of the
// same hash never collide even before the per-blob flock serialises them,
// and the janitor recognises and reaps stale ones by this prefix.
const blobTempPrefix = "blob-.tmp-"

// blobLockSuffix is appended to a blob path to form the per-blob
// sidecar lock. The lockfile lives next to the blob (same directory)
// so a future rename into place cannot orphan the lock.
const blobLockSuffix = ".lock"

// Handler answers HEAD/GET/PUT requests under RoutePrefix for the
// authenticated tenant. Construct with New.
type Handler struct {
	logger *slog.Logger
}

// Option customises the Handler.
type Option func(*Handler)

// WithLogger overrides the default discard logger. The handler logs
// every PUT and every error (without secrets) so a misbehaving client
// is visible in the agent's structured log.
func WithLogger(l *slog.Logger) Option {
	return func(h *Handler) {
		if l != nil {
			h.logger = l
		}
	}
}

// New builds a Handler. The handler reads the tenant identity from
// the request context (stamped by listener.AuthMiddleware) so it does
// not need any per-tenant constructor state.
func New(opts ...Option) *Handler {
	h := &Handler{
		logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// ServeHTTP routes a request to the per-method handler after
// resolving the tenant identity and the hash segment.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, RoutePrefix) {
		http.NotFound(w, r)
		return
	}
	id, err := backend.AuthFromContext(r.Context())
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	hash := strings.TrimPrefix(r.URL.Path, RoutePrefix)
	// Reject paths that contain anything beyond the hash itself; the
	// route is `RoutePrefix + <sha256>` with no nested segments.
	if hash == "" || strings.ContainsAny(hash, "/?#") {
		writeError(w, http.StatusBadRequest, "blob hash rejected")
		return
	}
	if err := store.ValidateBlobHash(hash); err != nil {
		// The error message NEVER includes the rejected hash because
		// the URL value is untrusted; we surface a fixed string so the
		// response body cannot echo whatever the caller sent.
		writeError(w, http.StatusBadRequest, "blob hash rejected")
		return
	}

	paths, err := store.PathsFor(id.HomeDir)
	if err != nil {
		h.logger.Error("draftblobs: resolve tenant paths", "tenant_id", id.TenantID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	switch r.Method {
	case http.MethodHead:
		h.serveHead(w, paths, id, hash)
	case http.MethodGet:
		h.serveGet(w, paths, id, hash)
	case http.MethodPut:
		h.servePut(w, r, paths, id, hash)
	default:
		w.Header().Set("Allow", "HEAD, GET, PUT")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handler) serveHead(w http.ResponseWriter, paths store.Paths, id state.TenantIdentity, hash string) {
	dir, err := openBlobsDir(paths)
	if errors.Is(err, fs.ErrNotExist) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err != nil {
		h.logger.Error("draftblobs: open blobs dir", "tenant_id", id.TenantID, "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer dir.Close() //nolint:errcheck // read-only handle; nothing was written through it.
	info, err := dir.Lstat(hash)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		h.logger.Error("draftblobs: head stat", "tenant_id", id.TenantID, "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if !info.IsRegular() {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if info.Size > maxBlobBytes {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) serveGet(w http.ResponseWriter, paths store.Paths, id state.TenantIdentity, hash string) {
	dir, err := openBlobsDir(paths)
	if errors.Is(err, fs.ErrNotExist) {
		http.NotFound(w, nil)
		return
	}
	if err != nil {
		h.logger.Error("draftblobs: open blobs dir", "tenant_id", id.TenantID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer dir.Close() //nolint:errcheck // read-only handle; nothing was written through it.
	f, info, err := dir.OpenFile(hash)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			http.NotFound(w, nil)
			return
		}
		h.logger.Error("draftblobs: open blob", "tenant_id", id.TenantID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer f.Close() //nolint:errcheck // read-only close; errors do not affect the response we already wrote.
	if info.Size > maxBlobBytes {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	// The tenant can grow the open file after Stat. Never stream beyond
	// the size announced in Content-Length, even if it keeps growing.
	if _, err := io.CopyN(w, f, info.Size); err != nil {
		// The status has already been committed; log and move on.
		h.logger.Warn("draftblobs: copy blob to response", "tenant_id", id.TenantID, "error", err)
	}
}

// servePut streams the request body into a temp file under the
// tenant's `.draft-blobs/` directory, computes the SHA-256 on the fly,
// and renames it into place only when the digest matches. A mismatch
// discards the temp file and returns 400.
func (h *Handler) servePut(w http.ResponseWriter, r *http.Request, paths store.Paths, id state.TenantIdentity, expectedHash string) {
	dir, err := ensureBlobsDir(paths, id)
	if err != nil {
		h.logger.Error("draftblobs: ensure blobs dir", "tenant_id", id.TenantID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil {
			h.logger.Warn("draftblobs: close blobs dir", "tenant_id", id.TenantID, "error", closeErr)
		}
	}()

	body := http.MaxBytesReader(w, r.Body, maxBlobBytes)
	defer body.Close() //nolint:errcheck // body is the request reader; close is informational.

	existed, written, err := putBlob(r.Context(), dir, id, expectedHash, body, maxBlobBytes, h.logger)
	var readErr *blobReadError
	switch {
	case err == nil:
	case errors.Is(err, ErrBlobHashMismatch):
		// Mismatch: deliberately reject without echoing either hash
		// because both values are derived from untrusted input.
		writeError(w, http.StatusBadRequest, "hash mismatch")
		return
	case errors.Is(err, ErrBlobSizeOverflow):
		writeError(w, http.StatusRequestEntityTooLarge, "blob too large")
		return
	case errors.As(err, &readErr):
		h.writeUploadReadError(w, id, readErr.err)
		return
	default:
		h.logger.Error("draftblobs: store blob", "tenant_id", id.TenantID, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusOK)
	if existed {
		// Already on disk and the request body matches. mtime is
		// intentionally not bumped: repeated puts cannot keep an
		// abandoned blob alive forever.
		h.logger.Info("draftblobs: verified existing upload", "tenant_id", id.TenantID, "size", written)
		return
	}
	h.logger.Info("draftblobs: uploaded", "tenant_id", id.TenantID, "size", written)
}

// blobHook, when set by a test, runs at stage "write" right before a blob
// is written and at stage "sweep" right before the janitor removes
// entries: the windows in which a tenant can swap the blobs directory for
// a link.
var blobHook func(stage string)

func runBlobHook(stage string) {
	if blobHook != nil {
		blobHook(stage)
	}
}

// blobReadError marks a failure to read the upload body, as opposed to a
// failure of the blob store itself.
type blobReadError struct {
	err error
}

func (e *blobReadError) Error() string { return "dav/draftblobs: stream blob: " + e.err.Error() }
func (e *blobReadError) Unwrap() error { return e.err }

// contextReader checks cancellation on both sides of each read. Its source
// must itself honor cancellation if Read can block (HTTP and gRPC do).
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (b contextReader) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := b.r.Read(p)
	// A reader may deliver its final bytes with EOF after cancellation.
	// Reject them before the writer can publish a cancelled upload.
	if ctxErr := b.ctx.Err(); ctxErr != nil {
		return n, ctxErr
	}
	return n, err
}

// uploadBody tags errors from the upload, but never local file read errors.
type uploadBody struct {
	r io.Reader
}

func (b uploadBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		return n, &blobReadError{err: err}
	}
	return n, err
}

// putBlob stores body as the blob hash in dir, the tenant's .draft-blobs
// directory, under the shared sweep lock and the blob's own lock. An
// existing blob that already hashes to hash is kept, and body is only
// drained and verified (alreadyExisted is true). Otherwise body goes to a
// new temporary file created without following links, is limited to
// maxSize, verified against hash, given mode 0600 and the tenant's
// ownership through its descriptor, synced and renamed over the blob name.
// Every failure leaves no temporary file. Errors are ErrBlobHashMismatch,
// ErrBlobSizeOverflow, a *blobReadError for the body, or a store failure.
func putBlob(ctx context.Context, dir *tenantfs.Dir, id state.TenantIdentity, hash string, body io.Reader, maxSize int64, logger *slog.Logger) (alreadyExisted bool, written int64, err error) {
	// Share the janitor's directory-level sweep lock so a sweep cannot
	// decide to remove an old blob while a PUT is validating or
	// replacing it.
	sweepLock, err := lockSweepShared(ctx, dir, id)
	if err != nil {
		return false, 0, err
	}
	defer func() {
		if unlockErr := closeFlock(sweepLock); unlockErr != nil && err == nil {
			err = fmt.Errorf("dav/draftblobs: release sweep lock: %w", unlockErr)
		}
	}()
	lock, err := lockBlob(ctx, dir, hash, id)
	if err != nil {
		return false, 0, err
	}
	defer func() {
		if unlockErr := closeFlock(lock); unlockErr != nil && err == nil {
			err = fmt.Errorf("dav/draftblobs: release blob lock: %w", unlockErr)
		}
	}()

	body = uploadBody{r: contextReader{ctx: ctx, r: body}}
	// Existing valid blobs are still body validators, not blind
	// acknowledgements: a second upload with wrong bytes must not
	// succeed just because a file with the requested hash is on disk.
	// A corrupt existing blob is replaced.
	info, err := dir.Lstat(hash)
	switch {
	case err == nil && info.IsRegular():
		matches, err := blobMatchesHash(ctx, dir, hash)
		if err != nil {
			return false, 0, fmt.Errorf("dav/draftblobs: verify existing blob: %w", err)
		}
		if matches {
			actualHash, drained, err := drainAndHash(body, maxSize)
			if err != nil {
				return false, drained, err
			}
			if actualHash != hash {
				return false, drained, ErrBlobHashMismatch
			}
			return true, drained, ctx.Err()
		}
		if logger != nil {
			logger.Warn("draftblobs: replacing corrupt existing blob", "tenant_id", id.TenantID)
		}
	case err == nil:
		return false, 0, fmt.Errorf("dav/draftblobs: blob %s is not a regular file", hash)
	case !errors.Is(err, fs.ErrNotExist):
		return false, 0, fmt.Errorf("dav/draftblobs: lstat existing blob: %w", err)
	}

	runBlobHook("write")
	err = dir.ReplaceFile(hash, tenantfs.ReplaceOptions{
		TempPrefix: blobTempPrefix,
		Perm:       0o600,
		Chown:      func(f *os.File) error { return f.Chown(id.UID, id.GID) },
		Sync:       true,
	}, func(w io.Writer) error {
		hasher := sha256.New()
		n, err := io.Copy(io.MultiWriter(w, hasher), io.LimitReader(body, maxSize+1))
		written = n
		if err != nil {
			return err
		}
		if n > maxSize {
			return ErrBlobSizeOverflow
		}
		if hex.EncodeToString(hasher.Sum(nil)) != hash {
			return ErrBlobHashMismatch
		}
		return ctx.Err()
	})
	if err != nil {
		return false, written, fmt.Errorf("dav/draftblobs: store blob: %w", err)
	}
	return false, written, nil
}

func blobMatchesHash(ctx context.Context, dir *tenantfs.Dir, hash string) (bool, error) {
	f, info, err := dir.OpenFile(hash)
	if err != nil {
		return false, err
	}
	defer f.Close() //nolint:errcheck // read-only close; read errors are returned by Copy.
	if info.Size > maxBlobBytes {
		return false, nil
	}
	// Inspect at most the opened size plus one byte. A tenant appending
	// to this file must not keep the upload and sweep locks held forever.
	actualHash, read, err := drainAndHash(contextReader{ctx: ctx, r: f}, info.Size)
	if errors.Is(err, ErrBlobSizeOverflow) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("dav/draftblobs: hash existing blob: %w", err)
	}
	return read == info.Size && actualHash == hash, nil
}

func (h *Handler) writeUploadReadError(w http.ResponseWriter, id state.TenantIdentity, err error) {
	// MaxBytesReader returns a *http.MaxBytesError on overflow.
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeError(w, http.StatusRequestEntityTooLarge, "blob too large")
		return
	}
	h.logger.Error("draftblobs: stream upload", "tenant_id", id.TenantID, "error", err)
	writeError(w, http.StatusBadRequest, "upload failed")
}

// ensureBlobsDir opens the tenant's `.draft-blobs/` directory from the
// tenant home without following links, creating it when missing, and
// reconciles it to mode 0700 and tenant ownership through its descriptor.
// Provisioning ordinarily seeds it, but a first upload may land before the
// provisioner ran.
func ensureBlobsDir(paths store.Paths, id state.TenantIdentity) (*tenantfs.Dir, error) {
	dir, err := store.EnsureTenantDir(paths, id, store.DraftBlobsDir)
	if err != nil {
		return nil, fmt.Errorf("dav/draftblobs: ensure blobs dir: %w", err)
	}
	return dir, nil
}

// openBlobsDir opens the tenant's existing `.draft-blobs/` directory from
// the tenant home without following links. A missing directory satisfies
// errors.Is(err, fs.ErrNotExist).
func openBlobsDir(paths store.Paths) (*tenantfs.Dir, error) {
	dir, err := store.OpenTenantDir(paths, store.DraftBlobsDir)
	if err != nil {
		return nil, fmt.Errorf("dav/draftblobs: open blobs dir: %w", err)
	}
	return dir, nil
}

// lockBlob acquires an exclusive advisory flock on the blob's sidecar
// lockfile in dir. Waiting callers stop when their context is cancelled.
func lockBlob(ctx context.Context, dir *tenantfs.Dir, hash string, id state.TenantIdentity) (*os.File, error) {
	return lockFile(ctx, dir, hash+blobLockSuffix, id, syscall.LOCK_EX)
}

// lockFile takes an advisory flock in mode on the lockfile name in dir.
// The lockfile is opened or created without following a link, and only a
// lockfile this call created is handed to the tenant: an existing one may
// be a hard link to a file that must not change owner.
func lockFile(ctx context.Context, dir *tenantfs.Dir, name string, id state.TenantIdentity, mode int) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, _, created, err := dir.OpenOrCreate(name, 0o600)
	if err != nil {
		return nil, fmt.Errorf("dav/draftblobs: open lock %s: %w", name, err)
	}
	if created {
		if err := f.Chown(id.UID, id.GID); err != nil {
			return nil, errors.Join(fmt.Errorf("dav/draftblobs: chown lock %s: %w", f.Name(), err), f.Close())
		}
	}
	fd, err := safeFD(f)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if err := store.FlockContext(ctx, fd, mode); err != nil {
		return nil, errors.Join(fmt.Errorf("dav/draftblobs: flock %s: %w", f.Name(), err), f.Close())
	}
	return f, nil
}

func closeFlock(f *os.File) error {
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
		return fmt.Errorf("dav/draftblobs: unlock %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("dav/draftblobs: close lock %s: %w", path, err)
	}
	return nil
}

func safeFD(f *os.File) (int, error) {
	fd := f.Fd()
	if fd > uintptr(^uint(0)>>1) {
		return 0, fmt.Errorf("dav/draftblobs: lock fd for %s overflows int", f.Name())
	}
	return int(fd), nil
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, msg, status)
}
