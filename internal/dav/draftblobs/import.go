// import.go exposes a non-HTTP entrypoint to the draft-blob writer so
// the mTLS-only Phase 7-B4 migrator import service can ship legacy
// `webmail_upload` blobs into the agent's `.draft-blobs/<sha256>`
// store through the same atomic-rename + flock + hash-verify shape
// the runtime PUT handler enforces.

package draftblobs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// ErrBlobHashMismatch is returned by WriteBlob when the streamed body
// hashes to a value that does not match the expected SHA-256. The
// migrator translates this into a FailedPrecondition at the RPC
// boundary so the operator's ledger row stays at the failing cursor.
var ErrBlobHashMismatch = errors.New("dav/draftblobs: blob hash mismatch")

// ErrBlobSizeOverflow is returned when the streamed body exceeds the
// supplied maxSize (at most maxBlobBytes, the default). Mirrors
// the runtime PUT path's 413 response.
var ErrBlobSizeOverflow = errors.New("dav/draftblobs: blob size overflow")

// WriteBlob imports a single draft attachment blob into the
// authenticated tenant's `.draft-blobs/<sha256>` store through the same
// path the runtime PUT handler takes (putBlob): the body is streamed
// through a temp file in that directory, the SHA-256 is computed
// mid-stream, and the temp file is atomically renamed into place on
// success. Idempotency:
//
//   - If a blob with the same SHA-256 already exists on disk and its
//     contents hash to the expected value, the body is still drained
//     and hashed (so a request that ships wrong bytes is still
//     rejected) and alreadyExisted=true is returned with no on-disk
//     write.
//   - If an existing blob is corrupt (hash mismatch), the corrupt
//     file is replaced by the freshly-written tmp.
//   - A streamed body whose computed hash does not match expectedHash
//     returns ErrBlobHashMismatch without leaving partial data.
//   - A streamed body that exceeds maxSize returns ErrBlobSizeOverflow.
//
// maxSize may lower the service's 50 MiB cap. Non-positive values and values
// above that cap use the service cap. The body reader must honor ctx while
// blocked; lock waits and reads between chunks also check cancellation.
//
// The caller MUST resolve paths via store.PathsFor for the tenant's
// home directory; this function does not re-validate ownership.
func WriteBlob(ctx context.Context, paths store.Paths, id state.TenantIdentity, expectedHash string, body io.Reader, maxSize int64) (alreadyExisted bool, written int64, err error) {
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	if body == nil {
		return false, 0, errors.New("dav/draftblobs: body reader is nil")
	}
	if err := store.ValidateBlobHash(expectedHash); err != nil {
		return false, 0, fmt.Errorf("dav/draftblobs: invalid blob hash: %w", err)
	}
	if maxSize <= 0 || maxSize > maxBlobBytes {
		maxSize = maxBlobBytes
	}
	if id.TenantID == "" || id.HomeDir == "" {
		return false, 0, errors.New("dav/draftblobs: tenant identity required")
	}

	dir, err := ensureBlobsDir(paths, id)
	if err != nil {
		return false, 0, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	return putBlob(ctx, dir, id, expectedHash, body, maxSize, nil)
}

// drainAndHash consumes the body fully and returns its SHA-256 + the
// byte count without writing to disk. Used by putBlob when the
// target blob already exists with a matching hash: the caller still
// has to verify the streamed body, but we save the temp-file
// round-trip when the on-disk copy is good.
func drainAndHash(body io.Reader, maxSize int64) (string, int64, error) {
	hasher := sha256.New()
	read, err := io.Copy(hasher, io.LimitReader(body, maxSize+1))
	if err != nil {
		return "", read, fmt.Errorf("dav/draftblobs: stream existing-blob verify: %w", err)
	}
	if read > maxSize {
		return "", read, ErrBlobSizeOverflow
	}
	return hex.EncodeToString(hasher.Sum(nil)), read, nil
}
