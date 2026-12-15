package staging

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Chunk is one piece of an upload stream. Only the first chunk's StagingID,
// TenantID and MaxBytes are read: the slot and its ceiling are resolved once
// per stream.
type Chunk struct {
	StagingID, TenantID string
	// Offset is where Data goes in the archive; MaxBytes bounds the finished
	// archive, zero for no bound beyond the free space.
	Offset, MaxBytes uint64
	Data             []byte
}

// writeArchiveChunk places data at offset in the staged archive, refusing a
// chunk that would carry the archive past ceiling. A repeated offset overwrites
// in place, so an upload resumed after a dropped stream replays its last chunk
// without duplicating it. A gap is refused: a hole in the middle of a tarball
// is silent corruption, not a recoverable state.
//
// The ceiling is what keeps an upload from filling the node's staging
// filesystem: offset and length both come from the caller, and without a bound
// one job can write as far past the end of the file as it likes.
func writeArchiveChunk(path string, offset uint64, data []byte, ceiling uint64) (uint64, error) {
	end := offset + uint64(len(data))
	if end > ceiling {
		return 0, refuse(ErrNoRoom, codes.ResourceExhausted,
			"a chunk ending at %d bytes passes the %d bytes this upload was allowed", end, ceiling)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 -- path is the agent-owned staging archive, never caller-supplied
	if err != nil {
		return 0, status.Errorf(codes.Internal, "open staged archive: %v", err)
	}
	defer f.Close() //nolint:errcheck

	info, err := f.Stat()
	if err != nil {
		return 0, status.Errorf(codes.Internal, "stat staged archive: %v", err)
	}
	if offset > uint64(info.Size()) { // #nosec G115 -- os.Stat never returns negative size
		return 0, refuse(ErrBadOffset, codes.InvalidArgument,
			"offset %d is past the end of a %d byte archive", offset, info.Size())
	}
	if _, err := f.WriteAt(data, int64(offset)); err != nil { // #nosec G115 -- offset is a file position, never overflows in practice
		return 0, status.Errorf(codes.Internal, "write staged archive at %d: %v", offset, err)
	}

	written := end
	if size := uint64(info.Size()); written < size { // #nosec G115 -- os.Stat never returns negative size
		written = size
	}
	return written, nil
}

// slotForUpload resolves the slot the first chunk names, or opens one with ttl
// when the stream names none. An upload-source job has no other place its slot
// can come from. It reports whether the slot was opened here, because a slot
// the caller has never seen the id of cannot be resumed and so must not
// survive a failed stream.
//
// Either way the chunk's tenant is checked against the slot's. Checking only
// on the branch that opens one would leave the guard one-sided: anything
// holding a slot id could write account B's archive into account A's slot,
// and a consumer would then apply it, because the slot still says A.
func (s *Staging) slotForUpload(first Chunk, ttl time.Duration) (slot *Slot, release func(), opened bool, err error) {
	// An empty tenant would make every later tenant guard match anything.
	if first.TenantID == "" {
		return nil, nil, false, refuse(ErrNoTenant, codes.InvalidArgument, "upload stream carries no tenant id")
	}

	if id := first.StagingID; id != "" {
		slot, release, err = s.Acquire(id)
		if err != nil {
			return nil, nil, false, err
		}
		if slot.TenantID != first.TenantID {
			release()
			return nil, nil, false, wrongTenantError(id, first.TenantID)
		}
		return slot, release, false, nil
	}

	// An uploaded archive has no remote source to record.
	slot, err = s.Create(first.TenantID, "", ttl)
	if err != nil {
		return nil, nil, false, err
	}
	if _, release, err = s.Acquire(slot.ID); err != nil {
		// Nothing outside this call knows the id, so the slot would sit on the
		// node's disk until the sweep with no way to reach it.
		if discardErr := s.Discard(slot.ID); discardErr != nil {
			slog.Default().Error("could not discard an unheld staging slot",
				"staging_id", slot.ID, "error", discardErr)
		}
		return nil, nil, false, err
	}
	return slot, release, true, nil
}

// Receive runs one upload stream: resolve or open the slot, apply the ceiling, write, sync once.
//
// next returns the stream's chunks and io.EOF after the last; any other error
// from it is returned unchanged, so the caller codes a broken stream itself. A
// slot opened here lives for ttl.
//
// On success the slot stays held and the caller owes exactly one call to
// done: done(true) once the response carrying stagingID has reached its
// client, done(false) when it has not. done(false) removes a slot this call
// opened, whose id only ever leaves in that response; a slot the caller named
// is kept for a resume. On failure Receive has already let go of the slot,
// removing it if it opened it, and done is nil.
func (s *Staging) Receive(ttl time.Duration, next func() (Chunk, error)) (stagingID string, written uint64, done func(sent bool), err error) {
	var (
		slot    *Slot
		release func()
		opened  bool
		ceiling uint64
	)
	// The slot is released before it is discarded so a resumed stream finds it
	// free.
	finish := func(sent bool) {
		release()
		if opened && !sent {
			if err := s.Discard(slot.ID); err != nil {
				slog.Default().Error("could not discard the staging slot of a failed upload",
					"staging_id", slot.ID, "error", err)
			}
		}
	}
	fail := func(err error) (string, uint64, func(bool), error) {
		if slot != nil {
			finish(false)
		}
		return "", 0, nil, err
	}

	for {
		chunk, err := next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail(err)
		}
		if slot == nil {
			slot, release, opened, err = s.slotForUpload(chunk, ttl)
			if err != nil {
				return "", 0, nil, err
			}
			// Resolved once per stream rather than per chunk: statfs on every
			// 64 KiB chunk of a multi-gigabyte upload is pure overhead, and
			// the ceiling only ever needs to be an upper bound.
			//
			// The bytes a resume has already staged are credited back, because
			// they no longer show up as free space: without that, a resume of a
			// large archive is refused at the offset it must start from, and
			// every retry is refused identically.
			available, capErr := s.available(slot.Dir)
			if capErr != nil {
				return fail(capErr)
			}
			existing, sizeErr := stagedArchiveSize(slot.ArchivePath())
			if sizeErr != nil {
				return fail(sizeErr)
			}
			if ceiling, err = transferCeiling(available, existing, chunk.MaxBytes); err != nil {
				return fail(err)
			}
		}
		written, err = writeArchiveChunk(slot.ArchivePath(), chunk.Offset, chunk.Data, ceiling)
		if err != nil {
			return fail(err)
		}
	}
	if slot == nil {
		return "", 0, nil, refuse(ErrNoChunks, codes.InvalidArgument, "upload stream carried no chunks")
	}

	// Sync the staged archive exactly once, after all chunks have been written.
	// The resume offset is re-derived by stat, so per-chunk durability is not
	// what makes the resume correct; once-per-stream is sufficient and avoids
	// pathological per-chunk fsync overhead (e.g. ~300,000 fsyncs for a 20 GB
	// archive at 64 KiB chunks).
	if err := syncArchive(slot.ArchivePath()); err != nil {
		return fail(err)
	}

	var once sync.Once
	return slot.ID, written, func(sent bool) { once.Do(func() { finish(sent) }) }, nil
}

func syncArchive(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- path is the agent-owned staging archive, never caller-supplied
	if err != nil {
		return status.Errorf(codes.Internal, "open staged archive for sync: %v", err)
	}
	defer f.Close() //nolint:errcheck // the sync is what matters; nothing was written through this handle
	if err := f.Sync(); err != nil {
		return status.Errorf(codes.Internal, "sync staged archive: %v", err)
	}
	return nil
}
