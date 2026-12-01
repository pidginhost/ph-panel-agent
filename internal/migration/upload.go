package migration

import (
	"errors"
	"io"
	"os"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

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
		return 0, status.Errorf(codes.ResourceExhausted,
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
		return 0, status.Errorf(codes.InvalidArgument,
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

// slotForUpload resolves the slot the first chunk names, or opens one when the
// stream names none. An upload-source job never calls StageArchive, so this is
// the only place its slot can come from. It reports whether the slot was opened
// here, because a slot the caller has never seen the id of cannot be resumed
// and so must not survive a failed stream.
//
// Either way the request's tenant is checked against the slot's. ApplyData
// refuses a slot whose tenant does not match, and checking only on the branch
// that opens one would leave the guard one-sided: anything holding a slot id
// could write account B's archive into account A's slot, and ApplyData would
// then apply it, because the slot still says A.
func (s *Service) slotForUpload(req *agentv1.UploadArchiveRequest) (slot *Slot, release func(), opened bool, err error) {
	// ApplyData refuses a request whose tenant differs from the slot's, and an
	// empty tenant would make that guard match anything.
	tenantID := req.GetTenantId()
	if tenantID == "" {
		return nil, nil, false, status.Error(codes.InvalidArgument, "upload stream carries no tenant id")
	}

	if id := req.GetStagingId(); id != "" {
		slot, release, err = s.staging.Acquire(id)
		if err != nil {
			return nil, nil, false, err
		}
		if slot.TenantID != tenantID {
			release()
			// The owning tenant's id stays out of the error: the caller may
			// not be entitled to know whose slot this is.
			return nil, nil, false, status.Errorf(codes.PermissionDenied,
				"staging slot %s was not opened for tenant %q", id, tenantID)
		}
		return slot, release, false, nil
	}

	// An uploaded archive has no remote source to record.
	slot, err = s.staging.Create(tenantID, "", stagingTTL)
	if err != nil {
		return nil, nil, false, err
	}
	if _, release, err = s.staging.Acquire(slot.ID); err != nil {
		// Nothing outside this call knows the id, so the slot would sit on the
		// node's disk until the sweep with no way to reach it.
		if discardErr := s.staging.Discard(slot.ID); discardErr != nil {
			s.logger.Error("could not discard an unheld staging slot",
				"staging_id", slot.ID, "error", discardErr)
		}
		return nil, nil, false, err
	}
	return slot, release, true, nil
}

func (s *Service) UploadArchive(stream agentv1.MigrationService_UploadArchiveServer) error {
	var (
		slot    *Slot
		release func()
		opened  bool
		ceiling uint64
		written uint64
	)
	// The slot is released before it is discarded so a resumed stream finds it
	// free. A slot this call opened is unreachable once the stream fails: its
	// id only ever leaves in the response. Discard it rather than strand
	// another account's partial backup on the node until the sweep.
	defer func() {
		if release != nil {
			release()
		}
		if slot != nil && opened {
			if err := s.staging.Discard(slot.ID); err != nil {
				s.logger.Error("could not discard the staging slot of a failed upload",
					"staging_id", slot.ID, "error", err)
			}
		}
	}()

	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return status.Errorf(codes.Unavailable, "receive upload chunk: %v", err)
		}
		if slot == nil {
			slot, release, opened, err = s.slotForUpload(req)
			if err != nil {
				return err
			}
			// Resolved once per stream rather than per chunk: statfs on every
			// 64 KiB chunk of a multi-gigabyte upload is pure overhead, and
			// the ceiling only ever needs to be an upper bound.
			//
			// The bytes a resume has already staged are credited back, because
			// they no longer show up as free space: without that, a resume of a
			// large archive is refused at the offset it must start from, and
			// every retry is refused identically.
			available, capErr := s.staging.SlotAvailableBytes(slot)
			if capErr != nil {
				return capErr
			}
			existing, sizeErr := stagedArchiveSize(slot.ArchivePath())
			if sizeErr != nil {
				return sizeErr
			}
			if ceiling, err = transferCeiling(available, existing, req.GetMaxBytes()); err != nil {
				return err
			}
		}
		written, err = writeArchiveChunk(slot.ArchivePath(), req.GetOffset(), req.GetData(), ceiling)
		if err != nil {
			return err
		}
	}
	if slot == nil {
		return status.Error(codes.InvalidArgument, "upload stream carried no chunks")
	}

	// Sync the staged archive exactly once, after all chunks have been written.
	// The resume offset is re-derived by stat, so per-chunk durability is not
	// what makes the resume correct; once-per-stream is sufficient and avoids
	// pathological per-chunk fsync overhead (e.g. ~300,000 fsyncs for a 20 GB
	// archive at 64 KiB chunks).
	f, err := os.OpenFile(slot.ArchivePath(), os.O_RDWR, 0)
	if err != nil {
		return status.Errorf(codes.Internal, "open staged archive for sync: %v", err)
	}
	defer f.Close() //nolint:errcheck
	if err := f.Sync(); err != nil {
		return status.Errorf(codes.Internal, "sync staged archive: %v", err)
	}

	if err := stream.SendAndClose(&agentv1.UploadArchiveResponse{
		BytesWritten: written,
		StagingId:    slot.ID,
	}); err != nil {
		return status.Errorf(codes.Unavailable, "close upload stream: %v", err)
	}
	// The caller now holds the id, so a slot opened here is resumable and must
	// outlive this call.
	opened = false
	return nil
}
