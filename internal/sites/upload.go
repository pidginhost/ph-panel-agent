package sites

import (
	"context"
	"errors"
	"io"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
	"github.com/pidginhost/ph-panel-agent/internal/staging"
)

const (
	// archiveName is what a slot calls its archive, a .zip or a .tar.gz.
	archiveName = "archive"
	// maxArchiveBytes is the upper bound of one archive; a request may ask
	// for less.
	maxArchiveBytes     = 1100 << 20
	defaultArchiveBytes = 512 << 20
	// uploadTTL is how long a slot lives after the last call that used it:
	// the hour a ticket is valid and the hour the panel repeats a deploy.
	uploadTTL = 2 * time.Hour
)

// UploadArchive implements SiteService.
func (s *Service) UploadArchive(stream agentv1.SiteService_UploadArchiveServer) error {
	// Like the slot, the limit is settled by the stream's first message.
	var limit uint64
	id, written, done, err := s.staging.Receive(uploadTTL, func() (staging.Chunk, error) {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return staging.Chunk{}, io.EOF
		}
		if err != nil {
			return staging.Chunk{}, status.Errorf(codes.Unavailable, "receive upload chunk: %v", err)
		}
		if limit == 0 {
			limit = archiveCeiling(req.GetMaxBytes())
		}
		// Staging answers this as it does a node without room, which is
		// worth a retry; an archive past its limit never fits.
		if size := uint64(len(req.GetData())); req.GetOffset() > limit || size > limit-req.GetOffset() {
			return staging.Chunk{}, status.Errorf(codes.OutOfRange, "the archive is larger than the %d bytes allowed", limit)
		}
		return staging.Chunk{
			StagingID: req.GetStagingId(),
			TenantID:  req.GetTenantId(),
			Offset:    req.GetOffset(),
			MaxBytes:  limit,
			Data:      req.GetData(),
		}, nil
	})
	if err != nil {
		return s.failure(stream.Context(), "store the upload", err)
	}
	if err := stream.SendAndClose(&agentv1.UploadSiteArchiveResponse{StagingId: id, BytesWritten: written}); err != nil {
		// A slot this call opened is unreachable now: its id only ever
		// leaves in this response.
		done(false)
		return status.Errorf(codes.Unavailable, "close upload stream: %v", err)
	}
	done(true)
	return nil
}

// GetUploadStatus implements SiteService. A slot that expired or went with an
// agent restart is not found, which is an answer and not an error.
func (s *Service) GetUploadStatus(ctx context.Context, req *agentv1.GetSiteUploadStatusRequest) (*agentv1.GetSiteUploadStatusResponse, error) {
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "no tenant id")
	}
	slot, err := s.staging.Get(req.GetStagingId())
	if uploadGone(err) {
		return &agentv1.GetSiteUploadStatusResponse{}, nil
	}
	if err != nil {
		return nil, s.failure(ctx, "read the upload", err)
	}
	if slot.TenantID != req.GetTenantId() {
		return nil, status.Error(codes.PermissionDenied, "the upload belongs to another account")
	}
	st, err := slot.Status()
	if err != nil {
		return nil, s.failure(ctx, "read the upload", err)
	}
	return &agentv1.GetSiteUploadStatusResponse{Found: true, Bytes: st.ArchiveBytes}, nil
}

// uploadGone reports whether err says that a slot's archive is not coming
// back. A slot another call holds is not gone.
func uploadGone(err error) bool {
	return errors.Is(err, staging.ErrUnknownSlot) || errors.Is(err, staging.ErrSlotExpired) || errors.Is(err, staging.ErrSlotRemoving)
}

func uploadLost() error {
	return &sitefs.Error{Code: sitefs.CodeUploadLost, Message: "The server no longer has the uploaded archive; upload it again."}
}

// Only an explicit bounded request from the panel may raise the default.
func archiveCeiling(n uint64) uint64 {
	if n == 0 || n > maxArchiveBytes {
		return defaultArchiveBytes
	}
	return n
}
