package migration

import (
	"errors"
	"io"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/staging"
)

// UploadArchive stages an archive the panel streams in. A stream that names
// no slot opens one, which is the only place an upload-source job's slot can
// come from: such a job never calls StageArchive.
func (s *Service) UploadArchive(stream agentv1.MigrationService_UploadArchiveServer) error {
	id, written, done, err := s.staging.Receive(stagingTTL, func() (staging.Chunk, error) {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return staging.Chunk{}, io.EOF
		}
		if err != nil {
			return staging.Chunk{}, status.Errorf(codes.Unavailable, "receive upload chunk: %v", err)
		}
		return staging.Chunk{
			StagingID: req.GetStagingId(),
			TenantID:  req.GetTenantId(),
			Offset:    req.GetOffset(),
			MaxBytes:  req.GetMaxBytes(),
			Data:      req.GetData(),
		}, nil
	})
	if err != nil {
		return err
	}

	if err := stream.SendAndClose(&agentv1.UploadArchiveResponse{
		BytesWritten: written,
		StagingId:    id,
	}); err != nil {
		// A slot this call opened is unreachable now: its id only ever leaves
		// in this response.
		done(false)
		return status.Errorf(codes.Unavailable, "close upload stream: %v", err)
	}
	done(true)
	return nil
}
