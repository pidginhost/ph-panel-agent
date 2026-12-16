package update

import (
	"context"
	"fmt"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

type Service struct {
	agentv1.UnimplementedUpdateServiceServer
	updater  *Updater
	profiled func() (bool, error)
	enrolled func() (bool, error)
}

func NewService(gpgKeyPath string) *Service {
	return &Service{updater: NewUpdater(gpgKeyPath)}
}

// WithEnrollment sets the DNS cluster enrollment reader that refuses a
// downgrade below 1.2.0 on an enrolled node. Call it before serving.
func (s *Service) WithEnrollment(read func() (bool, error)) *Service {
	s.enrolled = read
	s.updater.enrolled = read
	return s
}

// WithProfile sets the profile reader for both the request and signed binary.
func (s *Service) WithProfile(read func() (bool, error)) *Service {
	s.profiled = read
	s.updater.profiled = read
	return s
}

func (s *Service) TriggerUpdate(ctx context.Context, req *agentv1.UpdateRequest) (*agentv1.UpdateResponse, error) {
	if req.Version == "" || req.DownloadUrl == "" || req.Sha256Checksum == "" || len(req.GpgSignature) == 0 {
		return &agentv1.UpdateResponse{
			Accepted: false,
			Message:  "all fields required: version, download_url, sha256_checksum, gpg_signature",
		}, nil
	}

	if err := CheckNodeFloor(req.Version, s.enrolled, s.profiled); err != nil {
		return &agentv1.UpdateResponse{Accepted: false, Message: err.Error()}, nil //nolint:nilerr // a refused update is a business result in the response
	}

	// Start update in background
	go func() { // #nosec G118 -- detached by design; the update outlives the RPC and replaces the agent binary
		if err := s.updater.Apply(context.Background(), req.Version, req.DownloadUrl, req.Sha256Checksum, req.GpgSignature); err != nil {
			fmt.Printf("update failed: %v\n", err) // Use slog in production
		}
	}()

	return &agentv1.UpdateResponse{
		Accepted: true,
		Message:  "update started for version " + req.Version,
	}, nil
}
