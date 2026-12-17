package server

import (
	"context"
	"errors"
	"math"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// maxPurgeTargets bounds the domains and the URLs of one purge.
const maxPurgeTargets = 100

// PageCachePurger empties a tenant's nginx page cache (nginx.Provisioner).
type PageCachePurger interface {
	PurgePageCache(ctx context.Context, username string, domains, urls []string) (int, error)
}

// CacheService serves CacheService over a tenant's page cache.
type CacheService struct {
	agentv1.UnimplementedCacheServiceServer

	store  *state.Store
	purger PageCachePurger
}

// NewCacheService returns the page cache purge service.
func NewCacheService(store *state.Store, purger PageCachePurger) *CacheService {
	return &CacheService{store: store, purger: purger}
}

// PurgePageCache deletes the requested pages from the tenant's cache.
func (s *CacheService) PurgePageCache(ctx context.Context, req *agentv1.PurgePageCacheRequest) (*agentv1.PurgePageCacheResponse, error) {
	if req.GetTenantId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id is required")
	}
	if len(req.GetDomains()) > maxPurgeTargets || len(req.GetUrls()) > maxPurgeTargets {
		return nil, status.Errorf(codes.InvalidArgument, "at most %d domains and %d urls per purge", maxPurgeTargets, maxPurgeTargets)
	}
	unlock, err := s.store.TenantLocks().Lock(ctx, req.TenantId)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()
	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	username := ""
	for _, t := range desired.GetTenants() {
		if t.GetId() == req.GetTenantId() {
			username = t.GetUsername()
			break
		}
	}
	if username == "" {
		return nil, status.Errorf(codes.NotFound, "tenant %s not provisioned on this agent", req.GetTenantId())
	}
	removed, err := s.purger.PurgePageCache(ctx, username, req.GetDomains(), req.GetUrls())
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil, status.FromContextError(err).Err()
	}
	if errors.Is(err, nginx.ErrInvalidPurge) {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "purge page cache: %v", err)
	}
	return &agentv1.PurgePageCacheResponse{Removed: uint32(min(uint64(max(removed, 0)), math.MaxUint32))}, nil // #nosec G115 -- clamped to the uint32 range
}
