package sites

import (
	"context"
	"errors"
	"os"
	"slices"
	"syscall"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// GetAccountState reads the applied quota and the vhosts actually loaded,
// including a successful suspension followed by a failed certificate step.
func (s *Service) GetAccountState(ctx context.Context, req *agentv1.GetAccountStateRequest) (*agentv1.GetAccountStateResponse, error) {
	id := req.GetTenantId()
	if id == "" {
		return nil, status.Error(codes.InvalidArgument, "no tenant id")
	}
	unlock, err := s.store.TenantLocks().Lock(ctx, id)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()
	ds, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Error(codes.Internal, "load desired state failed")
	}
	for _, a := range ds.GetTenants() {
		if a.GetId() == id {
			return s.readAccount(ctx, a)
		}
	}
	// No identity remains for this ID. Never look up a recycled username.
	return &agentv1.GetAccountStateResponse{}, nil
}

func (s *Service) readAccount(ctx context.Context, a *agentv1.Tenant) (*agentv1.GetAccountStateResponse, error) {
	info, err := s.tenants.Info(a)
	if err != nil {
		return nil, status.Error(codes.Internal, "cannot resolve account")
	}
	home, err := os.Lstat(info.HomeDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, status.Error(codes.Unavailable, "cannot check account home")
	}
	userPresent, homePresent := info.UID > 0, home != nil
	identity, err := s.store.LoadTenantIdentity(a.GetId(), info.Username)
	switch {
	case err == nil:
		if identity.HomeDir != info.HomeDir {
			return nil, status.Error(codes.Unavailable, "account home does not match stored identity")
		}
		userPresent = identity.UID == info.UID && identity.GID == info.GID
		if homePresent && !userPresent {
			// A previous teardown may have removed the user and left its
			// home, or both names may now belong to a different account.
			owner, ok := home.Sys().(*syscall.Stat_t)
			homePresent = ok && int(owner.Uid) == identity.UID
		}
	case !errors.Is(err, state.ErrTenantIdentityNotFound):
		return nil, status.Error(codes.Unavailable, "cannot verify account identity")
	}
	hosts := s.web.LoadedAccount(a.GetId())
	r := &agentv1.GetAccountStateResponse{Present: userPresent || homePresent || len(hosts) > 0}
	if userPresent && s.diskLimitMB != nil {
		r.DiskLimitMb, err = s.diskLimitMB(ctx, info.Username)
		if err != nil {
			return nil, status.Error(codes.Unavailable, "cannot read account disk limit")
		}
	}
	if len(hosts) == 0 {
		if len(a.GetDomains()) == 0 && r.Present {
			r.Suspended = a.GetStatus() == "suspended"
			r.Serving = a.GetStatus() == "active" || a.GetStatus() == ""
		}
		return r, nil
	}
	r.Serving, r.Suspended = true, true
	for name, suspended := range hosts {
		r.Sites = append(r.Sites, name)
		r.Serving = r.Serving && !suspended
		r.Suspended = r.Suspended && suspended
	}
	slices.Sort(r.Sites)
	return r, nil
}
