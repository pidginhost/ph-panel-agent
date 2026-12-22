package sites

import (
	"context"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// ListSiteRouting never opens a tenant file or starts a worker. Desired state
// restricts the requested names before nginx checks the loaded hosts.
func (s *Service) ListSiteRouting(ctx context.Context, req *agentv1.ListSiteRoutingRequest) (*agentv1.ListSiteRoutingResponse, error) {
	id, names := req.GetTenantId(), req.GetDomains()
	if id == "" || len(id) > 128 || len(names) == 0 || len(names) > 1000 {
		return nil, status.Error(codes.InvalidArgument, "expected a tenant and 1 to 1000 domains")
	}
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		if !sitefs.ValidDomain(name) || name != strings.ToLower(name) || wanted[name] {
			return nil, status.Error(codes.InvalidArgument, "invalid or duplicate domain")
		}
		wanted[name] = true
	}
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	ds, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, s.failure(ctx, "read site routing", err)
	}
	for _, t := range ds.GetTenants() {
		if t.GetId() != id {
			continue
		}
		if t.GetStatus() == orchestrator.Removing || t.GetUsername() == "" {
			return nil, status.Error(codes.FailedPrecondition, "account unavailable")
		}
		var owned []string
		for _, d := range t.GetDomains() {
			name := d.GetName()
			site := d.GetStaticSite()
			if wanted[name] && site.GetSite() == name && !site.GetPlaceholder() {
				owned = append(owned, name)
				delete(wanted, name)
			}
		}
		resp := &agentv1.ListSiteRoutingResponse{}
		for _, r := range s.web.StaticRouting(id, t.GetUsername(), owned) {
			resp.Sites = append(resp.Sites, &agentv1.SiteRouting{Domain: r.Domain, ReleaseId: r.Release, SpaSource: r.Source})
		}
		return resp, nil
	}
	return nil, status.Error(codes.NotFound, "unknown account")
}
