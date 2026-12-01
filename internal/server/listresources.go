package server

import (
	"context"
	"sort"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
)

// ListResources enumerates every provisioned resource in the agent's
// local desired-state cache, flattened into a single sorted list. The
// panel calls this periodically to reconcile its own view against the
// agent's — orphans in either direction are surfaced to operators for
// adoption or cleanup.
//
// Output is sorted by (tenant_id, resource_type, resource_id) so the
// panel can merge-diff against its own sorted list without a secondary
// sort pass. Empty state returns an empty (non-nil) list rather than
// an error.
func (s *provisioningService) ListResources(_ context.Context, _ *agentv1.ListResourcesRequest) (*agentv1.ListResourcesResponse, error) {
	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	if desired == nil {
		return &agentv1.ListResourcesResponse{}, nil
	}

	// Pre-size from a generous upper bound so growth doesn't thrash.
	// Each tenant contributes 1 + domains + databases + database users +
	// emails + subdomains + forwarders + cron jobs entries.
	estimated := 0
	for _, t := range desired.Tenants {
		estimated += 1 + len(t.Domains) + len(t.Databases) + len(t.Emails) +
			len(t.DatabaseUsers) + len(t.Subdomains) + len(t.Forwarders) + len(t.CronJobs)
	}
	refs := make([]*agentv1.ResourceRef, 0, estimated)

	for _, t := range desired.Tenants {
		// Tenant-type entries carry the tenant's own id in BOTH
		// tenant_id and resource_id so sort order groups every entry
		// in a tenant's scope together. The alternative — leaving
		// tenant_id empty on tenant rows — worked for diffing but
		// pulled every tenant row ahead of every resource row in
		// sorted output and forced every caller to remember the
		// special case.
		refs = append(refs, &agentv1.ResourceRef{
			TenantId:     t.Id,
			ResourceType: "tenant",
			ResourceId:   t.Id,
		})
		for _, d := range t.Domains {
			refs = append(refs, &agentv1.ResourceRef{
				TenantId:     t.Id,
				ResourceType: "domain",
				ResourceId:   d.Name,
			})
		}
		for _, db := range t.Databases {
			refs = append(refs, &agentv1.ResourceRef{
				TenantId:     t.Id,
				ResourceType: "database",
				ResourceId:   db.Name,
			})
		}
		for _, user := range t.DatabaseUsers {
			refs = append(refs, &agentv1.ResourceRef{
				TenantId:     t.Id,
				ResourceType: "database_user",
				ResourceId:   user.Engine + ":" + user.Username,
			})
		}
		for _, e := range t.Emails {
			refs = append(refs, &agentv1.ResourceRef{
				TenantId:     t.Id,
				ResourceType: "email",
				ResourceId:   e.Address,
			})
		}
		for _, s := range t.Subdomains {
			refs = append(refs, &agentv1.ResourceRef{
				TenantId:     t.Id,
				ResourceType: "subdomain",
				ResourceId:   s.Name,
			})
		}
		for _, f := range t.Forwarders {
			refs = append(refs, &agentv1.ResourceRef{
				TenantId:     t.Id,
				ResourceType: "email_forwarder",
				ResourceId:   forwarderResourceID(f),
			})
		}
		for _, j := range t.CronJobs {
			refs = append(refs, &agentv1.ResourceRef{
				TenantId:     t.Id,
				ResourceType: "cron_job",
				ResourceId:   j.Id,
			})
		}
	}

	sort.Slice(refs, func(i, j int) bool {
		if refs[i].TenantId != refs[j].TenantId {
			return refs[i].TenantId < refs[j].TenantId
		}
		if refs[i].ResourceType != refs[j].ResourceType {
			return refs[i].ResourceType < refs[j].ResourceType
		}
		return refs[i].ResourceId < refs[j].ResourceId
	})

	return &agentv1.ListResourcesResponse{Resources: refs}, nil
}

// forwarderResourceID names a forwarder "<source>:<destination>": one source
// can forward to several addresses, so the source alone names none of them.
// Neither half of a valid forwarder contains a colon.
func forwarderResourceID(f *agentv1.EmailForwarder) string {
	return f.GetSource() + ":" + f.GetDestination()
}
