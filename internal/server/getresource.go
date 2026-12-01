package server

import (
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
)

// GetResource returns the agent's full per-type detail for a single
// (tenant_id, resource_type, resource_id) triple. The panel's
// orphan-adoption flow calls it to learn the agent's actual
// document_root, engine, password_hash, and other fields the orphan
// scan event doesn't carry — adopting without this round-trip leaves
// the panel's metadata at the mercy of operator typing accuracy and
// any divergence quietly breaks the next UPDATE push.
//
// Errors:
//   - INVALID_ARGUMENT — empty triple field, or unknown resource_type
//   - NOT_FOUND        — tenant absent, or resource of that type+id
//     absent within the tenant
//   - INTERNAL         — desired-state load failure
func (s *provisioningService) GetResource(_ context.Context, req *agentv1.GetResourceRequest) (*agentv1.GetResourceResponse, error) {
	if req.GetTenantId() == "" || req.GetResourceType() == "" || req.GetResourceId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id, resource_type and resource_id are required")
	}

	desired, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	if desired == nil {
		return nil, status.Errorf(codes.NotFound, "tenant not found: %s", req.GetTenantId())
	}

	var tenant *agentv1.Tenant
	for _, t := range desired.Tenants {
		if t.GetId() == req.GetTenantId() {
			tenant = t
			break
		}
	}
	if tenant == nil {
		return nil, status.Errorf(codes.NotFound, "tenant not found: %s", req.GetTenantId())
	}

	switch req.GetResourceType() {
	case "tenant":
		// Tenant-level GetResource returns the tenant message itself.
		// resource_id must equal tenant_id; we still validate to keep
		// the contract symmetric with the other branches.
		if req.GetResourceId() != tenant.GetId() {
			return nil, status.Errorf(codes.NotFound, "tenant resource_id mismatch")
		}
		return &agentv1.GetResourceResponse{
			Resource: &agentv1.GetResourceResponse_Tenant{Tenant: tenant},
		}, nil

	case "domain":
		for _, d := range tenant.GetDomains() {
			if d.GetName() == req.GetResourceId() {
				return &agentv1.GetResourceResponse{
					Resource: &agentv1.GetResourceResponse_Domain{Domain: d},
				}, nil
			}
		}

	case "database":
		for _, d := range tenant.GetDatabases() {
			if d.GetName() == req.GetResourceId() {
				return &agentv1.GetResourceResponse{
					Resource: &agentv1.GetResourceResponse_Database{Database: d},
				}, nil
			}
		}

	case "database_user":
		for _, user := range tenant.GetDatabaseUsers() {
			if user.GetEngine()+":"+user.GetUsername() == req.GetResourceId() || user.GetUsername() == req.GetResourceId() {
				return &agentv1.GetResourceResponse{
					Resource: &agentv1.GetResourceResponse_DatabaseUser{DatabaseUser: user},
				}, nil
			}
		}

	case "email":
		for _, e := range tenant.GetEmails() {
			if e.GetAddress() == req.GetResourceId() {
				return &agentv1.GetResourceResponse{
					Resource: &agentv1.GetResourceResponse_Email{Email: e},
				}, nil
			}
		}

	case "subdomain":
		for _, s := range tenant.GetSubdomains() {
			if s.GetName() == req.GetResourceId() {
				return &agentv1.GetResourceResponse{
					Resource: &agentv1.GetResourceResponse_Subdomain{Subdomain: s},
				}, nil
			}
		}

	case "email_forwarder":
		for _, f := range tenant.GetForwarders() {
			if forwarderResourceID(f) == req.GetResourceId() {
				return &agentv1.GetResourceResponse{
					Resource: &agentv1.GetResourceResponse_Forwarder{Forwarder: f},
				}, nil
			}
		}

	case "cron_job":
		for _, j := range tenant.GetCronJobs() {
			if j.GetId() == req.GetResourceId() {
				return &agentv1.GetResourceResponse{
					Resource: &agentv1.GetResourceResponse_CronJob{CronJob: j},
				}, nil
			}
		}

	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown resource_type: %s", req.GetResourceType())
	}

	return nil, status.Errorf(codes.NotFound,
		"%s %q not found under tenant %s", req.GetResourceType(), req.GetResourceId(), req.GetTenantId())
}
