package server

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"slices"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// staticRefusedServices are the services a static node does not answer, each
// with what the refusal names. They reach the disk or a database without
// passing through the orchestrator, so it cannot refuse for them. Mail and
// cluster bootstrap are not registered there at all; they are listed so that
// stays a refusal if that changes. A node that runs DNS answers DNSService.
var staticRefusedServices = map[string]string{
	"agent.v1.AgentDAVService":           "webmail",
	"agent.v1.AgentWebmailImportService": "webmail",
	"agent.v1.AppInstallerService":       "applications",
	"agent.v1.CacheService":              "page cache",
	"agent.v1.ClusterBootstrapService":   "database clusters",
	"agent.v1.DNSService":                "DNS zones",
	"agent.v1.DatabaseService":           "databases",
	"agent.v1.GitService":                "Git repositories",
	"agent.v1.MailService":               "mail",
	"agent.v1.MigrationService":          "hosting account imports",
}

// WithStaticProfile makes the server refuse, before the handler runs, every
// call to a service in staticRefusedServices, except DNSService when the node
// servesDNS. store gives the user name of the account a call is for.
func WithStaticProfile(store *state.Store, servesDNS bool) Option {
	return func(o *serverOptions) {
		o.unaryInterceptors = append(o.unaryInterceptors, func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			if what, refused := staticRefusal(info.FullMethod, servesDNS); refused {
				return nil, staticRefusalError(store, requestTenantID(req), what)
			}
			return handler(ctx, req)
		})
		o.streamInterceptors = append(o.streamInterceptors, func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			what, refused := staticRefusal(info.FullMethod, servesDNS)
			if !refused {
				return handler(srv, ss)
			}
			tenantID := ""
			// Only a single request is already on its way. Waiting for the
			// first message of an upload would leave it to the caller when
			// the refusal comes.
			if !info.IsClientStream {
				tenantID = streamRequestTenantID(ss, info.FullMethod)
			}
			return staticRefusalError(store, tenantID, what)
		})
	}
}

// staticRefusal returns what a static node lacks for fullMethod
// ("/agent.v1.Service/Method").
func staticRefusal(fullMethod string, servesDNS bool) (what string, refused bool) {
	service := strings.TrimPrefix(path.Dir(fullMethod), "/")
	if servesDNS && service == agentv1.DNSService_ServiceDesc.ServiceName {
		return "", false
	}
	what, refused = staticRefusedServices[service]
	return what, refused
}

func staticRefusalError(store *state.Store, tenantID, what string) error {
	if username := storedUsername(store, tenantID); username != "" {
		what = username + ": " + what
	}
	return status.Error(codes.FailedPrecondition, fmt.Errorf("%w: %s", orchestrator.ErrStaticProfile, what).Error())
}

// storedUsername is the user name of a stored account, or empty. The call is
// refused either way, so a state that cannot be read only costs the name.
func storedUsername(store *state.Store, tenantID string) string {
	if tenantID == "" {
		return ""
	}
	desired, err := orchestrator.LoadDesiredState(store)
	if err != nil {
		slog.Warn("static node: account name lookup failed", "error", err)
		return ""
	}
	for _, t := range desired.GetTenants() {
		if t.GetId() == tenantID {
			return t.GetUsername()
		}
	}
	return ""
}

func requestTenantID(req any) string {
	if r, ok := req.(interface{ GetTenantId() string }); ok {
		return r.GetTenantId()
	}
	return ""
}

// streamRequestTenantID reads the one request of a call that streams only
// its answer.
func streamRequestTenantID(ss grpc.ServerStream, fullMethod string) string {
	name := protoreflect.FullName(strings.ReplaceAll(strings.TrimPrefix(fullMethod, "/"), "/", "."))
	desc, err := protoregistry.GlobalFiles.FindDescriptorByName(name)
	if err != nil {
		return ""
	}
	method, ok := desc.(protoreflect.MethodDescriptor)
	if !ok {
		return ""
	}
	in, err := protoregistry.GlobalTypes.FindMessageByName(method.Input().FullName())
	if err != nil {
		return ""
	}
	req := in.New().Interface()
	if err := ss.RecvMsg(req); err != nil {
		return ""
	}
	return requestTenantID(req)
}

// checkChange limits a change to what this node applies of it. desired is
// the state with the change, and the changed account in it is replaced when
// only its suspension applies. refused says that nothing applies; the error
// names what does not.
func (s *provisioningService) checkChange(stored, desired *agentv1.DesiredState, req *agentv1.ChangeRequest) (refused bool, err error) {
	byID := func(t *agentv1.Tenant) bool { return t.GetId() == changedTenantID(req) }
	i := slices.IndexFunc(desired.GetTenants(), byID)
	if i < 0 {
		return false, nil // removed, which always applies
	}
	var before *agentv1.Tenant
	if j := slices.IndexFunc(stored.GetTenants(), byID); j >= 0 {
		before = stored.Tenants[j]
	}
	account, err := s.orch.CheckChange(before, desired.Tenants[i], req)
	if account == nil {
		return true, err
	}
	desired.Tenants[i] = account
	return false, err
}
