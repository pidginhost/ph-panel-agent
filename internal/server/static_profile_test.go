package server

import (
	"context"
	"io"
	"maps"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// actionRecorder notes every operation and on which account it ran.
type actionRecorder struct {
	name    string
	actions *[]string
	fail    string
}

func (r *actionRecorder) run(action string, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	*r.actions = append(*r.actions, r.name+" "+action+" "+t.Username)
	if t.Username == r.fail {
		return nil, assert.AnError
	}
	return &provisioner.Result{}, nil
}

func (r *actionRecorder) Name() string { return r.name }
func (r *actionRecorder) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return r.run("provision", t)
}
func (r *actionRecorder) Deprovision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return r.run("deprovision", t)
}
func (r *actionRecorder) Suspend(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return r.run("suspend", t)
}
func (r *actionRecorder) Resume(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return r.run("resume", t)
}
func (r *actionRecorder) Validate(context.Context) error { return nil }

func staticAccount(id, username string) *agentv1.Tenant {
	return &agentv1.Tenant{
		Id: id, Username: username, Status: "active",
		Runtime: &agentv1.RuntimeConfig{Runtime: "static"},
		Domains: []*agentv1.Domain{{
			Name: username + ".example.com", StaticSite: &agentv1.StaticSite{Site: username + ".example.com"},
		}},
	}
}

func withMailbox(t *agentv1.Tenant) *agentv1.Tenant {
	t.Emails = []*agentv1.EmailAccount{{Address: "private@example.com"}}
	return t
}

// staticNode is the provisioning service of a static node that stores
// tenants, with every provisioner call it makes.
func staticNode(t *testing.T, failFor string, tenants ...*agentv1.Tenant) (*provisioningService, *state.Store, *[]string) {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	if len(tenants) > 0 {
		require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tenants}))
	}
	var actions []string
	reg := provisioner.NewRegistry()
	for _, name := range []string{"system", "web"} {
		reg.Register(&actionRecorder{name: name, actions: &actions, fail: failFor})
	}
	orch := orchestrator.New(reg, "/home", true, true, false).WithStaticProfile()
	idempotency, err := state.NewIdempotency(store, time.Hour)
	require.NoError(t, err)
	return newProvisioningService(orch, store, idempotency), store, &actions
}

func requireStored(t *testing.T, store *state.Store, tenants ...*agentv1.Tenant) {
	t.Helper()
	stored, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	require.True(t, proto.Equal(&agentv1.DesiredState{Tenants: tenants}, &agentv1.DesiredState{Tenants: stored.GetTenants()}),
		"stored: %v", stored)
}

func TestStaticProfileRefusesApplyChange(t *testing.T) {
	change := func(ct agentv1.ChangeType, req *agentv1.ChangeRequest) *agentv1.ChangeRequest {
		req.TenantId, req.Type, req.OperationId = "t1", ct, "op1"
		return req
	}
	const create, update = agentv1.ChangeType_CREATE, agentv1.ChangeType_UPDATE
	for _, tc := range []struct {
		name string
		new  bool // the node does not know the account yet
		req  *agentv1.ChangeRequest
		want string
	}{
		{"new account with php", true, change(create, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id: "t1", Username: "alice", Status: "active", Runtime: &agentv1.RuntimeConfig{Runtime: "php"}}}}), `runtime "php"`},
		{"unknown account updated", true, change(update, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id: "t1", Username: "alice", Status: "active"}}}), "no runtime"},
		{"runtime changed", false, change(update, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{
			Id: "t1", Runtime: &agentv1.RuntimeConfig{Runtime: "php"}}}}), `runtime "php"`},
		{"mailbox", false, change(create, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Email{
			Email: &agentv1.EmailAccount{Address: "private@example.com"}}}), "mailboxes"},
		{"forwarder", false, change(create, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Forwarder{
			Forwarder: &agentv1.EmailForwarder{Source: "a@example.com", Destination: "b@example.com"}}}), "forwarders"},
		{"database", false, change(create, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Database{
			Database: &agentv1.Database{Name: "alice_db", Engine: "mariadb"}}}), "databases"},
		{"database user", false, change(create, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_DatabaseUser{
			DatabaseUser: &agentv1.DatabaseUser{Username: "alice_db", Engine: "mariadb"}}}), "database users"},
		{"cron job", false, change(create, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_CronJob{
			CronJob: &agentv1.CronJob{Id: "c1"}}}), "cron jobs"},
		{"subdomain", false, change(create, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Subdomain{
			Subdomain: &agentv1.Subdomain{Name: "app.example.com"}}}), "subdomains"},
		{"domain without a static site", false, change(create, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Domain{
			Domain: &agentv1.Domain{Name: "example.org"}}}), "a domain without a static site"},
		{"static hosting turned off", false, change(update, &agentv1.ChangeRequest{Change: &agentv1.ChangeRequest_Domain{
			Domain: &agentv1.Domain{Name: "alice.example.com"}}}), "a domain without a static site"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenants := []*agentv1.Tenant{staticAccount("t2", "bob")}
			if !tc.new {
				tenants = append(tenants, staticAccount("t1", "alice"))
			}
			svc, store, actions := staticNode(t, "", tenants...)
			// The second call is the panel's retry, answered from the cache.
			for range 2 {
				result, err := svc.ApplyChange(t.Context(), tc.req)
				require.NoError(t, err)
				assert.False(t, result.GetSuccess())
				assert.Equal(t, "static node: alice: "+tc.want, result.GetMessage())
			}
			assert.Empty(t, *actions)
			requireStored(t, store, tenants...)
			claims, err := store.Get("database_ownership", "claims")
			require.NoError(t, err)
			assert.Empty(t, claims)
		})
	}
}

func TestStaticProfileAppliesValidChanges(t *testing.T) {
	svc, store, actions := staticNode(t, "")
	apply := func(req *agentv1.ChangeRequest) {
		t.Helper()
		req.TenantId = "t1"
		result, err := svc.ApplyChange(t.Context(), req)
		require.NoError(t, err)
		require.True(t, result.GetSuccess(), result.GetMessage())
	}
	tenant := func(ct agentv1.ChangeType, t *agentv1.Tenant) *agentv1.ChangeRequest {
		return &agentv1.ChangeRequest{Type: ct, Change: &agentv1.ChangeRequest_Tenant{Tenant: t}}
	}
	apply(tenant(agentv1.ChangeType_CREATE, staticAccount("t1", "alice")))
	apply(tenant(agentv1.ChangeType_UPDATE, &agentv1.Tenant{Id: "t1", Status: "suspended"}))
	apply(tenant(agentv1.ChangeType_UPDATE, &agentv1.Tenant{Id: "t1", Status: "active"}))
	apply(tenant(agentv1.ChangeType_DELETE, &agentv1.Tenant{Id: "t1", Username: "alice"}))
	assert.Equal(t, []string{
		"system provision alice", "web provision alice", "system suspend alice", "web suspend alice",
		"system resume alice", "web resume alice", "web deprovision alice", "system deprovision alice",
	}, *actions)
	requireStored(t, store)
}

func TestStaticProfileRemovesAccountWithLeftovers(t *testing.T) {
	leftover := withMailbox(staticAccount("t1", "alice"))
	leftover.Runtime.Runtime = "php"
	leftover.Databases = []*agentv1.Database{{Name: "alice_db", Engine: "mariadb", Username: "alice_db"}}
	leftover.CronJobs = []*agentv1.CronJob{{Id: "c1"}}
	removals := map[string]func(*provisioningService) (bool, string, error){
		"change": func(svc *provisioningService) (bool, string, error) {
			r, err := svc.ApplyChange(t.Context(), &agentv1.ChangeRequest{TenantId: "t1", Type: agentv1.ChangeType_DELETE,
				Change: &agentv1.ChangeRequest_Tenant{Tenant: &agentv1.Tenant{Id: "t1"}}})
			return r.GetSuccess(), r.GetMessage(), err
		},
		"sync": func(svc *provisioningService) (bool, string, error) {
			r, err := svc.SyncState(t.Context(), &agentv1.DesiredState{})
			return r.GetSuccess(), "", err
		},
	}
	for name, remove := range removals {
		t.Run(name, func(t *testing.T) {
			svc, store, actions := staticNode(t, "", proto.Clone(leftover).(*agentv1.Tenant))
			ok, message, err := remove(svc)
			require.NoError(t, err)
			require.True(t, ok, message)
			assert.Equal(t, []string{"web deprovision alice", "system deprovision alice"}, *actions)
			requireStored(t, store)
		})
	}
}

func TestStaticProfileSyncStateAppliesTheOthers(t *testing.T) {
	refused := withMailbox(staticAccount("t1", "alice"))
	refused.DatabaseUsers = []*agentv1.DatabaseUser{{Username: "alice_db", Engine: "mariadb"}}

	t.Run("saved without the refused one", func(t *testing.T) {
		svc, store, actions := staticNode(t, "", staticAccount("t1", "alice"), staticAccount("t3", "carol"))
		for pass := range 2 {
			result, err := svc.SyncState(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{refused, staticAccount("t2", "bob")}})
			require.NoError(t, err)
			assert.False(t, result.GetSuccess())
			assert.NotNil(t, result.GetTimestamp())
			last := result.GetResults()[len(result.GetResults())-1]
			assert.Equal(t, []string{"static node: alice: mailboxes, database users"}, last.GetErrors(), "pass %d", pass)
			// The stored account keeps its entry, the new one is added and the
			// one the panel dropped is gone. A second pass finds no difference.
			requireStored(t, store, staticAccount("t1", "alice"), staticAccount("t2", "bob"))
			assert.Equal(t, []string{
				"system provision bob", "web provision bob", "web deprovision carol", "system deprovision carol",
			}, *actions)
		}
	})
	t.Run("refused account is new", func(t *testing.T) {
		svc, store, _ := staticNode(t, "")
		result, err := svc.SyncState(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{refused, staticAccount("t2", "bob")}})
		require.NoError(t, err)
		assert.False(t, result.GetSuccess())
		requireStored(t, store, staticAccount("t2", "bob"))
	})
	t.Run("another one fails", func(t *testing.T) {
		// A pass that did not finish saves nothing, as on every node.
		svc, store, _ := staticNode(t, "bob")
		result, err := svc.SyncState(t.Context(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{refused, staticAccount("t2", "bob")}})
		require.NoError(t, err)
		assert.False(t, result.GetSuccess())
		requireStored(t, store)
	})
}

// A restore replaces the home and reloads the databases the account lists.
// Neither may start for an account this node does not serve.
func TestStaticProfileRestore(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*agentv1.Tenant)
		want   string
	}{
		"fits":     {func(*agentv1.Tenant) {}, ""},
		"does not": {func(t *agentv1.Tenant) { withMailbox(t) }, "static node: alice: mailboxes"},
	} {
		t.Run(name, func(t *testing.T) {
			account := staticAccount("t1", "alice")
			account.Status = "suspended"
			tc.change(account)
			svc, _, _ := staticNode(t, "", account)
			err := svc.requireSuspendedTenant("t1")
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			assert.Equal(t, codes.FailedPrecondition, status.Code(err))
			assert.Equal(t, tc.want, status.Convert(err).Message())
		})
	}
}

// servedOnStatic are the services a static node answers. A new service must
// be added here or to staticRefusedServices.
var servedOnStatic = []string{
	"agent.v1.AlertService", "agent.v1.BootstrapService", "agent.v1.CSMService", "agent.v1.EventService",
	"agent.v1.FileService", "agent.v1.HealthService", "agent.v1.LogService", "agent.v1.ProvisioningService",
	"agent.v1.SiteService", "agent.v1.UpdateService",
}

func TestStaticProfileRefusesServices(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{staticAccount("t1", "alice")}}))

	var all []protoreflect.ServiceDescriptor
	protoregistry.GlobalFiles.RangeFilesByPackage("agent.v1", func(f protoreflect.FileDescriptor) bool {
		for i := range f.Services().Len() {
			all = append(all, f.Services().Get(i))
		}
		return true
	})
	var names []string
	for _, svc := range all {
		names = append(names, string(svc.FullName()))
	}
	require.ElementsMatch(t, slices.Concat(servedOnStatic, slices.Collect(maps.Keys(staticRefusedServices))), names,
		"every service is either served or refused on a static node")

	// Every handler answers Unimplemented, so any other answer came from
	// before the service.
	dial := func(t *testing.T, opts ...Option) *grpc.ClientConn {
		srv := NewInsecure(Info{}, nil, opts...)
		for _, svc := range all {
			if svc.Name() == "HealthService" {
				continue // registered by NewInsecure
			}
			desc := &grpc.ServiceDesc{ServiceName: string(svc.FullName())}
			for i := range svc.Methods().Len() {
				desc.Streams = append(desc.Streams, grpc.StreamDesc{
					StreamName:    string(svc.Methods().Get(i).Name()),
					ServerStreams: true, ClientStreams: svc.Methods().Get(i).IsStreamingClient(),
					Handler: func(any, grpc.ServerStream) error { return status.Error(codes.Unimplemented, "reached") },
				})
			}
			srv.RegisterService(desc, nil)
		}
		lis := bufconn.Listen(1 << 20)
		go func() { _ = srv.Serve(lis) }()
		t.Cleanup(srv.Stop)
		conn, err := grpc.NewClient("passthrough:///static.test",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
			grpc.WithTransportCredentials(insecure.NewCredentials()))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	static, hosting := dial(t, WithStaticProfile(store)), dial(t)

	call := func(t *testing.T, conn *grpc.ClientConn, method protoreflect.MethodDescriptor, tenantID string) error {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		stream, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true, ClientStreams: true},
			"/"+string(method.Parent().FullName())+"/"+string(method.Name()))
		require.NoError(t, err)
		if !method.IsStreamingClient() {
			in, err := protoregistry.GlobalTypes.FindMessageByName(method.Input().FullName())
			require.NoError(t, err)
			req := in.New()
			if field := method.Input().Fields().ByName("tenant_id"); field != nil {
				req.Set(field, protoreflect.ValueOfString(tenantID))
			}
			// io.EOF: the answer came before the request was sent.
			if err := stream.SendMsg(req.Interface()); err != io.EOF {
				require.NoError(t, err)
			}
			require.NoError(t, stream.CloseSend())
		}
		// A client that streams sends nothing: the refusal must not wait for it.
		err = stream.RecvMsg(&agentv1.HealthCheckResponse{})
		if err == io.EOF {
			return nil
		}
		return err
	}
	for _, svc := range all {
		what, refused := staticRefusedServices[string(svc.FullName())]
		for i := range svc.Methods().Len() {
			method := svc.Methods().Get(i)
			t.Run(string(svc.Name())+"/"+string(method.Name()), func(t *testing.T) {
				assert.NotEqual(t, codes.FailedPrecondition, status.Code(call(t, hosting, method, "t1")), "other nodes")
				err := call(t, static, method, "t1")
				if !refused {
					assert.NotEqual(t, codes.FailedPrecondition, status.Code(err))
					return
				}
				want := "static node: " + what
				named := !method.IsStreamingClient() && method.Input().Fields().ByName("tenant_id") != nil
				if named {
					want = "static node: alice: " + what
				}
				assert.Equal(t, codes.FailedPrecondition, status.Code(err))
				assert.Equal(t, want, status.Convert(err).Message())
				if named {
					assert.Equal(t, "static node: "+what, status.Convert(call(t, static, method, "unknown")).Message())
				}
			})
		}
	}
}

// Real unary handlers run the unary interceptors, which the streams above
// do not.
func TestStaticProfileRefusesUnaryCalls(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{staticAccount("t1", "alice")}}))
	srv := NewInsecure(Info{}, &Services{Database: &agentv1.UnimplementedDatabaseServiceServer{}, Log: &agentv1.UnimplementedLogServiceServer{}},
		WithStaticProfile(store))
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///static.test",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	_, err = agentv1.NewDatabaseServiceClient(conn).ExecuteSQL(t.Context(), &agentv1.ExecuteSQLRequest{TenantId: "t1", Sql: "SELECT 'private'"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Equal(t, "static node: alice: databases", status.Convert(err).Message())
	_, err = agentv1.NewLogServiceClient(conn).DomainAccessStats(t.Context(), &agentv1.DomainAccessStatsRequest{})
	assert.Equal(t, codes.Unimplemented, status.Code(err), "a served call reaches its handler")
}
