package server_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type revisionsProbe struct {
	noopProvisioner
	mu   sync.Mutex
	last *int
	runs int
}

func (p *revisionsProbe) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.last, p.runs = t.Revisions, p.runs+1
	return &provisioner.Result{Changed: 1}, nil
}

func newRevisionsHarness(t *testing.T, initial *agentv1.DesiredState) (agentv1.ProvisioningServiceClient, *state.Store, *revisionsProbe) {
	t.Helper()
	probe := &revisionsProbe{noopProvisioner: noopProvisioner{name: "system"}}
	reg := provisioner.NewRegistry()
	reg.Register(probe)
	orch := orchestrator.New(reg, "/home", true, false, false)
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, initial))
	client, cleanup := startProvisioningClient(t, orch, store, nil)
	t.Cleanup(cleanup)
	return client, store, probe
}

func keeping(n uint32) *agentv1.StaticRevisions { return &agentv1.StaticRevisions{Keep: n} }

func revisionsState(keep *agentv1.StaticRevisions) *agentv1.DesiredState {
	return &agentv1.DesiredState{Tenants: []*agentv1.Tenant{
		{Id: "t1", Username: "alice", Status: "active", StaticRevisions: keep},
	}}
}

func storedRevisions(t *testing.T, store *state.Store, id string) *agentv1.StaticRevisions {
	t.Helper()
	ds, err := orchestrator.LoadDesiredState(store)
	require.NoError(t, err)
	for _, tenant := range ds.GetTenants() {
		if tenant.GetId() == id {
			return tenant.GetStaticRevisions()
		}
	}
	require.Fail(t, "tenant not stored", id)
	return nil
}

// assertKeep tells an absent setting apart from one that keeps none.
func assertKeep(t *testing.T, want, got *agentv1.StaticRevisions) {
	t.Helper()
	assert.True(t, proto.Equal(want, got), "want %v, got %v", want, got)
}

func tenantRequest(id string, ct agentv1.ChangeType, tenant *agentv1.Tenant) *agentv1.ChangeRequest {
	return &agentv1.ChangeRequest{TenantId: id, Type: ct, Change: &agentv1.ChangeRequest_Tenant{Tenant: tenant}}
}

func TestStaticRevisionsValidated(t *testing.T) {
	initial := revisionsState(keeping(2))
	sync := func(keep uint32) func(context.Context, agentv1.ProvisioningServiceClient) error {
		return func(ctx context.Context, c agentv1.ProvisioningServiceClient) error {
			_, err := c.SyncState(ctx, revisionsState(keeping(keep)))
			return err
		}
	}
	change := func(id string, ct agentv1.ChangeType, keep uint32) func(context.Context, agentv1.ProvisioningServiceClient) error {
		return func(ctx context.Context, c agentv1.ProvisioningServiceClient) error {
			res, err := c.ApplyChange(ctx, tenantRequest(id, ct, &agentv1.Tenant{Id: id, Username: "u" + id, StaticRevisions: keeping(keep)}))
			if err == nil && !res.Success {
				return status.Error(codes.Unknown, res.Message)
			}
			return err
		}
	}
	for _, tc := range []struct {
		name string
		call func(context.Context, agentv1.ProvisioningServiceClient) error
		want codes.Code
	}{
		{"sync of 5", sync(5), codes.OK},
		{"sync of 6", sync(6), codes.InvalidArgument},
		{"update of 0", change("t1", agentv1.ChangeType_UPDATE, 0), codes.OK},
		{"update of 6", change("t1", agentv1.ChangeType_UPDATE, 6), codes.InvalidArgument},
		{"create of 6", change("t2", agentv1.ChangeType_CREATE, 6), codes.InvalidArgument},
		{"create again of 6", change("t1", agentv1.ChangeType_CREATE, 6), codes.InvalidArgument},
		{"update of an unknown account with 6", change("t2", agentv1.ChangeType_UPDATE, 6), codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, store, probe := newRevisionsHarness(t, initial)
			err := tc.call(context.Background(), client)
			require.Equal(t, tc.want, status.Code(err), "%v", err)
			if tc.want == codes.OK {
				return
			}
			assert.Contains(t, err.Error(), "from 0 to 5")
			assert.Zero(t, probe.runs)
			stored, err := orchestrator.LoadDesiredState(store)
			require.NoError(t, err)
			assert.True(t, proto.Equal(initial, stored))
		})
	}
}

func TestStaticRevisionsSurviveUpdate(t *testing.T) {
	update := func(keep *agentv1.StaticRevisions) func(context.Context, *testing.T, agentv1.ProvisioningServiceClient) {
		return func(ctx context.Context, t *testing.T, c agentv1.ProvisioningServiceClient) {
			res, err := c.ApplyChange(ctx, tenantRequest("t1", agentv1.ChangeType_UPDATE,
				&agentv1.Tenant{Id: "t1", Limits: &agentv1.ResourceLimits{PidsMax: 7}, StaticRevisions: keep}))
			require.NoError(t, err)
			require.True(t, res.Success, res.Message)
		}
	}
	create := func(keep *agentv1.StaticRevisions) func(context.Context, *testing.T, agentv1.ProvisioningServiceClient) {
		return func(ctx context.Context, t *testing.T, c agentv1.ProvisioningServiceClient) {
			res, err := c.ApplyChange(ctx, tenantRequest("t1", agentv1.ChangeType_CREATE,
				&agentv1.Tenant{Id: "t1", Username: "alice", Limits: &agentv1.ResourceLimits{PidsMax: 7}, StaticRevisions: keep}))
			require.NoError(t, err)
			require.True(t, res.Success, res.Message)
		}
	}
	fullSync := func(keep *agentv1.StaticRevisions) func(context.Context, *testing.T, agentv1.ProvisioningServiceClient) {
		return func(ctx context.Context, t *testing.T, c agentv1.ProvisioningServiceClient) {
			desired := revisionsState(keep)
			desired.Tenants[0].Limits = &agentv1.ResourceLimits{PidsMax: 7}
			res, err := c.SyncState(ctx, desired)
			require.NoError(t, err)
			require.True(t, res.Success)
		}
	}
	five, none := 5, 0
	for _, tc := range []struct {
		name   string
		stored *agentv1.StaticRevisions
		call   func(context.Context, *testing.T, agentv1.ProvisioningServiceClient)
		want   *agentv1.StaticRevisions
		info   *int // what the provisioners are told
	}{
		{"update without it", keeping(5), update(nil), keeping(5), &five},
		{"update with keep 0", keeping(5), update(keeping(0)), keeping(0), &none},
		{"create again without it", keeping(5), create(nil), keeping(5), &five},
		{"create again with keep 0", keeping(5), create(keeping(0)), keeping(0), &none},
		{"full sync without it", keeping(5), fullSync(nil), keeping(5), &five},
		{"full sync without it keeps none", keeping(0), fullSync(nil), keeping(0), &none},
		{"full sync with keep 0", keeping(5), fullSync(keeping(0)), keeping(0), &none},
		{"update of an older account", nil, update(nil), nil, nil},
		{"full sync of an older account", nil, fullSync(nil), nil, nil},
		{"first full sync with keep 0", nil, fullSync(keeping(0)), keeping(0), &none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, store, probe := newRevisionsHarness(t, revisionsState(tc.stored))
			tc.call(context.Background(), t, client)
			assertKeep(t, tc.want, storedRevisions(t, store, "t1"))
			require.Positive(t, probe.runs)
			assert.Equal(t, tc.info, probe.last)
		})
	}
}
