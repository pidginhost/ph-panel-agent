package server_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// countingProvisioner records the number of times each lifecycle method
// is called so tests can verify whether an operation was actually
// executed (cache miss) or short-circuited (cache hit / singleflight).
type countingProvisioner struct {
	name       string
	provisions atomic.Int64
}

func (c *countingProvisioner) Name() string { return c.name }

func (c *countingProvisioner) Provision(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	c.provisions.Add(1)
	return &provisioner.Result{Changed: 1}, nil
}

func (c *countingProvisioner) Deprovision(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (c *countingProvisioner) Suspend(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (c *countingProvisioner) Resume(_ context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{Changed: 1}, nil
}

func (c *countingProvisioner) Validate(_ context.Context) error { return nil }

// idempotencyFixture wires together a minimal but real stack: a counting
// system provisioner, an orchestrator, a store with a seeded tenant, an
// idempotency cache, and an insecure gRPC server. The returned closer
// tears everything down when the test completes.
type idempotencyFixture struct {
	client agentv1.ProvisioningServiceClient
	system *countingProvisioner
	store  *state.Store
	idempo *state.Idempotency
	close  func()
}

func newIdempotencyFixture(t *testing.T) *idempotencyFixture {
	t.Helper()

	reg := provisioner.NewRegistry()
	sys := &countingProvisioner{name: "system"}
	reg.Register(sys)
	// Domain changes require "web" and "ssl" per the orchestrator's
	// dependency list. Use noop stand-ins; the counter on "system"
	// is what tests actually assert on to detect re-execution.
	reg.Register(&noopProvisioner{name: "web"})
	reg.Register(&noopProvisioner{name: "ssl"})

	orch := orchestrator.New(reg, "/home", true, true, false)

	storePath := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(storePath)
	require.NoError(t, err)

	idempo, err := state.NewIdempotency(store, time.Hour)
	require.NoError(t, err)

	// Seed a tenant so ApplyChange can target something real.
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}))

	srv := server.NewInsecureWithProvisioning(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, orch, store, idempo)
	conn, stopServer := startBufconnServer(t, srv)

	return &idempotencyFixture{
		client: agentv1.NewProvisioningServiceClient(conn),
		system: sys,
		store:  store,
		idempo: idempo,
		close: func() {
			_ = conn.Close()
			stopServer()
			_ = store.Close()
		},
	}
}

func domainCreateReq(opID, name string) *agentv1.ChangeRequest {
	return &agentv1.ChangeRequest{
		TenantId:    "t1",
		Type:        agentv1.ChangeType_CREATE,
		OperationId: opID,
		Change: &agentv1.ChangeRequest_Domain{
			Domain: &agentv1.Domain{Name: name, DocumentRoot: "/home/alice/public_html"},
		},
	}
}

func TestApplyChange_RetryWithSameOpIDReturnsCachedResult(t *testing.T) {
	t.Parallel()
	f := newIdempotencyFixture(t)
	defer f.close()

	req := domainCreateReq("op-1", "example.com")

	r1, err := f.client.ApplyChange(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, r1.Success)
	assert.EqualValues(t, 1, f.system.provisions.Load(), "first call must execute")

	// Issue the exact same request again. The cached response must
	// return without re-executing the provisioner.
	r2, err := f.client.ApplyChange(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, r1.Success, r2.Success)
	assert.Equal(t, r1.Message, r2.Message)
	assert.EqualValues(t, 1, f.system.provisions.Load(),
		"retry with same op_id must NOT re-execute the provisioner")
}

func TestApplyChange_DifferentOpIDsExecuteIndependently(t *testing.T) {
	t.Parallel()
	f := newIdempotencyFixture(t)
	defer f.close()

	_, err := f.client.ApplyChange(context.Background(), domainCreateReq("op-1", "a.example.com"))
	require.NoError(t, err)
	_, err = f.client.ApplyChange(context.Background(), domainCreateReq("op-2", "b.example.com"))
	require.NoError(t, err)

	assert.EqualValues(t, 2, f.system.provisions.Load(),
		"distinct op_ids must each execute the change")
}

func TestApplyChange_EmptyOpIDBypassesCache(t *testing.T) {
	t.Parallel()
	f := newIdempotencyFixture(t)
	defer f.close()

	// Two CREATEs with empty op_id but distinct primary keys — both
	// must reach the orchestrator. Distinct keys avoid the apply-time
	// duplicate guard so we can observe the "no caching" behaviour
	// directly via the system provisioner counter.
	_, err := f.client.ApplyChange(context.Background(), domainCreateReq("", "first.example.com"))
	require.NoError(t, err)
	_, err = f.client.ApplyChange(context.Background(), domainCreateReq("", "second.example.com"))
	require.NoError(t, err)

	assert.EqualValues(t, 2, f.system.provisions.Load(),
		"empty op_id must always execute; there is no caching")
}

func TestApplyChange_SameOpIDDifferentPayloadIsRejected(t *testing.T) {
	t.Parallel()
	f := newIdempotencyFixture(t)
	defer f.close()

	_, err := f.client.ApplyChange(context.Background(), domainCreateReq("op-1", "first.example.com"))
	require.NoError(t, err)

	// Reusing "op-1" with a different domain is a contract violation by
	// the panel. The agent must refuse it rather than returning the
	// cached first response (which describes a different operation).
	_, err = f.client.ApplyChange(context.Background(), domainCreateReq("op-1", "second.example.com"))
	require.Error(t, err)

	st, ok := status.FromError(err)
	require.True(t, ok, "expected a gRPC status error")
	assert.Equal(t, codes.InvalidArgument, st.Code(),
		"op_id reuse with different payload must surface as InvalidArgument")
}

func TestApplyChange_ConcurrentSameOpIDCoalesceToOneExecution(t *testing.T) {
	t.Parallel()
	f := newIdempotencyFixture(t)
	defer f.close()

	const concurrency = 16
	req := domainCreateReq("op-concurrent", "shared.example.com")

	var wg sync.WaitGroup
	wg.Add(concurrency)
	errs := make(chan error, concurrency)
	for range concurrency {
		go func() {
			defer wg.Done()
			_, err := f.client.ApplyChange(context.Background(), req)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	// singleflight must collapse the 16 in-flight calls onto a single
	// execution of the change. The cache then absorbs any late arrivals
	// that see the populated entry.
	assert.EqualValues(t, 1, f.system.provisions.Load(),
		"concurrent retries of the same op_id must execute the change exactly once")
}

func TestApplyChange_ConcurrentSameOpIDDifferentPayloadRejectsAtLeastOne(t *testing.T) {
	t.Parallel()
	f := newIdempotencyFixture(t)
	defer f.close()

	// Two requests that share an operation_id but carry different
	// payloads (a panel-side contract violation) fired in parallel.
	// Per-op_id serialisation inside the handler must force one of
	// them to observe the other's cache entry and return
	// InvalidArgument — both silently succeeding would mean two
	// different domains got provisioned under the same supposedly
	// idempotent op, masking the panel bug.
	//
	// Repeated over many rounds with distinct op_ids so uncommon
	// goroutine interleavings surface reliably.
	const rounds = 20
	for i := 0; i < rounds; i++ {
		opID := fmt.Sprintf("op-shared-%d", i)
		rA := domainCreateReq(opID, fmt.Sprintf("a%d.example.com", i))
		rB := domainCreateReq(opID, fmt.Sprintf("b%d.example.com", i))

		var errA, errB error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, errA = f.client.ApplyChange(context.Background(), rA) }()
		go func() { defer wg.Done(); _, errB = f.client.ApplyChange(context.Background(), rB) }()
		wg.Wait()

		// At least one must surface InvalidArgument. The winner of the
		// serialisation races to cache first; the other arrives, sees
		// the mismatched hash, and returns InvalidArgument.
		aInvalid := errA != nil && status.Code(errA) == codes.InvalidArgument
		bInvalid := errB != nil && status.Code(errB) == codes.InvalidArgument
		assert.Truef(t, aInvalid || bInvalid,
			"round %d: at least one concurrent same-op_id-different-payload call must be rejected; got errA=%v errB=%v",
			i, errA, errB)
	}
}

func TestApplyChange_CachePersistsAcrossServerRestart(t *testing.T) {
	t.Parallel()

	// Build a store + idempotency that we can re-open under a new server
	// to simulate an agent restart between retries.
	storePath := filepath.Join(t.TempDir(), "state.db")

	// --- first incarnation ---
	store1, err := state.Open(storePath)
	require.NoError(t, err)
	idempo1, err := state.NewIdempotency(store1, time.Hour)
	require.NoError(t, err)

	reg := provisioner.NewRegistry()
	sys := &countingProvisioner{name: "system"}
	reg.Register(sys)
	reg.Register(&noopProvisioner{name: "web"})
	reg.Register(&noopProvisioner{name: "ssl"})
	orch := orchestrator.New(reg, "/home", true, true, false)
	require.NoError(t, orchestrator.SaveDesiredState(store1, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}))

	srv1 := server.NewInsecureWithProvisioning(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, orch, store1, idempo1)
	conn1, stopServer1 := startBufconnServer(t, srv1)
	client1 := agentv1.NewProvisioningServiceClient(conn1)

	req := domainCreateReq("op-persist", "persist.example.com")
	_, err = client1.ApplyChange(context.Background(), req)
	require.NoError(t, err)
	require.EqualValues(t, 1, sys.provisions.Load())

	// Tear down.
	_ = conn1.Close()
	stopServer1()
	require.NoError(t, store1.Close())

	// --- second incarnation, same store ---
	store2, err := state.Open(storePath)
	require.NoError(t, err)
	defer store2.Close()
	idempo2, err := state.NewIdempotency(store2, time.Hour)
	require.NoError(t, err)

	// Re-use the SAME orchestrator+registry so the counter is shared;
	// the key point is the cache, not the stats plumbing.
	srv2 := server.NewInsecureWithProvisioning(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, orch, store2, idempo2)
	conn2, stopServer2 := startBufconnServer(t, srv2)
	defer stopServer2()
	defer conn2.Close()
	client2 := agentv1.NewProvisioningServiceClient(conn2)

	// Retry the operation after the "restart". It must come back from
	// the persistent cache without re-executing.
	_, err = client2.ApplyChange(context.Background(), req)
	require.NoError(t, err)
	assert.EqualValues(t, 1, sys.provisions.Load(),
		fmt.Sprintf("provisioner executed %d times — cache did not persist across reopen", sys.provisions.Load()))
}
