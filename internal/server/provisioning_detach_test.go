package server_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// blockingProvisioner pauses inside Provision until the test releases it,
// then records whether the context it was handed had been canceled. It lets
// the test cancel the inbound RPC mid-provision and observe whether the
// cancellation reached the provisioning work.
type blockingProvisioner struct {
	name     string
	started  chan struct{}
	proceed  chan struct{}
	recorded chan struct{}
	ctxErr   error
}

func (b *blockingProvisioner) Name() string { return b.name }

func (b *blockingProvisioner) Provision(ctx context.Context, _ *provisioner.TenantInfo) (*provisioner.Result, error) {
	close(b.started)
	<-b.proceed
	b.ctxErr = ctx.Err() // happens-before the close below; test reads after <-recorded
	close(b.recorded)
	return &provisioner.Result{Changed: 1}, nil
}

func (b *blockingProvisioner) Deprovision(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (b *blockingProvisioner) Suspend(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (b *blockingProvisioner) Resume(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (b *blockingProvisioner) Validate(context.Context) error { return nil }

// TestApplyChange_ProvisioningSurvivesClientCancel is the regression guard
// for the SSL first-provision deadline bug. A cold ACME issuance outlasts the
// panel's per-call ApplyChange deadline (~10s); if the client's cancel reached
// the provisioning work, the cert would be issued but the nginx reload that
// activates :443 would be skipped. The agent therefore detaches the
// orchestrator Sync from the inbound RPC ctx. This test cancels the RPC while
// a provisioner is mid-run and asserts the provisioning context is NOT
// canceled.
func TestApplyChange_ProvisioningSurvivesClientCancel(t *testing.T) {
	bp := &blockingProvisioner{
		name:     "system",
		started:  make(chan struct{}),
		proceed:  make(chan struct{}),
		recorded: make(chan struct{}),
	}

	reg := provisioner.NewRegistry()
	reg.Register(bp)
	reg.Register(&noopProvisioner{name: "web"})
	reg.Register(&noopProvisioner{name: "ssl"})

	orch := orchestrator.New(reg, "/home", true, true, false)

	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}))

	srv := server.NewInsecureWithProvisioning(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, orch, store, nil)
	conn, stop := startBufconnServer(t, srv)
	defer stop()
	client := agentv1.NewProvisioningServiceClient(conn)

	ctx, cancel := context.WithCancel(context.Background())
	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		// Returns codes.Canceled once we cancel below; the agent keeps
		// provisioning regardless, which is the whole point.
		_, _ = client.ApplyChange(ctx, domainCreateReq("op-detach", "detach.example.com"))
	}()

	<-bp.started // provisioner is now mid-run, holding the request open
	cancel()     // client gives up, exactly like the panel's per-call timeout
	<-callDone   // ensure the cancel has propagated to the server handler
	time.Sleep(100 * time.Millisecond)
	close(bp.proceed) // let the provisioner finish and sample its ctx
	<-bp.recorded

	assert.NoError(t, bp.ctxErr,
		"provisioning ctx must stay live after the client cancels the ApplyChange RPC")
}

// TestApplyChange_ProvisioningCanceledOnShutdown is the companion guard to the
// client-cancel test: the detached provisioning Sync must still honour the
// agent's own lifetime. When the base context wired via WithBaseContext is
// canceled (SIGTERM), in-flight provisioning is canceled so GracefulStop is
// not forced to wait out provisionWorkTimeout. This is the asymmetry: a panel
// cancel does NOT abort provisioning, but an agent shutdown does.
func TestApplyChange_ProvisioningCanceledOnShutdown(t *testing.T) {
	bp := &blockingProvisioner{
		name:     "system",
		started:  make(chan struct{}),
		proceed:  make(chan struct{}),
		recorded: make(chan struct{}),
	}

	reg := provisioner.NewRegistry()
	reg.Register(bp)
	reg.Register(&noopProvisioner{name: "web"})
	reg.Register(&noopProvisioner{name: "ssl"})

	orch := orchestrator.New(reg, "/home", true, true, false)

	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}))

	baseCtx, shutdown := context.WithCancel(context.Background())
	srv := server.NewInsecureWithProvisioning(server.Info{
		AgentID: "test", Hostname: "test", OS: "test", Version: "dev",
	}, orch, store, nil, server.WithBaseContext(baseCtx))
	conn, stop := startBufconnServer(t, srv)
	defer stop()
	client := agentv1.NewProvisioningServiceClient(conn)

	callDone := make(chan struct{})
	go func() {
		defer close(callDone)
		// Client never cancels; only the agent's base ctx does.
		_, _ = client.ApplyChange(context.Background(), domainCreateReq("op-shutdown", "shutdown.example.com"))
	}()

	<-bp.started      // provisioner is now mid-run
	shutdown()        // agent receives SIGTERM — base ctx canceled
	close(bp.proceed) // let the provisioner finish and sample its ctx
	<-bp.recorded

	assert.ErrorIs(t, bp.ctxErr, context.Canceled,
		"provisioning ctx must be canceled when the agent base context (shutdown) is canceled")
	select {
	case <-callDone:
	case <-time.After(2 * time.Second):
		t.Fatal("ApplyChange did not return after shutdown canceled provisioning")
	}
}
