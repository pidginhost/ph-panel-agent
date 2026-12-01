package server_test

import (
	"context"
	"path/filepath"
	"sync"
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

// deferRecorder is an "ssl" stand-in that records whether each call could
// reach the CA.
type deferRecorder struct {
	noopProvisioner
	mu       sync.Mutex
	deferred []bool
}

func (d *deferRecorder) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	d.mu.Lock()
	d.deferred = append(d.deferred, provisioner.CertificateIssuanceDeferred(ctx))
	d.mu.Unlock()
	return d.noopProvisioner.Provision(ctx, tenant)
}

// Panel-driven applies defer CA work: the panel waits on ApplyChange and
// SyncState with a short deadline, and a CA refusal must not fail the
// change. The reconciler issues the certificate afterwards.
func TestPanelAppliesDeferCertificateIssuance(t *testing.T) {
	reg := provisioner.NewRegistry()
	reg.Register(&noopProvisioner{name: "system"})
	reg.Register(&noopProvisioner{name: "web"})
	ssl := &deferRecorder{noopProvisioner: noopProvisioner{name: "ssl"}}
	reg.Register(ssl)
	orch := orchestrator.New(reg, "/home", true, true, false)

	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice", Status: "active"}},
	}))
	idempo, err := state.NewIdempotency(store, time.Hour)
	require.NoError(t, err)
	srv := server.NewInsecureWithProvisioning(server.Info{AgentID: "test", Hostname: "test", OS: "test", Version: "dev"}, orch, store, idempo)
	conn, stop := startBufconnServer(t, srv)
	defer stop()
	defer conn.Close()
	client := agentv1.NewProvisioningServiceClient(conn)

	create := domainCreateReq("op-defer", "defer.example.com")
	create.GetDomain().SslEnabled = true
	res, err := client.ApplyChange(context.Background(), create)
	require.NoError(t, err)
	require.True(t, res.Success, res.Message)

	_, err = client.SyncState(context.Background(), &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t1", Username: "alice", Status: "active",
		Domains: []*agentv1.Domain{{Name: "sync.example.com", DocumentRoot: "/home/alice/public_html", SslEnabled: true}},
	}}})
	require.NoError(t, err)

	ssl.mu.Lock()
	defer ssl.mu.Unlock()
	require.NotEmpty(t, ssl.deferred)
	for i, deferred := range ssl.deferred {
		assert.True(t, deferred, "ssl call %d could reach the CA inside a panel apply", i)
	}
}
