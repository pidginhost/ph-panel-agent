package server_test

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func startBufconnServer(t *testing.T, srv *server.Server) (*grpc.ClientConn, func()) {
	t.Helper()

	lis := bufconn.Listen(1 << 20)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(lis)
	}()

	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = lis.Close()
			srv.Stop()
			<-done
		})
	}
	t.Cleanup(cleanup)

	conn, err := grpc.NewClient(
		"passthrough:///"+bufconnTarget(t.Name()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, cleanup
}

func bufconnTarget(name string) string {
	name = strings.NewReplacer("/", "-", " ", "-").Replace(name)
	if name == "" {
		return "server-test"
	}
	return name
}

func startProvisioningClient(t *testing.T, orch *orchestrator.Orchestrator, store *state.Store, idempo *state.Idempotency) (agentv1.ProvisioningServiceClient, func()) {
	t.Helper()

	srv := server.NewInsecureWithProvisioning(server.Info{
		AgentID:  "test-agent",
		Hostname: "test-host",
		OS:       "debian-12",
		Version:  "dev",
	}, orch, store, idempo)
	conn, stopServer := startBufconnServer(t, srv)
	cleanup := func() {
		_ = conn.Close()
		stopServer()
	}
	return agentv1.NewProvisioningServiceClient(conn), cleanup
}
