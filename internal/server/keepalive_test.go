package server

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// The panel pings every 30 seconds, and a backup or restore sends nothing
// until it ends. The server must not take those pings for abuse and cut the
// call, nor cut the connection while it is idle.
func TestServerKeepsSilentLongCallsOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cert, _ := generateTestCert(t)
		finish := func(ctx context.Context, _ any, _ *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
			select {
			case <-time.After(30 * time.Minute):
				return nil, status.Error(codes.AlreadyExists, "finished")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		srv := NewWithCertStore(Info{}, NewCertStore(cert), nil, nil, nil, nil,
			NewBootstrapService(BootstrapDeps{}), NewAlertService(nil), NewEventService(nil), nil, "",
			nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, WithUnaryInterceptor(finish))
		lis := bufconn.Listen(1 << 20)
		go func() { _ = srv.Serve(lis) }()
		defer srv.Stop()

		// The panel's values, from pkg/agentclient.
		conn, err := grpc.NewClient("passthrough:///agent",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
			// #nosec G402 -- the bootstrap certificate is self-signed; this test exercises keepalive only
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})),
			grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}))
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()

		client := agentv1.NewBootstrapServiceClient(conn)
		for range 2 {
			_, err = client.Initiate(t.Context(), &agentv1.BootstrapInitiateRequest{})
			require.Equal(t, codes.AlreadyExists, status.Code(err), "%v", err)
			time.Sleep(30 * time.Minute)
		}
	})
}
