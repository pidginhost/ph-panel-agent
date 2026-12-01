package control

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
)

// TestDial_RejectsMissingEndpoint ensures startup-time validation catches
// an empty endpoint before any connection is attempted.
func TestDial_RejectsMissingEndpoint(t *testing.T) {
	t.Parallel()
	_, err := Dial("", &tls.Config{MinVersion: tls.VersionTLS13})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "panel endpoint")
}

// TestDial_RejectsNilTLS ensures we never dial without explicit TLS
// configuration — this is a defence-in-depth guard against a future
// refactor accidentally dropping mTLS.
func TestDial_RejectsNilTLS(t *testing.T) {
	t.Parallel()
	_, err := Dial("panel.example.com:443", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tls config")
}

// captureServer is a minimal ControlServiceServer that records each
// Heartbeat it receives so tests can assert on the wire contents.
type captureServer struct {
	panelv1.UnimplementedControlServiceServer

	mu        chan struct{}
	callCount atomic.Int64
	lastReq   atomic.Pointer[panelv1.HeartbeatRequest]
}

func newCaptureServer() *captureServer {
	return &captureServer{mu: make(chan struct{}, 16)}
}

func (c *captureServer) Heartbeat(_ context.Context, req *panelv1.HeartbeatRequest) (*panelv1.HeartbeatResponse, error) {
	c.callCount.Add(1)
	c.lastReq.Store(req)
	select {
	case c.mu <- struct{}{}:
	default:
	}
	return &panelv1.HeartbeatResponse{ServerTime: timestamppb.Now()}, nil
}

// TestLoop_EndToEndWithRealGRPCClient verifies that the generated
// ControlServiceClient satisfies the Sender interface and that a
// heartbeat sent by the Loop round-trips correctly through grpc-go.
//
// This is the one test that exercises the real proto-generated wiring
// (marshal, transport, unmarshal). The unit tests in loop_test.go cover
// loop behaviour with fakes; this test covers the integration seam.
func TestLoop_EndToEndWithRealGRPCClient(t *testing.T) {
	t.Parallel()

	// Spin up an in-memory gRPC server hosting the Control service.
	lis := bufconn.Listen(1 << 16)
	t.Cleanup(func() { _ = lis.Close() })

	srv := grpc.NewServer()
	capture := newCaptureServer()
	panelv1.RegisterControlServiceServer(srv, capture)

	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.GracefulStop()
		<-serverDone
	})

	// Dial the in-memory server. We intentionally use insecure credentials
	// here — the mTLS path is covered by the separate Dial() unit tests;
	// wiring it up with real certs belongs in a higher-tier integration
	// suite. This test is about proto/transport correctness.
	conn, err := grpc.NewClient(
		"passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	client := panelv1.NewControlServiceClient(conn)

	// Assert at compile time that the generated client satisfies Sender.
	// If proto regeneration ever breaks this, the test fails to build.
	var _ Sender = client

	loop, err := NewLoop(client, &fakeSampler{}, LoopConfig{
		Interval: time.Hour, // only the initial send matters here
		Timeout:  2 * time.Second,
	}, testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	select {
	case <-capture.mu:
	case <-time.After(2 * time.Second):
		t.Fatal("server did not receive a heartbeat within 2s")
	}

	got := capture.lastReq.Load()
	require.NotNil(t, got)
	assert.Equal(t, "node-42", got.NodeId)
	assert.Equal(t, "v1.2.3", got.AgentVersion)
	assert.NotNil(t, got.SentAt, "sent_at must cross the wire")

	cancel()
	<-done
}
