package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

func serveBootstrapTest(t *testing.T, svc *bootstrapService) *bufconn.Listener {
	t.Helper()
	srv := NewWithCertStore(Info{}, svc.deps.CertStore, nil, nil, nil, nil,
		svc, NewAlertService(nil), NewEventService(nil), nil, "",
		nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	lis := bufconn.Listen(1 << 20)
	go srv.Serve(lis)
	t.Cleanup(func() {
		srv.Stop()
		require.NoError(t, lis.Close())
	})
	return lis
}

func dialBootstrapTest(t *testing.T, lis *bufconn.Listener, panel tls.Certificate) *grpc.ClientConn {
	t.Helper()
	var certs []tls.Certificate
	if len(panel.Certificate) != 0 {
		certs = []tls.Certificate{panel}
	}
	conn, err := grpc.NewClient("passthrough:///bootstrap-agent",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			Certificates: certs,
			// #nosec G402 -- bootstrap serves a self-signed certificate; this test exercises the service's client authentication
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		})),
	)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestBootstrapConnection_RequiresTransportContext(t *testing.T) {
	ca := newTestCA(t)
	svc, _, _, store := newTestBootstrapService(t, ca)
	p, ok := peer.FromContext(panelPeerContext(t, ca))
	require.True(t, ok)
	ctx := peer.NewContext(context.Background(), p)
	resp, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Nil(t, resp)
	assertNotRegistered(t, svc, store)
}

func TestBootstrapConnection_RejectsInvalidInputs(t *testing.T) {
	for _, tc := range []struct {
		name string
		code codes.Code
	}{
		{"unauthenticated", codes.Unauthenticated},
		{"expired panel leaf", codes.Unauthenticated},
		{"oversized token", codes.ResourceExhausted},
		{"malformed certificate", codes.InvalidArgument},
		{"oversized certificate", codes.ResourceExhausted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := newTestCA(t)
			svc, key, _, store := newTestBootstrapService(t, ca)
			panel := issueTestLeaf(t, ca, testPanelCN, nil, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
			panel.Certificate = append(panel.Certificate, ca.CertDER)
			switch tc.name {
			case "unauthenticated":
				panel = tls.Certificate{}
			case "expired panel leaf":
				template := *panel.Leaf
				template.NotBefore = time.Now().Add(-2 * time.Hour)
				template.NotAfter = time.Now().Add(-time.Hour)
				der, err := x509.CreateCertificate(rand.Reader, &template, ca.Cert, panel.Leaf.PublicKey, ca.Key)
				require.NoError(t, err)
				panel.Certificate[0] = der
				panel.Leaf = nil
			}
			client := agentv1.NewBootstrapServiceClient(dialBootstrapTest(t, serveBootstrapTest(t, svc), panel))
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			token := "test-token"
			if tc.name == "oversized token" {
				token = strings.Repeat("x", 4<<20)
			}
			_, err := client.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: token})
			req := &agentv1.BootstrapFinalizeRequest{
				AgentId: testNodeID, SignedCert: signAgentCert(t, ca, key), CaCert: ca.CertPEM,
			}
			switch tc.name {
			case "malformed certificate", "oversized certificate":
				require.NoError(t, err)
				if tc.name == "malformed certificate" {
					req.SignedCert = []byte("invalid PEM")
				} else {
					req.SignedCert = []byte(strings.Repeat("x", 4<<20))
				}
			default:
				require.Equal(t, tc.code, status.Code(err))
			}
			if tc.name != "oversized token" {
				_, err = client.Finalize(ctx, req)
				assert.Equal(t, tc.code, status.Code(err))
			}
			assertNotRegistered(t, svc, store)
		})
	}
}

func TestBootstrapConnection_ConcurrentFinalize(t *testing.T) {
	ca := newTestCA(t)
	svc, key, _, store := newTestBootstrapService(t, ca)
	var finalized atomic.Int32
	svc.deps.OnFinalize = func() { finalized.Add(1) }
	lis := serveBootstrapTest(t, svc)
	panel := issueTestLeaf(t, ca, testPanelCN, nil, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	panel.Certificate = append(panel.Certificate, ca.CertDER)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clients := make([]agentv1.BootstrapServiceClient, 2)
	for i := range clients {
		clients[i] = agentv1.NewBootstrapServiceClient(dialBootstrapTest(t, lis, panel))
		_, err := clients[i].Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
		require.NoError(t, err)
	}
	start := make(chan struct{})
	results := make(chan codes.Code, len(clients))
	req := &agentv1.BootstrapFinalizeRequest{
		AgentId: testNodeID, SignedCert: signAgentCert(t, ca, key), CaCert: ca.CertPEM,
	}
	for _, client := range clients {
		go func() {
			<-start
			_, err := client.Finalize(ctx, req)
			results <- status.Code(err)
		}()
	}
	close(start)
	assert.ElementsMatch(t, []codes.Code{codes.OK, codes.FailedPrecondition}, []codes.Code{<-results, <-results})
	assert.EqualValues(t, 1, finalized.Load())
	id, err := store.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Equal(t, testNodeID, string(id))
}

// Connections may share the exact panel leaf. Only the connection that
// proved the bootstrap token may use the token-less Finalize request.
func TestBootstrapConnection_FinalizeRequiresOwnInitiate(t *testing.T) {
	for _, scenario := range []string{
		"same panel leaf", "different panel leaf", "rejected initiate",
		"failed finalize", "reconnected panel",
	} {
		t.Run(scenario, func(t *testing.T) {
			ca := newTestCA(t)
			svc, key, _, store := newTestBootstrapService(t, ca)
			lis := serveBootstrapTest(t, svc)
			panel := issueTestLeaf(t, ca, testPanelCN, nil, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
			panel.Certificate = append(panel.Certificate, ca.CertDER)
			conn := dialBootstrapTest(t, lis, panel)
			client := agentv1.NewBootstrapServiceClient(conn)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := client.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
			require.NoError(t, err)
			req := &agentv1.BootstrapFinalizeRequest{
				AgentId: testNodeID, SignedCert: signAgentCert(t, ca, key), CaCert: ca.CertPEM,
			}
			if scenario == "failed finalize" {
				_, err = client.Finalize(ctx, &agentv1.BootstrapFinalizeRequest{CaCert: []byte("invalid PEM")})
				require.Equal(t, codes.InvalidArgument, status.Code(err))
			}
			if scenario == "different panel leaf" {
				panel = issueTestLeaf(t, ca, testPanelCN, nil, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
				panel.Certificate = append(panel.Certificate, ca.CertDER)
			}
			if scenario == "reconnected panel" {
				require.NoError(t, conn.Close())
			}
			other := agentv1.NewBootstrapServiceClient(dialBootstrapTest(t, lis, panel))
			if scenario == "rejected initiate" {
				_, err = other.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "wrong-token"})
				require.Equal(t, codes.Unauthenticated, status.Code(err))
			}
			_, err = other.Finalize(ctx, req)
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "a different connection must prove the token first")
			assertNotRegistered(t, svc, store)

			if scenario == "reconnected panel" {
				_, err = other.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
				require.NoError(t, err)
				client = other
			}
			// Rejected calls on another connection do not revoke the original
			// connection's authorization, including after a failed Finalize.
			_, err = client.Finalize(ctx, req)
			require.NoError(t, err)
			assert.Equal(t, ModeRegistered, svc.deps.CertStore.Mode())
		})
	}
}
