package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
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

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/dns/knot"
)

// testPanelCN is the Subject CN the panel stamps on its own leaf
// (panel core/internal/ca/panel_cert.go). Spelled out here rather than
// taken from the production constant so a drift on either side fails.
const testPanelCN = "phpanel-core"

// testNodeID is shaped like the node UUID the panel stamps as the CN of
// every agent leaf it signs.
const testNodeID = "5b0f3c1e-8d2a-4f6b-9c7e-1a2b3c4d5e6f"

// issueTestLeaf signs a fresh ECDSA leaf with the given CN, DNS SANs, and
// extended key usages under ca. With no usages the certificate carries no
// EKU extension at all, which x509 chain verification treats as valid for
// any purpose.
func issueTestLeaf(t *testing.T, ca *testCA, cn string, dnsNames []string, eku ...x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &key.PublicKey, ca.Key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// verifiedPeerContext simulates what the registered-mode TLS layer hands
// the interceptors after it verified chain against the fleet CA.
func verifiedPeerContext(chain ...*x509.Certificate) context.Context {
	state := tls.ConnectionState{PeerCertificates: chain}
	if len(chain) > 0 {
		state.VerifiedChains = [][]*x509.Certificate{chain}
	}
	return peer.NewContext(context.Background(), &peer.Peer{
		Addr:     &net.IPAddr{IP: net.ParseIP("192.0.2.10")},
		AuthInfo: credentials.TLSInfo{State: state},
	})
}

// ctxServerStream is a grpc.ServerStream that only answers Context, which
// is all the mode stream interceptor reads.
type ctxServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *ctxServerStream) Context() context.Context { return s.ctx }

// okHandler is a grpc.UnaryHandler that always returns ("ok", nil).
func okHandler(_ context.Context, _ any) (any, error) {
	return "ok", nil
}

func TestModeInterceptor_BlocksInBootstrapMode(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	interceptor := newModeInterceptor(cs)

	info := &grpc.UnaryServerInfo{FullMethod: "/agent.v1.SystemService/GetInfo"}
	resp, err := interceptor(context.Background(), nil, info, okHandler)

	require.Error(t, err)
	assert.Nil(t, resp)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unavailable, st.Code())
	assert.Equal(t, "agent not yet registered", st.Message())
}

func TestModeInterceptor_AllowsBootstrapService(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	interceptor := newModeInterceptor(cs)

	info := &grpc.UnaryServerInfo{FullMethod: "/agent.v1.BootstrapService/Initiate"}
	resp, err := interceptor(context.Background(), nil, info, okHandler)

	require.NoError(t, err)
	assert.Equal(t, "ok", resp)
}

func TestModeInterceptor_AllowsInRegisteredMode_WithoutPeerCert(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	// Transition to Registered mode.
	newCert, caPool := generateTestCert(t)
	cs.Swap(newCert, caPool)

	interceptor := newModeInterceptor(cs)

	// Call a non-bootstrap RPC without any peer cert in context.
	info := &grpc.UnaryServerInfo{FullMethod: "/agent.v1.SystemService/GetInfo"}
	resp, err := interceptor(context.Background(), nil, info, okHandler)

	require.Error(t, err)
	assert.Nil(t, resp)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
	assert.Equal(t, "client certificate required", st.Message())
}

func TestModeInterceptor_AllowsInRegisteredMode_WithPeerCert(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	newCert, caPool := generateTestCert(t)
	cs.Swap(newCert, caPool)

	interceptor := newModeInterceptor(cs)

	// A verified chain alone is not enough: the leaf must be the panel's
	// own client certificate.
	ca := newTestCA(t)
	panelLeaf := issueTestLeaf(t, ca, testPanelCN, nil, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	ctx := verifiedPeerContext(panelLeaf.Leaf, ca.Cert)

	info := &grpc.UnaryServerInfo{FullMethod: "/agent.v1.SystemService/GetInfo"}
	resp, err := interceptor(ctx, nil, info, okHandler)

	require.NoError(t, err)
	assert.Equal(t, "ok", resp)
}

func TestModeInterceptor_BootstrapRPCSkipsCertCheckInRegisteredMode(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	newCert, caPool := generateTestCert(t)
	cs.Swap(newCert, caPool)

	interceptor := newModeInterceptor(cs)

	// Bootstrap RPCs should be allowed even without a peer cert in Registered mode.
	info := &grpc.UnaryServerInfo{FullMethod: "/agent.v1.BootstrapService/Initiate"}
	resp, err := interceptor(context.Background(), nil, info, okHandler)

	require.NoError(t, err)
	assert.Equal(t, "ok", resp)
}

// TestModeInterceptors_RegisteredModeRequiresPanelIdentity pins the
// authorization rule for every non-bootstrap RPC: the TLS layer only proves
// the caller holds some leaf signed by the fleet CA, and every agent leaf is
// signed by that same CA with ClientAuth. Only the panel's own leaf may
// drive an agent, on both the unary and the stream path.
func TestModeInterceptors_RegisteredModeRequiresPanelIdentity(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)
	serverCert, caPool := generateTestCert(t)
	cs.Swap(serverCert, caPool)

	ca := newTestCA(t)
	serverAndClient := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}

	cases := []struct {
		name     string
		chain    []*x509.Certificate
		wantCode codes.Code
	}{
		{
			name:     "panel leaf",
			chain:    []*x509.Certificate{issueTestLeaf(t, ca, testPanelCN, nil, serverAndClient...).Leaf, ca.Cert},
			wantCode: codes.OK,
		},
		{
			name:     "agent leaf of another node",
			chain:    []*x509.Certificate{issueTestLeaf(t, ca, testNodeID, []string{"node2.example.com"}, serverAndClient...).Leaf, ca.Cert},
			wantCode: codes.PermissionDenied,
		},
		{
			name:     "panel CN with server auth only",
			chain:    []*x509.Certificate{issueTestLeaf(t, ca, testPanelCN, nil, x509.ExtKeyUsageServerAuth).Leaf, ca.Cert},
			wantCode: codes.PermissionDenied,
		},
		{
			name:     "panel CN without extended key usage",
			chain:    []*x509.Certificate{issueTestLeaf(t, ca, testPanelCN, nil).Leaf, ca.Cert},
			wantCode: codes.PermissionDenied,
		},
		{
			name:     "CN differing only in case",
			chain:    []*x509.Certificate{issueTestLeaf(t, ca, "PHPanel-Core", nil, serverAndClient...).Leaf, ca.Cert},
			wantCode: codes.PermissionDenied,
		},
		{
			name:     "no verified chain",
			chain:    nil,
			wantCode: codes.Unauthenticated,
		},
	}

	unary := newModeInterceptor(cs)
	stream := newModeStreamInterceptor(cs)
	unaryInfo := &grpc.UnaryServerInfo{FullMethod: "/agent.v1.FileService/ReadFile"}
	streamInfo := &grpc.StreamServerInfo{FullMethod: "/agent.v1.AgentDAVService/Snapshot", IsServerStream: true}

	for _, tc := range cases {
		t.Run(tc.name+"/unary", func(t *testing.T) {
			called := false
			resp, err := unary(verifiedPeerContext(tc.chain...), nil, unaryInfo, func(context.Context, any) (any, error) {
				called = true
				return "ok", nil
			})
			assert.Equal(t, tc.wantCode, status.Code(err), "err: %v", err)
			if tc.wantCode == codes.OK {
				assert.True(t, called, "handler must run for the panel")
				assert.Equal(t, "ok", resp)
				return
			}
			assert.False(t, called, "handler must not run for a rejected peer")
			assert.Nil(t, resp)
		})
		t.Run(tc.name+"/stream", func(t *testing.T) {
			called := false
			ss := &ctxServerStream{ctx: verifiedPeerContext(tc.chain...)}
			err := stream(nil, ss, streamInfo, func(any, grpc.ServerStream) error {
				called = true
				return nil
			})
			assert.Equal(t, tc.wantCode, status.Code(err), "err: %v", err)
			assert.Equal(t, tc.wantCode == codes.OK, called, "handler ran = %v for code %s", called, tc.wantCode)
		})
	}
}

// snapshotStub answers AgentDAVService.Snapshot with a single record so the
// real-TLS test can tell "passed the interceptor" from "rejected".
type snapshotStub struct {
	agentv1.UnimplementedAgentDAVServiceServer
}

func (snapshotStub) Snapshot(req *agentv1.SnapshotRequest, stream grpc.ServerStreamingServer[agentv1.SnapshotRecord]) error {
	return stream.Send(&agentv1.SnapshotRecord{Kind: req.GetKind()})
}

type csmStub struct {
	agentv1.UnimplementedCSMServiceServer
}

func (csmStub) ListCSMBlocks(context.Context, *agentv1.ListCSMBlocksRequest) (*agentv1.ListCSMBlocksResponse, error) {
	return &agentv1.ListCSMBlocksResponse{FirewallEnabled: true}, nil
}

// siteStub answers unary and streaming calls of SiteService.
type siteStub struct {
	agentv1.UnimplementedSiteServiceServer
}

func (siteStub) GetSite(context.Context, *agentv1.GetSiteRequest) (*agentv1.GetSiteResponse, error) {
	return &agentv1.GetSiteResponse{VhostLoaded: true}, nil
}

func (siteStub) ListSiteRouting(context.Context, *agentv1.ListSiteRoutingRequest) (*agentv1.ListSiteRoutingResponse, error) {
	return &agentv1.ListSiteRoutingResponse{}, nil
}

func (siteStub) UploadArchive(stream agentv1.SiteService_UploadArchiveServer) error {
	return stream.SendAndClose(&agentv1.UploadSiteArchiveResponse{StagingId: "slot"})
}

// appliedClusterStub answers every DNS cluster snapshot as applied, so the
// real-TLS test can tell "reached the applier" from "rejected".
type appliedClusterStub struct{}

func (appliedClusterStub) Apply(_ context.Context, req *agentv1.ApplyDNSClusterRequest) (*agentv1.ApplyDNSClusterResponse, error) {
	return &agentv1.ApplyDNSClusterResponse{Generation: req.GetGeneration(), State: agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED}, nil
}

func (appliedClusterStub) Result(_ context.Context, req *agentv1.DNSClusterResultRequest) (*agentv1.ApplyDNSClusterResponse, error) {
	return &agentv1.ApplyDNSClusterResponse{Generation: req.GetGeneration(), State: agentv1.DNSClusterApplyState_DNS_CLUSTER_APPLY_STATE_APPLIED}, nil
}

// TestRegisteredServer_OnlyPanelLeafReachesServices drives the registered
// server over real mTLS. Both clients hold a leaf the TLS layer accepts;
// only the panel's reaches a service.
func TestRegisteredServer_OnlyPanelLeafReachesServices(t *testing.T) {
	ca := newTestCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)

	serverAndClient := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	agentServerCert := issueTestLeaf(t, ca, testNodeID, []string{"agent.test"}, serverAndClient...)
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)
	cs.Swap(agentServerCert, pool)

	dnsSvc := newDNSService(knot.NewProvisioner(platform.NewMockExecutor()))
	dnsSvc.WithClusterApplier(appliedClusterStub{})
	srv := NewWithCertStore(
		Info{Hostname: "agent.test", OS: "linux", Version: "test"},
		cs,
		nil, nil, nil,
		&Services{DAV: snapshotStub{}, CSM: csmStub{}, DNS: dnsSvc, Site: siteStub{}},
		NewBootstrapService(BootstrapDeps{}),
		NewAlertService(nil),
		NewEventService(nil),
		nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
	)
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	dial := func(t *testing.T, client tls.Certificate) *grpc.ClientConn {
		t.Helper()
		conn, err := grpc.NewClient(
			"passthrough:///agent.test",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return lis.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				Certificates: []tls.Certificate{client},
				RootCAs:      pool,
				ServerName:   "agent.test",
				MinVersion:   tls.VersionTLS13,
			})),
		)
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	cases := []struct {
		name     string
		client   tls.Certificate
		wantCode codes.Code
	}{
		{"panel leaf", issueTestLeaf(t, ca, testPanelCN, []string{testPanelCN}, serverAndClient...), codes.OK},
		{"another node's agent leaf", issueTestLeaf(t, ca, "0e6d2c43-1f2a-4b8e-9d3c-7a6b5c4d3e2f", []string{"node2.test"}, serverAndClient...), codes.PermissionDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := dial(t, tc.client)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			_, err := agentv1.NewHealthServiceClient(conn).Check(ctx, &agentv1.HealthCheckRequest{})
			assert.Equal(t, tc.wantCode, status.Code(err), "unary: %v", err)

			csm, err := agentv1.NewCSMServiceClient(conn).ListCSMBlocks(ctx, &agentv1.ListCSMBlocksRequest{})
			assert.Equal(t, tc.wantCode, status.Code(err), "csm: %v", err)
			if tc.wantCode == codes.OK {
				assert.True(t, csm.GetFirewallEnabled())
			}

			dnsClient := agentv1.NewDNSServiceClient(conn)
			applied, err := dnsClient.ApplyDNSCluster(ctx, &agentv1.ApplyDNSClusterRequest{Generation: 4})
			assert.Equal(t, tc.wantCode, status.Code(err), "apply dns cluster: %v", err)
			_, err = dnsClient.DNSClusterResult(ctx, &agentv1.DNSClusterResultRequest{Generation: 4})
			assert.Equal(t, tc.wantCode, status.Code(err), "dns cluster result: %v", err)
			if tc.wantCode == codes.OK {
				assert.Equal(t, uint64(4), applied.GetGeneration())
			}

			sites := agentv1.NewSiteServiceClient(conn)
			site, err := sites.GetSite(ctx, &agentv1.GetSiteRequest{})
			assert.Equal(t, tc.wantCode, status.Code(err), "site: %v", err)
			assert.Equal(t, tc.wantCode == codes.OK, site.GetVhostLoaded())
			_, err = sites.ListSiteRouting(ctx, &agentv1.ListSiteRoutingRequest{TenantId: "tenant", Domains: []string{"site.example"}})
			assert.Equal(t, tc.wantCode, status.Code(err), "site routing: %v", err)
			upload, err := sites.UploadArchive(ctx)
			require.NoError(t, err)
			_, err = upload.CloseAndRecv()
			assert.Equal(t, tc.wantCode, status.Code(err), "site upload: %v", err)

			stream, err := agentv1.NewAgentDAVServiceClient(conn).Snapshot(ctx, &agentv1.SnapshotRequest{
				Kind: agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
			})
			require.NoError(t, err)
			rec, err := stream.Recv()
			assert.Equal(t, tc.wantCode, status.Code(err), "stream: %v", err)
			if tc.wantCode == codes.OK {
				require.NotNil(t, rec)
				assert.Equal(t, agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT, rec.GetKind())
			}
		})
	}
}

// TestVerifyPeerCert_RejectsNonPanelPeerWithoutAddress covers the audit log
// line on a peer that carries TLS info but no network address.
func TestVerifyPeerCert_RejectsNonPanelPeerWithoutAddress(t *testing.T) {
	ca := newTestCA(t)
	agentLeaf := issueTestLeaf(t, ca, testNodeID, nil, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	ctx := peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{agentLeaf.Leaf, ca.Cert},
			VerifiedChains:   [][]*x509.Certificate{{agentLeaf.Leaf, ca.Cert}},
		}},
	})

	var err error
	require.NotPanics(t, func() { err = verifyPeerCert(ctx, "/agent.v1.FileService/ReadFile") })
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}
