package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// testCA holds a CA key/cert pair and its fingerprint for bootstrap tests.
type testCA struct {
	Key         *ecdsa.PrivateKey
	Cert        *x509.Certificate
	CertDER     []byte
	CertPEM     []byte
	Fingerprint string
}

// newTestCA generates a self-signed CA certificate for testing.
func newTestCA(t *testing.T) *testCA {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	fp := sha256.Sum256(certDER)

	return &testCA{
		Key:         key,
		Cert:        cert,
		CertDER:     certDER,
		CertPEM:     certPEM,
		Fingerprint: fmt.Sprintf("sha256:%x", fp),
	}
}

// signAgentCert creates a PEM-encoded certificate for the agent key, signed by
// the given CA, shaped like the panel's bootstrap signing: CN = node UUID,
// the agent hostname as SAN, server and client auth.
func signAgentCert(t *testing.T, ca *testCA, agentKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	return signAgentCertFor(t, ca, &agentKey.PublicKey, testNodeID)
}

// signAgentCertFor signs a bootstrap-shaped agent certificate for pub with
// the given CN under ca and returns it as PEM.
func signAgentCertFor(t *testing.T, ca *testCA, pub *ecdsa.PublicKey, cn string) []byte {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"test-host"},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, pub, ca.Key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
}

// panelPeerContext returns a bootstrap-mode peer context presenting the
// chain the panel sends: its own leaf followed by the root CA.
func panelPeerContext(t *testing.T, ca *testCA) context.Context {
	t.Helper()
	leaf := issueTestLeaf(t, ca, testPanelCN, []string{testPanelCN}, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	return peerContext([]*x509.Certificate{leaf.Leaf, ca.Cert})
}

// initiateAsPanel runs a successful Initiate as the panel would before
// Finalize, and returns the panel peer context used for it.
func initiateAsPanel(t *testing.T, svc *bootstrapService, ca *testCA) context.Context {
	t.Helper()
	ctx := panelPeerContext(t, ca)
	_, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
	require.NoError(t, err)
	return ctx
}

// peerContext returns a context with TLS peer info containing the given
// certificates, simulating a gRPC peer that presented client certs.
func peerContext(certs []*x509.Certificate) context.Context {
	ctx := (bootstrapStatsHandler{}).TagConn(context.Background(), nil)
	return peer.NewContext(ctx, &peer.Peer{
		Addr: &net.IPAddr{IP: net.ParseIP("127.0.0.1")},
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates: certs,
			},
		},
	})
}

// newTestBootstrapService creates a bootstrapService with all test deps wired
// up. It returns the service, agent key, temp directory, and state store.
func newTestBootstrapService(t *testing.T, ca *testCA) (*bootstrapService, *ecdsa.PrivateKey, string, *state.Store) {
	t.Helper()

	tmpDir := t.TempDir()
	certsDir := filepath.Join(tmpDir, "certs")
	require.NoError(t, os.MkdirAll(certsDir, 0700))

	agentKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Save agent key to disk (doFinalize calls tls.LoadX509KeyPair).
	keyDER, err := x509.MarshalECPrivateKey(agentKey)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	require.NoError(t, os.WriteFile(filepath.Join(certsDir, "agent-key.pem"), keyPEM, 0600))

	store, err := state.Open(filepath.Join(tmpDir, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })

	selfSigned, _ := generateTestCert(t)
	certStore := NewCertStore(selfSigned)

	svc := &bootstrapService{
		deps: BootstrapDeps{
			Token:             "test-token",
			CoreCAFingerprint: ca.Fingerprint,
			CertsDir:          certsDir,
			AgentKey:          agentKey,
			Hostname:          "test-host",
			OS:                "linux",
			Store:             store,
			CertStore:         certStore,
		},
	}

	return svc, agentKey, tmpDir, store
}

func TestBootstrapService_Initiate_WrongToken(t *testing.T) {
	ca := newTestCA(t)
	svc, _, _, _ := newTestBootstrapService(t, ca)

	ctx := peerContext([]*x509.Certificate{ca.Cert})
	_, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "wrong-token"})

	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
	assert.Contains(t, st.Message(), "invalid bootstrap token")
}

func TestBootstrapService_Initiate_NoPeerCert(t *testing.T) {
	ca := newTestCA(t)
	svc, _, _, _ := newTestBootstrapService(t, ca)

	// Correct token but no TLS peer info at all.
	_, err := svc.Initiate(context.Background(), &agentv1.BootstrapInitiateRequest{Token: "test-token"})

	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
	assert.Contains(t, st.Message(), "no peer info")
}

func TestBootstrapService_Initiate_EmptyPeerCerts(t *testing.T) {
	ca := newTestCA(t)
	svc, _, _, _ := newTestBootstrapService(t, ca)

	// TLS info present but no certificates.
	ctx := peerContext(nil)
	_, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})

	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
	assert.Contains(t, st.Message(), "core must present a client certificate")
}

func TestBootstrapService_Initiate_WrongFingerprint(t *testing.T) {
	ca := newTestCA(t)
	wrongCA := newTestCA(t) // different CA -> different fingerprint
	svc, _, _, _ := newTestBootstrapService(t, ca)

	// Present certs from the wrong CA.
	ctx := peerContext([]*x509.Certificate{wrongCA.Cert})
	_, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})

	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
	assert.Contains(t, st.Message(), "CA fingerprint mismatch")
}

func TestBootstrapService_Initiate_ValidRequest(t *testing.T) {
	ca := newTestCA(t)
	svc, _, _, _ := newTestBootstrapService(t, ca)

	ctx := panelPeerContext(t, ca)
	resp, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})

	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.NotEmpty(t, resp.GetCsr())
	assert.Equal(t, "test-host", resp.GetHostname())
	assert.Equal(t, "linux", resp.GetOs())

	// Verify the CSR is valid DER.
	csr, err := x509.ParseCertificateRequest(resp.GetCsr())
	require.NoError(t, err)
	assert.Equal(t, "phpanel-agent", csr.Subject.CommonName)
	assert.Contains(t, csr.DNSNames, "test-host")
}

func TestBootstrapService_Finalize_WritesFiles(t *testing.T) {
	ca := newTestCA(t)
	svc, agentKey, _, store := newTestBootstrapService(t, ca)

	signedCert := signAgentCert(t, ca, agentKey)
	finalizeCalled := false
	svc.deps.OnFinalize = func() { finalizeCalled = true }

	req := &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: signedCert,
		CaCert:     ca.CertPEM,
	}

	err := svc.doFinalize(req)
	require.NoError(t, err)

	// Verify cert files written.
	certData, err := os.ReadFile(filepath.Join(svc.deps.CertsDir, "agent-cert.pem"))
	require.NoError(t, err)
	assert.Equal(t, signedCert, certData)

	caData, err := os.ReadFile(filepath.Join(svc.deps.CertsDir, "ca-cert.pem"))
	require.NoError(t, err)
	assert.Equal(t, ca.CertPEM, caData)

	// Verify agent_id stored.
	agentID, err := store.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Equal(t, testNodeID, string(agentID))

	// Verify CertStore swapped to Registered mode.
	assert.Equal(t, ModeRegistered, svc.deps.CertStore.Mode())

	// Verify OnFinalize callback was called.
	assert.True(t, finalizeCalled)
}

func TestBootstrapService_Finalize_RejectsWrongFingerprint(t *testing.T) {
	ca := newTestCA(t)
	wrongCA := newTestCA(t)
	svc, agentKey, _, _ := newTestBootstrapService(t, ca)

	// Sign cert with the correct CA, but supply wrong CA's PEM as ca_cert.
	signedCert := signAgentCert(t, wrongCA, agentKey)

	req := &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: signedCert,
		CaCert:     wrongCA.CertPEM,
	}

	err := svc.doFinalize(req)
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unauthenticated, st.Code())
	assert.Contains(t, st.Message(), "CA fingerprint mismatch")

	// CertStore must remain in Bootstrap mode.
	assert.Equal(t, ModeBootstrap, svc.deps.CertStore.Mode())
}

func TestBootstrapService_Finalize_RetryAfterFailure(t *testing.T) {
	ca := newTestCA(t)
	wrongCA := newTestCA(t)
	svc, agentKey, _, store := newTestBootstrapService(t, ca)
	ctx := initiateAsPanel(t, svc, ca)

	// First attempt: wrong CA -> should fail.
	badReq := &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: signAgentCert(t, wrongCA, agentKey),
		CaCert:     wrongCA.CertPEM,
	}
	_, err := svc.Finalize(ctx, badReq)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.Unauthenticated, st.Code())

	// finalized must still be false -- retry allowed.
	assert.False(t, svc.finalized)

	// Second attempt: correct CA -> should succeed.
	goodReq := &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: signAgentCert(t, ca, agentKey),
		CaCert:     ca.CertPEM,
	}
	resp, err := svc.Finalize(ctx, goodReq)
	require.NoError(t, err)
	require.NotNil(t, resp)

	assert.True(t, svc.finalized)
	assert.Equal(t, ModeRegistered, svc.deps.CertStore.Mode())

	// Verify agent_id stored.
	agentID, err := store.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Equal(t, testNodeID, string(agentID))
}

func TestBootstrapService_Finalize_RejectsAfterSuccess(t *testing.T) {
	ca := newTestCA(t)
	svc, agentKey, _, _ := newTestBootstrapService(t, ca)
	ctx := initiateAsPanel(t, svc, ca)

	req := &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: signAgentCert(t, ca, agentKey),
		CaCert:     ca.CertPEM,
	}

	// First call succeeds.
	resp, err := svc.Finalize(ctx, req)
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Second call must fail with FailedPrecondition.
	_, err = svc.Finalize(ctx, req)
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Contains(t, st.Message(), "already finalized")
}

func TestBootstrapService_Finalize_InvalidCAPEM(t *testing.T) {
	ca := newTestCA(t)
	svc, _, _, _ := newTestBootstrapService(t, ca)

	req := &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: []byte("not-pem"),
		CaCert:     []byte("not-pem"),
	}

	err := svc.doFinalize(req)
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.InvalidArgument, st.Code())
	assert.Contains(t, st.Message(), "invalid CA certificate PEM")
}

func TestScrubBootstrapConfig(t *testing.T) {
	configContent := `server:
  listen: ":8443"
bootstrap:
  token: "secret-token"
  core_ca_fingerprint: "sha256:abc123"
logging:
  level: info
`

	expected := `server:
  listen: ":8443"
logging:
  level: info
`

	tmpFile := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(tmpFile, []byte(configContent), 0600))

	err := scrubBootstrapConfig(tmpFile)
	require.NoError(t, err)

	got, err := os.ReadFile(tmpFile)
	require.NoError(t, err)
	assert.Equal(t, expected, string(got))
}

// TestScrubBootstrapConfig_ReplacesFile proves the scrub never rewrites the
// agent config in place: a crash mid-write must not leave it truncated.
func TestScrubBootstrapConfig_ReplacesFile(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(tmpFile, []byte("server:\n  listen: \":8443\"\nbootstrap:\n  token: \"secret-token\"\nlogging:\n  level: info\n"), 0600))
	before, err := os.Stat(tmpFile)
	require.NoError(t, err)

	require.NoError(t, scrubBootstrapConfig(tmpFile))

	after, err := os.Stat(tmpFile)
	require.NoError(t, err)
	assert.False(t, os.SameFile(before, after))
	assert.Equal(t, os.FileMode(0o600), after.Mode().Perm())
}

func TestScrubBootstrapConfig_AtEnd(t *testing.T) {
	configContent := `server:
  listen: ":8443"
bootstrap:
  token: "secret-token"
`

	// When the bootstrap section is the last block and ends with a newline,
	// the trailing empty line produced by strings.Split is also consumed
	// by the scrubber (it's an empty line within the bootstrap section).
	expected := "server:\n  listen: \":8443\""

	tmpFile := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(tmpFile, []byte(configContent), 0600))

	err := scrubBootstrapConfig(tmpFile)
	require.NoError(t, err)

	got, err := os.ReadFile(tmpFile)
	require.NoError(t, err)
	assert.Equal(t, expected, string(got))
}

func TestScrubBootstrapConfig_NoBootstrapSection(t *testing.T) {
	configContent := `server:
  listen: ":8443"
logging:
  level: info
`

	tmpFile := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(tmpFile, []byte(configContent), 0600))

	err := scrubBootstrapConfig(tmpFile)
	require.NoError(t, err)

	got, err := os.ReadFile(tmpFile)
	require.NoError(t, err)
	assert.Equal(t, configContent, string(got))
}

func TestBootstrapService_Finalize_ScrubsConfig(t *testing.T) {
	ca := newTestCA(t)
	svc, agentKey, tmpDir, _ := newTestBootstrapService(t, ca)

	configContent := `server:
  listen: ":8443"
bootstrap:
  token: "secret-token"
  core_ca_fingerprint: "sha256:abc123"
logging:
  level: info
`
	configPath := filepath.Join(tmpDir, "agent.yaml")
	require.NoError(t, os.WriteFile(configPath, []byte(configContent), 0600))
	svc.deps.ConfigPath = configPath

	req := &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: signAgentCert(t, ca, agentKey),
		CaCert:     ca.CertPEM,
	}

	err := svc.doFinalize(req)
	require.NoError(t, err)

	// Config file must no longer contain bootstrap section.
	got, err := os.ReadFile(configPath)
	require.NoError(t, err)
	assert.NotContains(t, string(got), "bootstrap:")
	assert.NotContains(t, string(got), "secret-token")
	assert.Contains(t, string(got), "server:")
	assert.Contains(t, string(got), "logging:")
}

func TestNewBootstrapService(t *testing.T) {
	ca := newTestCA(t)
	deps := BootstrapDeps{
		Token:             "token",
		CoreCAFingerprint: ca.Fingerprint,
	}
	svc := NewBootstrapService(deps)
	require.NotNil(t, svc)

	// Verify it implements the interface.
	var _ agentv1.BootstrapServiceServer = svc //nolint:staticcheck // intentional compile-time interface check
}

// selfSignedLeaf returns a self-signed leaf with the panel's CN and client
// auth: what an attacker who knows the public CA certificate but holds none
// of its keys can present.
func selfSignedLeaf(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// bootstrapPeerChains lists presented client chains that must not
// authenticate a BootstrapService caller, even with the real CA appended.
func bootstrapPeerChains(t *testing.T, ca *testCA) []struct {
	name  string
	chain []*x509.Certificate
} {
	t.Helper()
	otherCA := newTestCA(t)
	serverAndClient := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	return []struct {
		name  string
		chain []*x509.Certificate
	}{
		{"self-signed panel CN plus real CA", []*x509.Certificate{selfSignedLeaf(t, testPanelCN), ca.Cert}},
		{"panel CN from another CA plus real CA", []*x509.Certificate{issueTestLeaf(t, otherCA, testPanelCN, nil, serverAndClient...).Leaf, ca.Cert}},
		{"another node's agent leaf plus real CA", []*x509.Certificate{issueTestLeaf(t, ca, testNodeID, []string{"node2.example.com"}, serverAndClient...).Leaf, ca.Cert}},
		{"panel CN without client auth plus real CA", []*x509.Certificate{issueTestLeaf(t, ca, testPanelCN, nil, x509.ExtKeyUsageServerAuth).Leaf, ca.Cert}},
		{"real CA alone", []*x509.Certificate{ca.Cert}},
		{"panel leaf with a different CA last", []*x509.Certificate{issueTestLeaf(t, ca, testPanelCN, nil, serverAndClient...).Leaf, otherCA.Cert}},
	}
}

// TestBootstrapService_Initiate_RejectsUnverifiedLeaf proves the CA pin is
// checked against the leaf, not only against whatever the peer appended:
// the CA certificate is public, so presenting it proves nothing.
func TestBootstrapService_Initiate_RejectsUnverifiedLeaf(t *testing.T) {
	ca := newTestCA(t)
	for _, tc := range bootstrapPeerChains(t, ca) {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _, _ := newTestBootstrapService(t, ca)
			resp, err := svc.Initiate(peerContext(tc.chain), &agentv1.BootstrapInitiateRequest{Token: "test-token"})
			assert.Equal(t, codes.Unauthenticated, status.Code(err), "err: %v", err)
			assert.Nil(t, resp, "no CSR for an unauthenticated peer")
		})
	}
}

// forgedFinalizeRequest is the attack payload: the public CA PEM and a
// certificate around the agent's public key (learned from the bootstrap
// listener's self-signed cert) signed by the attacker's own key.
func forgedFinalizeRequest(t *testing.T, ca *testCA, agentKey *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
	t.Helper()
	attackerCA := newTestCA(t)
	return &agentv1.BootstrapFinalizeRequest{
		AgentId:    "attacker-chosen",
		SignedCert: signAgentCertFor(t, attackerCA, &agentKey.PublicKey, "attacker-chosen"),
		CaCert:     ca.CertPEM,
	}
}

// assertNotRegistered checks that a rejected Finalize left no trace: still
// in bootstrap mode, retry allowed, no certificate written, no agent_id.
func assertNotRegistered(t *testing.T, svc *bootstrapService, store *state.Store) {
	t.Helper()
	assert.Equal(t, ModeBootstrap, svc.deps.CertStore.Mode())
	assert.False(t, svc.finalized)
	assert.NoFileExists(t, filepath.Join(svc.deps.CertsDir, "agent-cert.pem"))
	assert.NoFileExists(t, filepath.Join(svc.deps.CertsDir, "ca-cert.pem"))
	id, err := store.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Empty(t, id)
}

// TestBootstrapService_Finalize_RequiresAuthenticatedPanel covers the
// unauthenticated Finalize: before this check anyone reaching the port could
// register the agent under an agent_id of their choosing.
func TestBootstrapService_Finalize_RequiresAuthenticatedPanel(t *testing.T) {
	ca := newTestCA(t)
	cases := []struct {
		name string
		ctx  context.Context
	}{
		{"no peer", context.Background()},
		{"TLS without client certificate", peerContext(nil)},
	}
	for _, pc := range bootstrapPeerChains(t, ca) {
		cases = append(cases, struct {
			name string
			ctx  context.Context
		}{pc.name, peerContext(pc.chain)})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, agentKey, _, store := newTestBootstrapService(t, ca)
			finalizeCalled := false
			svc.deps.OnFinalize = func() { finalizeCalled = true }

			_, err := svc.Finalize(tc.ctx, forgedFinalizeRequest(t, ca, agentKey))
			assert.Equal(t, codes.Unauthenticated, status.Code(err), "err: %v", err)
			assert.False(t, finalizeCalled)
			assertNotRegistered(t, svc, store)
		})
	}
}

// TestBootstrapService_Finalize_RequiresPriorInitiate: Finalize carries no
// token, so it is only accepted after an Initiate that checked the token.
func TestBootstrapService_Finalize_RequiresPriorInitiate(t *testing.T) {
	ca := newTestCA(t)
	svc, agentKey, _, store := newTestBootstrapService(t, ca)
	req := &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: signAgentCert(t, ca, agentKey),
		CaCert:     ca.CertPEM,
	}

	_, err := svc.Finalize(panelPeerContext(t, ca), req)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "err: %v", err)
	assertNotRegistered(t, svc, store)

	// A rejected Initiate (wrong token) does not unlock Finalize either.
	_, err = svc.Initiate(panelPeerContext(t, ca), &agentv1.BootstrapInitiateRequest{Token: "wrong-token"})
	require.Error(t, err)
	_, err = svc.Finalize(panelPeerContext(t, ca), req)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "err: %v", err)
	assertNotRegistered(t, svc, store)

	ctx := initiateAsPanel(t, svc, ca)
	_, err = svc.Finalize(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, ModeRegistered, svc.deps.CertStore.Mode())
}

// TestBootstrapService_Finalize_VerifiesPayload covers an authenticated
// Finalize whose payload does not hold together. Nothing may be written.
func TestBootstrapService_Finalize_VerifiesPayload(t *testing.T) {
	ca := newTestCA(t)
	otherCA := newTestCA(t)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cases := []struct {
		name  string
		build func(agentKey *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest
	}{
		{"signed cert from another CA", func(k *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
			return &agentv1.BootstrapFinalizeRequest{AgentId: testNodeID, SignedCert: signAgentCertFor(t, otherCA, &k.PublicKey, testNodeID), CaCert: ca.CertPEM}
		}},
		{"signed cert for another key", func(*ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
			return &agentv1.BootstrapFinalizeRequest{AgentId: testNodeID, SignedCert: signAgentCertFor(t, ca, &otherKey.PublicKey, testNodeID), CaCert: ca.CertPEM}
		}},
		{"agent_id differs from certificate CN", func(k *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
			return &agentv1.BootstrapFinalizeRequest{AgentId: "0e6d2c43-1f2a-4b8e-9d3c-7a6b5c4d3e2f", SignedCert: signAgentCert(t, ca, k), CaCert: ca.CertPEM}
		}},
		{"empty agent_id and CN", func(k *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
			return &agentv1.BootstrapFinalizeRequest{AgentId: "", SignedCert: signAgentCertFor(t, ca, &k.PublicKey, ""), CaCert: ca.CertPEM}
		}},
		{"signed cert not PEM", func(*ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
			return &agentv1.BootstrapFinalizeRequest{AgentId: testNodeID, SignedCert: []byte("not-pem"), CaCert: ca.CertPEM}
		}},
		{"signed cert with a second certificate appended", func(k *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
			return &agentv1.BootstrapFinalizeRequest{AgentId: testNodeID, SignedCert: append(signAgentCert(t, ca, k), otherCA.CertPEM...), CaCert: ca.CertPEM}
		}},
		{"CA PEM with a second CA appended", func(k *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
			return &agentv1.BootstrapFinalizeRequest{AgentId: testNodeID, SignedCert: signAgentCert(t, ca, k), CaCert: append(append([]byte{}, ca.CertPEM...), otherCA.CertPEM...)}
		}},
		{"CA PEM of the wrong block type", func(k *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
			return &agentv1.BootstrapFinalizeRequest{AgentId: testNodeID, SignedCert: signAgentCert(t, ca, k), CaCert: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ca.CertDER})}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, agentKey, _, store := newTestBootstrapService(t, ca)
			ctx := initiateAsPanel(t, svc, ca)

			_, err := svc.Finalize(ctx, tc.build(agentKey))
			assert.Equal(t, codes.InvalidArgument, status.Code(err), "err: %v", err)
			assertNotRegistered(t, svc, store)
		})
	}
}

// TestBootstrapService_RefusesOnceRegistered covers an agent restarted in
// registered mode: the bootstrap service is rebuilt with finalized=false, and
// its token and pin may still be in the config if the scrub failed. Neither
// RPC may run once the CertStore holds the CA-signed identity.
func TestBootstrapService_RefusesOnceRegistered(t *testing.T) {
	ca := newTestCA(t)
	svc, agentKey, _, store := newTestBootstrapService(t, ca)
	registered, pool := generateTestCert(t)
	svc.deps.CertStore.Swap(registered, pool)

	ctx := panelPeerContext(t, ca)
	_, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "initiate: %v", err)

	_, err = svc.Finalize(ctx, &agentv1.BootstrapFinalizeRequest{
		AgentId:    testNodeID,
		SignedCert: signAgentCert(t, ca, agentKey),
		CaCert:     ca.CertPEM,
	})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "finalize: %v", err)
	assert.NoFileExists(t, filepath.Join(svc.deps.CertsDir, "agent-cert.pem"))
	id, err := store.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Empty(t, id)
}

// TestBootstrapService_FailsClosedWithoutConfig covers a service built with
// an empty token or pin: an empty token must not match an empty request.
func TestBootstrapService_FailsClosedWithoutConfig(t *testing.T) {
	ca := newTestCA(t)
	for _, tc := range []struct {
		name  string
		clear func(*BootstrapDeps)
	}{
		{"empty token", func(d *BootstrapDeps) { d.Token = "" }},
		{"empty CA pin", func(d *BootstrapDeps) { d.CoreCAFingerprint = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _, _ := newTestBootstrapService(t, ca)
			tc.clear(&svc.deps)
			resp, err := svc.Initiate(panelPeerContext(t, ca), &agentv1.BootstrapInitiateRequest{Token: svc.deps.Token})
			require.Error(t, err)
			assert.Nil(t, resp)
		})
	}
}
