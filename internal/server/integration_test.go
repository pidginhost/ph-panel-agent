package server_test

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
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/identity"
	"github.com/pidginhost/phpanel-server-agent/internal/server"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// TestIntegration_BootstrapFlow verifies the full end-to-end bootstrap flow:
// agent starts in bootstrap mode with a self-signed cert, core dials in with a
// client cert, Initiate returns a CSR, core signs it, Finalize writes certs and
// swaps the CertStore, and non-bootstrap RPCs become accessible to the panel.
func TestIntegration_BootstrapFlow(t *testing.T) {
	tmpDir := t.TempDir()
	certsDir := filepath.Join(tmpDir, "certs")
	require.NoError(t, os.MkdirAll(certsDir, 0700))

	// ---------------------------------------------------------------
	// Step 1: Generate agent key + self-signed cert (simulates main.go)
	// ---------------------------------------------------------------
	agentKey, err := identity.GenerateAndSaveKey(filepath.Join(certsDir, "agent-key.pem"))
	require.NoError(t, err)

	selfSigned, err := identity.GenerateSelfSignedCert(agentKey, time.Hour)
	require.NoError(t, err)

	// ---------------------------------------------------------------
	// Step 2: Generate a test "core" CA
	// ---------------------------------------------------------------
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-core-ca"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)

	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFP := sha256.Sum256(caDER)
	caFingerprint := fmt.Sprintf("sha256:%x", caFP)

	// ---------------------------------------------------------------
	// Step 3: Generate a core client cert signed by the CA
	// ---------------------------------------------------------------
	coreClientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	coreClientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "phpanel-core"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	coreClientDER, err := x509.CreateCertificate(rand.Reader, coreClientTemplate, caCert, &coreClientKey.PublicKey, caKey)
	require.NoError(t, err)

	// The core client cert chain includes the CA so the agent can extract it
	// from PeerCertificates.
	coreClientTLS := tls.Certificate{
		Certificate: [][]byte{coreClientDER, caDER},
		PrivateKey:  coreClientKey,
	}

	// ---------------------------------------------------------------
	// Step 4: Create BootstrapService with matching token and CA fingerprint
	// ---------------------------------------------------------------
	store, err := state.Open(filepath.Join(tmpDir, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })

	cs := server.NewCertStore(selfSigned)

	finalizeCh := make(chan struct{}, 1)
	bootstrapToken := "test-bootstrap-token-12345"

	bootstrapSvc := server.NewBootstrapService(server.BootstrapDeps{
		Token:             bootstrapToken,
		CoreCAFingerprint: caFingerprint,
		CertsDir:          certsDir,
		AgentKey:          agentKey,
		Hostname:          "test-host.example.com",
		OS:                "linux",
		Store:             store,
		CertStore:         cs,
		OnFinalize: func() {
			finalizeCh <- struct{}{}
		},
	})

	queue := state.NewQueue(store)
	alertSvc := server.NewAlertService(nil)
	eventSvc := server.NewEventService(queue)

	// ---------------------------------------------------------------
	// Step 5: Start gRPC server in bootstrap mode
	// ---------------------------------------------------------------
	srv := server.NewWithCertStore(
		server.Info{
			Hostname: "test-host.example.com",
			OS:       "linux",
			Version:  "test",
		},
		cs,
		nil, // orchestrator (not needed for bootstrap test)
		nil, // state store for provisioning (not needed)
		nil, // idempotency cache (not needed)
		nil, // optional services
		bootstrapSvc,
		alertSvc,
		eventSvc,
		nil, // platform (not needed for bootstrap test)
		"",  // homeBase (not needed for bootstrap test)
		nil, // apps.Store (not needed for bootstrap test)
		nil, // apps.Engine (not needed for bootstrap test)
		nil, // sharedDBManager (not needed for bootstrap test)
		nil, // fleetcfg.Store (not needed for bootstrap test)
		nil, // RuntimeReloader (not needed for bootstrap test)
		nil, // backupcfg.Store (not needed for bootstrap test)
		nil, // backup.Runner (not needed for bootstrap test)
		nil, // restore.CLIClient (not needed for bootstrap test)
		nil, // restore.JobStore (not needed for bootstrap test)
		nil, // restore.Pool (not needed for bootstrap test)
	)

	lis := bufconn.Listen(1 << 20)
	go srv.Serve(lis)
	t.Cleanup(func() {
		_ = lis.Close()
		srv.Stop()
	})

	// ---------------------------------------------------------------
	// Step 6: Core dials the agent with its client cert
	// ---------------------------------------------------------------
	coreTLSConfig := &tls.Config{
		Certificates:       []tls.Certificate{coreClientTLS},
		InsecureSkipVerify: true, //nolint:gosec // agent uses a self-signed cert
		MinVersion:         tls.VersionTLS13,
	}

	conn, err := grpc.NewClient(
		"passthrough:///bootstrap-agent",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(credentials.NewTLS(coreTLSConfig)),
	)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// ---------------------------------------------------------------
	// Step 7: Verify non-bootstrap RPCs fail in bootstrap mode
	// ---------------------------------------------------------------
	healthClient := agentv1.NewHealthServiceClient(conn)
	_, err = healthClient.Check(ctx, &agentv1.HealthCheckRequest{})
	require.Error(t, err, "HealthService.Check should fail in bootstrap mode")

	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Unavailable, st.Code(), "expected Unavailable, got %s: %s", st.Code(), st.Message())

	// ---------------------------------------------------------------
	// Step 8: Call Initiate with correct token -- expect CSR returned
	// ---------------------------------------------------------------
	bootstrapClient := agentv1.NewBootstrapServiceClient(conn)
	initResp, err := bootstrapClient.Initiate(ctx, &agentv1.BootstrapInitiateRequest{
		Token: bootstrapToken,
	})
	require.NoError(t, err)
	require.NotNil(t, initResp)
	assert.NotEmpty(t, initResp.GetCsr(), "Initiate should return a non-empty CSR")
	assert.Equal(t, "test-host.example.com", initResp.GetHostname())
	assert.Equal(t, "linux", initResp.GetOs())

	// Parse and validate the CSR.
	csr, err := x509.ParseCertificateRequest(initResp.GetCsr())
	require.NoError(t, err)
	assert.Equal(t, "phpanel-agent", csr.Subject.CommonName)
	assert.Contains(t, csr.DNSNames, "test-host.example.com")

	// ---------------------------------------------------------------
	// Step 9: Sign the CSR using the test CA -- create agent cert. Like
	// the panel's SignCSR, the CN is overridden with the node id and the
	// cert carries server and client auth.
	// ---------------------------------------------------------------
	agentID := "5b0f3c1e-8d2a-4f6b-9c7e-1a2b3c4d5e6f"
	agentCertTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: agentID},
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	signedAgentDER, err := x509.CreateCertificate(rand.Reader, agentCertTemplate, caCert, csr.PublicKey, caKey)
	require.NoError(t, err)

	signedAgentPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signedAgentDER})

	// ---------------------------------------------------------------
	// Step 10: Call Finalize with signed cert, CA cert, agent_id
	// ---------------------------------------------------------------
	// Failed requests must leave the same bootstrap TLS connection usable
	// for a corrected Finalize, without repeating the token-bearing Initiate.
	for _, tc := range []struct {
		name string
		cert []byte
		code codes.Code
	}{
		{"malformed certificate", []byte("not a PEM certificate"), codes.InvalidArgument},
		{"oversized certificate", make([]byte, (4<<20)+1), codes.ResourceExhausted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := bootstrapClient.Finalize(ctx, &agentv1.BootstrapFinalizeRequest{
				AgentId: agentID, SignedCert: tc.cert, CaCert: caPEM,
			})
			assert.Equal(t, tc.code, status.Code(err))
			assert.Equal(t, server.ModeBootstrap, cs.Mode())
			assert.False(t, identity.IsBootstrapped(certsDir))
		})
	}
	_, err = bootstrapClient.Finalize(ctx, &agentv1.BootstrapFinalizeRequest{
		AgentId:    agentID,
		SignedCert: signedAgentPEM,
		CaCert:     caPEM,
	})
	require.NoError(t, err)

	// ---------------------------------------------------------------
	// Step 11: Verify bootstrap completed
	// ---------------------------------------------------------------

	// OnFinalize callback should have fired.
	select {
	case <-finalizeCh:
		// OK
	case <-time.After(2 * time.Second):
		t.Fatal("OnFinalize callback was not called within timeout")
	}

	// CertStore should now be in Registered mode.
	assert.Equal(t, server.ModeRegistered, cs.Mode(), "CertStore should be in Registered mode after Finalize")

	// agent_id should be persisted in the store.
	storedID, err := store.Get("identity", "agent_id")
	require.NoError(t, err)
	assert.Equal(t, agentID, string(storedID))

	// Cert files should exist on disk.
	assert.FileExists(t, filepath.Join(certsDir, "agent-cert.pem"))
	assert.FileExists(t, filepath.Join(certsDir, "ca-cert.pem"))
	assert.FileExists(t, filepath.Join(certsDir, "agent-key.pem"))

	// ---------------------------------------------------------------
	// Step 12: The panel reaches a non-bootstrap RPC over full mTLS,
	// verifying the agent's new certificate against the CA.
	// ---------------------------------------------------------------
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	registeredConn, err := grpc.NewClient(
		"passthrough:///registered-agent",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			Certificates: []tls.Certificate{coreClientTLS},
			RootCAs:      caPool,
			ServerName:   "test-host.example.com",
			MinVersion:   tls.VersionTLS13,
		})),
	)
	require.NoError(t, err)
	t.Cleanup(func() { registeredConn.Close() })
	_, err = agentv1.NewHealthServiceClient(registeredConn).Check(ctx, &agentv1.HealthCheckRequest{})
	require.NoError(t, err, "panel must reach HealthService after registration")
}

// TestIntegration_BootstrapRejectsForgedPanel drives the bootstrap listener
// over real TLS as an attacker who knows the public CA certificate and the
// agent's public key (both visible on the wire) but holds no panel key and
// no token. Neither RPC may authenticate, and Finalize must not register.
func TestIntegration_BootstrapRejectsForgedPanel(t *testing.T) {
	tmpDir := t.TempDir()
	certsDir := filepath.Join(tmpDir, "certs")
	require.NoError(t, os.MkdirAll(certsDir, 0700))

	agentKey, err := identity.GenerateAndSaveKey(filepath.Join(certsDir, "agent-key.pem"))
	require.NoError(t, err)
	selfSigned, err := identity.GenerateSelfSignedCert(agentKey, time.Hour)
	require.NoError(t, err)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-core-ca"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFP := sha256.Sum256(caDER)
	bootstrapToken := "test-bootstrap-token-67890"

	store, err := state.Open(filepath.Join(tmpDir, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })

	cs := server.NewCertStore(selfSigned)
	bootstrapSvc := server.NewBootstrapService(server.BootstrapDeps{
		Token:             bootstrapToken,
		CoreCAFingerprint: fmt.Sprintf("sha256:%x", caFP),
		CertsDir:          certsDir,
		AgentKey:          agentKey,
		Hostname:          "test-host.example.com",
		OS:                "linux",
		Store:             store,
		CertStore:         cs,
	})
	srv := server.NewWithCertStore(
		server.Info{Hostname: "test-host.example.com", OS: "linux", Version: "test"},
		cs, nil, nil, nil, nil,
		bootstrapSvc, server.NewAlertService(nil), server.NewEventService(state.NewQueue(store)),
		nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil,
	)
	lis := bufconn.Listen(1 << 20)
	go srv.Serve(lis)
	t.Cleanup(func() {
		_ = lis.Close()
		srv.Stop()
	})

	// The forged chain: a self-signed leaf with the panel's CN and client
	// auth, followed by the genuine (public) CA certificate.
	forgedKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	forgedTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: "phpanel-core"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	forgedDER, err := x509.CreateCertificate(rand.Reader, forgedTemplate, forgedTemplate, &forgedKey.PublicKey, forgedKey)
	require.NoError(t, err)

	// The payload: a certificate around the agent's public key, signed by
	// the attacker's own key, and the genuine CA PEM.
	attackerTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(10),
		Subject:      pkix.Name{CommonName: "attacker-chosen"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	attackerDER, err := x509.CreateCertificate(rand.Reader, attackerTemplate, forgedTemplate, &agentKey.PublicKey, forgedKey)
	require.NoError(t, err)
	forgedFinalize := &agentv1.BootstrapFinalizeRequest{
		AgentId:    "attacker-chosen",
		SignedCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: attackerDER}),
		CaCert:     caPEM,
	}

	clients := []struct {
		name  string
		certs []tls.Certificate
	}{
		{"no client certificate", nil},
		{"forged panel leaf plus real CA", []tls.Certificate{{Certificate: [][]byte{forgedDER, caDER}, PrivateKey: forgedKey}}},
	}
	for _, c := range clients {
		t.Run(c.name, func(t *testing.T) {
			conn, err := grpc.NewClient(
				"passthrough:///bootstrap-agent",
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
					return lis.DialContext(ctx)
				}),
				grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
					Certificates:       c.certs,
					InsecureSkipVerify: true, //nolint:gosec // agent serves a self-signed bootstrap cert
					MinVersion:         tls.VersionTLS13,
				})),
			)
			require.NoError(t, err)
			t.Cleanup(func() { conn.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			client := agentv1.NewBootstrapServiceClient(conn)

			// Even the correct token does not get past a forged chain.
			_, err = client.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: bootstrapToken})
			assert.Equal(t, codes.Unauthenticated, status.Code(err), "initiate: %v", err)

			_, err = client.Finalize(ctx, forgedFinalize)
			assert.Equal(t, codes.Unauthenticated, status.Code(err), "finalize: %v", err)

			assert.Equal(t, server.ModeBootstrap, cs.Mode())
			assert.NoFileExists(t, filepath.Join(certsDir, "agent-cert.pem"))
			id, err := store.Get("identity", "agent_id")
			require.NoError(t, err)
			assert.Empty(t, id)
		})
	}
}
