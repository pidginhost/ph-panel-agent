package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/identity"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func recoveryCertificate(t *testing.T, ca *testCA, key *ecdsa.PrivateKey, cn string, usages []x509.ExtKeyUsage, expired bool) []byte {
	t.Helper()
	notAfter := time.Now().Add(time.Hour)
	if expired {
		notAfter = time.Now().Add(-time.Minute)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     []string{"test-host"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  usages,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &key.PublicKey, ca.Key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func recoveryPanelContext(t *testing.T, ca *testCA) context.Context {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	block, _ := pem.Decode(recoveryCertificate(t, ca, key, "phpanel-core", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, false))
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return peerContext([]*x509.Certificate{cert, ca.Cert})
}

func recoveryRequest(t *testing.T, ca *testCA, key *ecdsa.PrivateKey) *agentv1.BootstrapFinalizeRequest {
	t.Helper()
	const nodeID = "5b0f3c1e-8d2a-4f6b-9c7e-1a2b3c4d5e6f"
	return &agentv1.BootstrapFinalizeRequest{
		AgentId:    nodeID,
		CaCert:     ca.CertPEM,
		SignedCert: recoveryCertificate(t, ca, key, nodeID, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, false),
	}
}

func TestBootstrapRecovery_FailedFinalizeDoesNotPublishIdentity(t *testing.T) {
	for _, failure := range []string{"closed state store", "missing disk key", "unwritable CA destination", "unwritable certificate destination"} {
		t.Run(failure, func(t *testing.T) {
			ca := newTestCA(t)
			svc, key, dir, store := newTestBootstrapService(t, ca)
			ctx := recoveryPanelContext(t, ca)
			_, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
			require.NoError(t, err)
			req := recoveryRequest(t, ca, key)
			keyPath := filepath.Join(svc.deps.CertsDir, "agent-key.pem")
			keyPEM, err := os.ReadFile(keyPath)
			require.NoError(t, err)
			caPath := filepath.Join(svc.deps.CertsDir, "ca-cert.pem")
			certPath := filepath.Join(svc.deps.CertsDir, "agent-cert.pem")
			switch failure {
			case "closed state store":
				require.NoError(t, store.Close())
			case "missing disk key":
				require.NoError(t, os.Remove(keyPath))
			case "unwritable CA destination":
				require.NoError(t, os.Mkdir(caPath, 0700))
			case "unwritable certificate destination":
				require.NoError(t, os.Mkdir(certPath, 0700))
			}

			_, err = svc.Finalize(ctx, req)
			require.Equal(t, codes.Internal, status.Code(err), "%v", err)
			assert.Equal(t, ModeBootstrap, svc.deps.CertStore.Mode())
			assert.NoFileExists(t, filepath.Join(svc.deps.CertsDir, "agent-cert.pem"), "a failed Finalize must not publish the registration marker")
			assert.False(t, identity.IsBootstrapped(svc.deps.CertsDir), "restart must still permit bootstrap")

			// Repair the failed dependency, then rebuild the service as on a
			// restart. A fresh Initiate and Finalize must converge.
			switch failure {
			case "closed state store":
				store, err = state.Open(filepath.Join(dir, "state.db"))
				require.NoError(t, err)
				t.Cleanup(func() { store.Close() })
				svc.deps.Store = store
			case "missing disk key":
				require.NoError(t, os.WriteFile(keyPath, keyPEM, 0600))
			case "unwritable CA destination":
				require.NoError(t, os.Remove(caPath))
			case "unwritable certificate destination":
				require.NoError(t, os.Remove(certPath))
			}
			restarted := NewBootstrapService(svc.deps)
			_, err = restarted.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
			require.NoError(t, err)
			_, err = restarted.Finalize(ctx, req)
			require.NoError(t, err)
			assert.True(t, identity.IsBootstrapped(svc.deps.CertsDir))
			id, err := store.Get("identity", "agent_id")
			require.NoError(t, err)
			assert.Equal(t, req.GetAgentId(), string(id))
		})
	}
}

func TestBootstrapRecovery_RestartBetweenInitiateAndFinalize(t *testing.T) {
	ca := newTestCA(t)
	svc, key, _, _ := newTestBootstrapService(t, ca)
	ctx := recoveryPanelContext(t, ca)
	_, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
	require.NoError(t, err)
	stale := recoveryRequest(t, ca, key)

	// main generates a new key when restarting an unregistered agent.
	svc.deps.AgentKey, err = identity.GenerateAndSaveKey(filepath.Join(svc.deps.CertsDir, "agent-key.pem"))
	require.NoError(t, err)
	restarted := NewBootstrapService(svc.deps)
	_, err = restarted.Finalize(ctx, stale)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.False(t, identity.IsBootstrapped(svc.deps.CertsDir))

	resp, err := restarted.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
	require.NoError(t, err)
	csr, err := x509.ParseCertificateRequest(resp.GetCsr())
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	assert.True(t, svc.deps.AgentKey.PublicKey.Equal(csr.PublicKey))
	_, err = restarted.Finalize(ctx, stale)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = restarted.Finalize(ctx, recoveryRequest(t, ca, svc.deps.AgentKey))
	require.NoError(t, err)
}

func TestBootstrapRecovery_MissingConfigIsNotAlreadyRegistered(t *testing.T) {
	for _, field := range []string{"token", "CA pin"} {
		t.Run(field, func(t *testing.T) {
			ca := newTestCA(t)
			svc, _, _, _ := newTestBootstrapService(t, ca)
			if field == "token" {
				svc.deps.Token = ""
			} else {
				svc.deps.CoreCAFingerprint = ""
			}
			_, err := svc.Initiate(recoveryPanelContext(t, ca), &agentv1.BootstrapInitiateRequest{Token: "test-token"})
			assert.Equal(t, codes.Internal, status.Code(err), "only registered agents may report FailedPrecondition to Initiate")
		})
	}
}

func TestBootstrapRecovery_RequiresUsableAgentCertificate(t *testing.T) {
	for _, tc := range []struct {
		name    string
		usages  []x509.ExtKeyUsage
		expired bool
	}{
		{"server auth only", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
		{"client auth only", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false},
		{"expired", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := newTestCA(t)
			svc, key, _, _ := newTestBootstrapService(t, ca)
			ctx := recoveryPanelContext(t, ca)
			_, err := svc.Initiate(ctx, &agentv1.BootstrapInitiateRequest{Token: "test-token"})
			require.NoError(t, err)
			req := recoveryRequest(t, ca, key)
			req.SignedCert = recoveryCertificate(t, ca, key, req.GetAgentId(), tc.usages, tc.expired)
			_, err = svc.Finalize(ctx, req)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.False(t, identity.IsBootstrapped(svc.deps.CertsDir))
		})
	}
}
