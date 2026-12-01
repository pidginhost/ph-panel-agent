package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
)

func TestCertStore_ClientTLSConfig_CertificateRequest(t *testing.T) {
	cert, pool := generateTestCert(t)
	cs := NewCertStore(cert)
	cs.Swap(cert, pool)
	cfg := cs.ClientTLSConfig("panel.example.com")

	for _, tc := range []struct {
		name        string
		schemes     []tls.SignatureScheme
		authorities [][]byte
		wantCert    bool
	}{
		{"matching issuer", []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, [][]byte{cert.Leaf.RawIssuer}, true},
		{"no issuer restriction", []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, nil, true},
		{"different issuer", []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, [][]byte{[]byte("other CA")}, false},
		{"unsupported signature", []tls.SignatureScheme{tls.PSSWithSHA256}, nil, false},
		{"missing signatures", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cfg.GetClientCertificate(&tls.CertificateRequestInfo{
				Version: tls.VersionTLS13, SignatureSchemes: tc.schemes, AcceptableCAs: tc.authorities,
			})
			require.NoError(t, err)
			require.NotNil(t, got)
			if tc.wantCert {
				assert.Equal(t, cert.Certificate, got.Certificate)
			} else {
				assert.Empty(t, got.Certificate, "do not send an incompatible identity")
			}
		})
	}
}

func TestCertStore_ClientTLSConfig_HandshakesAfterRenewal(t *testing.T) {
	ca := newTestCA(t)
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	panel := issueTestLeaf(t, ca, testPanelCN, []string{"panel.example.com"}, x509.ExtKeyUsageServerAuth)
	first := issueTestLeaf(t, ca, testNodeID, nil, x509.ExtKeyUsageClientAuth)
	renewed := issueTestLeaf(t, ca, testNodeID, nil, x509.ExtKeyUsageClientAuth)
	// This helper's CA has a different subject, so its advertised authority
	// cannot match the agent's issuer (newTestCA always uses "test-ca").
	_, otherPool := generateTestCert(t)
	untrustedPanel := issueTestLeaf(t, newTestCA(t), testPanelCN, []string{"panel.example.com"}, x509.ExtKeyUsageServerAuth)

	for _, tc := range []struct {
		name          string
		panel         tls.Certificate
		clientAuth    tls.ClientAuthType
		clientCAs     *x509.CertPool
		serverName    string
		wantCert      bool
		wantClientErr bool
		wantServerErr bool
	}{
		{"matching issuer", panel, tls.RequireAndVerifyClientCert, pool, "panel.example.com", true, false, false},
		{"no issuer restriction", panel, tls.RequestClientCert, nil, "panel.example.com", true, false, false},
		{"different issuer requested", panel, tls.RequestClientCert, otherPool, "panel.example.com", false, false, false},
		{"different issuer optional", panel, tls.VerifyClientCertIfGiven, otherPool, "panel.example.com", false, false, false},
		{"different issuer required", panel, tls.RequireAndVerifyClientCert, otherPool, "panel.example.com", false, false, true},
		{"untrusted panel", untrustedPanel, tls.RequireAndVerifyClientCert, pool, "panel.example.com", false, true, true},
		{"wrong hostname", panel, tls.RequireAndVerifyClientCert, pool, "wrong.example.com", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := NewCertStore(first)
			cs.Swap(first, pool)
			cfg := cs.ClientTLSConfig("panel.example.com")
			// gRPC clones its TLS config and retains the credentials across
			// reconnects. Exercise that same path using real TLS on both ends.
			creds := credentials.NewTLS(cfg)
			serverCfg := &tls.Config{
				Certificates: []tls.Certificate{panel}, ClientAuth: tls.RequireAndVerifyClientCert,
				ClientCAs: pool, MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"},
			}
			state, clientErr, serverErr := certStoreHandshake(t, creds, "panel.example.com", serverCfg)
			require.NoError(t, clientErr)
			require.NoError(t, serverErr)
			require.Len(t, state.PeerCertificates, 1)
			assert.Equal(t, first.Leaf.Raw, state.PeerCertificates[0].Raw)

			cs.Swap(renewed, pool)
			serverCfg.Certificates = []tls.Certificate{tc.panel}
			serverCfg.ClientAuth = tc.clientAuth
			serverCfg.ClientCAs = tc.clientCAs
			state, clientErr, serverErr = certStoreHandshake(t, creds, tc.serverName, serverCfg)
			if tc.wantClientErr {
				assert.Error(t, clientErr)
			} else {
				assert.NoError(t, clientErr)
			}
			if tc.wantServerErr {
				assert.Error(t, serverErr)
				return
			}
			require.NoError(t, serverErr)
			if tc.wantCert {
				require.Len(t, state.PeerCertificates, 1)
				assert.Equal(t, renewed.Leaf.Raw, state.PeerCertificates[0].Raw)
			} else {
				assert.Empty(t, state.PeerCertificates)
			}
		})
	}
}

func certStoreHandshake(t *testing.T, creds credentials.TransportCredentials, serverName string, cfg *tls.Config) (tls.ConnectionState, error, error) {
	t.Helper()
	clientRaw, serverRaw := net.Pipe()
	t.Cleanup(func() {
		assert.NoError(t, clientRaw.Close())
		assert.NoError(t, serverRaw.Close())
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	serverConn := tls.Server(serverRaw, cfg)
	serverResult := make(chan error, 1)
	go func() {
		err := serverConn.HandshakeContext(ctx)
		assert.NoError(t, serverRaw.Close())
		serverResult <- err
	}()
	_, _, clientErr := creds.ClientHandshake(ctx, net.JoinHostPort(serverName, "443"), clientRaw)
	// Close the transport directly so a server rejecting the client is not
	// blocked writing an alert after the client's TLS 1.3 handshake returns.
	require.NoError(t, clientRaw.Close())
	serverErr := <-serverResult
	return serverConn.ConnectionState(), clientErr, serverErr
}

func TestCertStore_ClientTLSConfig_ConcurrentRenewal(t *testing.T) {
	first, pool := generateTestCert(t)
	second, _ := generateTestCert(t)
	cs := NewCertStore(first)
	cs.Swap(first, pool)
	cfg := cs.ClientTLSConfig("panel.example.com")
	request := &tls.CertificateRequestInfo{
		Version: tls.VersionTLS13, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	}
	presented, err := cfg.GetClientCertificate(request)
	require.NoError(t, err)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				cs.Swap(second, pool)
				cs.Swap(first, pool)
			}
		})
		wg.Go(func() {
			for range 100 {
				cert, err := cfg.GetClientCertificate(request)
				if !assert.NoError(t, err) || !assert.NotNil(t, cert) {
					return
				}
				assert.Equal(t, cert.Certificate[0], cert.Leaf.Raw)
				assert.Equal(t, first.Leaf.Raw, presented.Leaf.Raw, "returned certificates must remain immutable")
			}
		})
	}
	wg.Wait()
}
