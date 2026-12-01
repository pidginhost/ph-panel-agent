package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// generateTestCert creates a self-signed TLS certificate and a CA pool
// containing that certificate, suitable for use in tests.
func generateTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
		Leaf:        cert,
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tlsCert, pool
}

func TestCertStore_BootstrapMode(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	// Mode must be Bootstrap.
	assert.Equal(t, ModeBootstrap, cs.Mode())

	// GetCertificate must return the self-signed cert.
	got, err := cs.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, selfSigned.Leaf.Raw, got.Leaf.Raw)

	// GetConfigForClient must use RequestClientCert (no enforcement).
	cfg := cs.GetConfigForClient(nil)
	assert.Equal(t, tls.RequestClientCert, cfg.ClientAuth)
	assert.Nil(t, cfg.ClientCAs)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
}

func TestCertStore_SwapToRegistered(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	// Generate a different cert to swap in.
	newCert, caPool := generateTestCert(t)
	cs.Swap(newCert, caPool)

	// Mode must now be Registered.
	assert.Equal(t, ModeRegistered, cs.Mode())

	// GetCertificate must return the new cert.
	got, err := cs.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, newCert.Leaf.Raw, got.Leaf.Raw)

	// GetConfigForClient must enforce mTLS.
	cfg := cs.GetConfigForClient(nil)
	assert.Equal(t, tls.RequireAndVerifyClientCert, cfg.ClientAuth)
	assert.NotNil(t, cfg.ClientCAs)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
}

func TestCertStore_TLSConfig(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	tlsCfg := cs.TLSConfig()

	// GetCertificate callback must be set and functional.
	require.NotNil(t, tlsCfg.GetCertificate)
	got, err := tlsCfg.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, selfSigned.Leaf.Raw, got.Leaf.Raw)

	// GetConfigForClient callback must be set and functional.
	require.NotNil(t, tlsCfg.GetConfigForClient)
	innerCfg, err := tlsCfg.GetConfigForClient(nil)
	require.NoError(t, err)
	assert.Equal(t, tls.RequestClientCert, innerCfg.ClientAuth)

	// MinVersion on the outer config.
	assert.Equal(t, uint16(tls.VersionTLS13), tlsCfg.MinVersion)

	// After Swap, the same TLSConfig callbacks must reflect the new state.
	newCert, caPool := generateTestCert(t)
	cs.Swap(newCert, caPool)

	got, err = tlsCfg.GetCertificate(nil)
	require.NoError(t, err)
	assert.Equal(t, newCert.Leaf.Raw, got.Leaf.Raw)

	innerCfg, err = tlsCfg.GetConfigForClient(nil)
	require.NoError(t, err)
	assert.Equal(t, tls.RequireAndVerifyClientCert, innerCfg.ClientAuth)
}

func TestCertStore_ClientTLSConfig_NilInBootstrap(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	got := cs.ClientTLSConfig("panel.example.com")
	assert.Nil(t, got,
		"Bootstrap mode must not produce a client TLS config — the agent has no CA-signed cert yet")
}

func TestCertStore_ClientTLSConfig_RegisteredProducesMTLSConfig(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	newCert, caPool := generateTestCert(t)
	cs.Swap(newCert, caPool)

	got := cs.ClientTLSConfig("panel.example.com")
	require.NotNil(t, got)

	require.NotNil(t, got.GetClientCertificate, "client config must supply the agent's cert")
	presented, err := got.GetClientCertificate(&tls.CertificateRequestInfo{
		Version: tls.VersionTLS13, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	})
	require.NoError(t, err)
	assert.Equal(t, newCert.Leaf.Raw, presented.Leaf.Raw)

	assert.Same(t, caPool, got.RootCAs,
		"RootCAs must be set so the agent verifies the panel's server cert")
	assert.Equal(t, "panel.example.com", got.ServerName)
	assert.Equal(t, uint16(tls.VersionTLS13), got.MinVersion)
}

// TestCertStore_ClientTLSConfig_PresentsCurrentCert guards the control
// channel across certificate renewal. grpc.NewClient keeps the config for
// the life of the connection, and the panel accepts only the leaf it last
// issued (plus a short overlap), so every handshake must present the cert
// the CertStore holds now, not the one it held when the config was built.
// The returned config itself must still not be mutated by Swap.
func TestCertStore_ClientTLSConfig_PresentsCurrentCert(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)
	firstCert, firstPool := generateTestCert(t)
	cs.Swap(firstCert, firstPool)

	cfg := cs.ClientTLSConfig("panel.example.com")
	require.NotNil(t, cfg)
	require.NotNil(t, cfg.GetClientCertificate)
	request := &tls.CertificateRequestInfo{
		Version: tls.VersionTLS13, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	}
	presented, err := cfg.GetClientCertificate(request)
	require.NoError(t, err)
	assert.Equal(t, firstCert.Leaf.Raw, presented.Leaf.Raw)

	secondCert, _ := generateTestCert(t)
	cs.Swap(secondCert, firstPool)

	presented, err = cfg.GetClientCertificate(request)
	require.NoError(t, err)
	assert.Equal(t, secondCert.Leaf.Raw, presented.Leaf.Raw,
		"a handshake after renewal must present the renewed cert")
	assert.Empty(t, cfg.Certificates, "the config must not pin a startup cert")
	assert.Same(t, firstPool, cfg.RootCAs)
	assert.Equal(t, "panel.example.com", cfg.ServerName)
}

// TestCertStore_GetConfigForClient_SnapshotIsCoherent guards the TOCTOU
// fix in GetConfigForClient: the cert and CA pool returned in a single
// config must be from the same Swap generation, even if Swap is called
// between the function returning and the (hypothetical) TLS handshake
// reading the values.
func TestCertStore_GetConfigForClient_SnapshotIsCoherent(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	firstCert, firstPool := generateTestCert(t)
	cs.Swap(firstCert, firstPool)

	cfg := cs.GetConfigForClient(nil)
	require.Len(t, cfg.Certificates, 1, "config must carry an embedded cert, not a callback")
	assert.Equal(t, firstCert.Leaf.Raw, cfg.Certificates[0].Leaf.Raw)
	assert.Same(t, firstPool, cfg.ClientCAs)

	// Subsequent Swap must not mutate the previously returned config —
	// the TLS handshake on this connection must see one coherent
	// generation, not a mix of old CA pool + new cert (or vice versa).
	secondCert, secondPool := generateTestCert(t)
	cs.Swap(secondCert, secondPool)

	assert.Equal(t, firstCert.Leaf.Raw, cfg.Certificates[0].Leaf.Raw,
		"config must hold the cert from the snapshot generation")
	assert.Same(t, firstPool, cfg.ClientCAs,
		"config must hold the CA pool from the snapshot generation")
}

func TestCertStore_ConcurrentAccess(t *testing.T) {
	selfSigned, _ := generateTestCert(t)
	cs := NewCertStore(selfSigned)

	const goroutines = 50
	var wg sync.WaitGroup
	wg.Add(goroutines * 3)

	// Concurrent readers of GetCertificate.
	for range goroutines {
		go func() {
			defer wg.Done()
			_, err := cs.GetCertificate(nil)
			assert.NoError(t, err)
		}()
	}

	// Concurrent readers of Mode.
	for range goroutines {
		go func() {
			defer wg.Done()
			m := cs.Mode()
			assert.True(t, m == ModeBootstrap || m == ModeRegistered)
		}()
	}

	// Concurrent writers via Swap.
	for range goroutines {
		go func() {
			defer wg.Done()
			newCert, caPool := generateTestCert(t)
			cs.Swap(newCert, caPool)
		}()
	}

	wg.Wait()

	// After all swaps complete, mode must be Registered.
	assert.Equal(t, ModeRegistered, cs.Mode())
}
