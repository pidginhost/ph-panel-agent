package nginx_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
)

func TestSSLAndWebProvisionersSerializeNginxMutations(t *testing.T) {
	// Shared with the web provisioner, which prepares the tenant log dir.
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	entered := make(chan struct{})
	release := make(chan struct{})
	exec := platform.NewMockExecutor()
	exec.Register("getent", platform.CmdResult{Stdout: "alice:x:1001:"}, nil)
	exec.RegisterFunc("usermod", func(_ []string) (platform.CmdResult, error) {
		close(entered)
		<-release
		return platform.CmdResult{}, nil
	})
	exec.Register("nginx", platform.CmdResult{}, nil)
	exec.Register("systemctl", platform.CmdResult{}, nil)
	plat := platform.NewDebianProvider("debian", "13", exec)
	nginxDir := t.TempDir()
	certDir := t.TempDir()
	web := newTestProvisioner(nginxDir, "/run/phpanel", certDir, plat).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(domlogsDir)
	// The system stage has already resolved the tenant's IDs by the time
	// the web stage prepares the tenant log dir.
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  t.TempDir(),
		UID:      1001,
		GID:      testTenantGID(),
		Domains:  []provisioner.DomainInfo{{Name: "safe.example"}},
	}
	webDone := make(chan error, 1)
	go func() {
		_, err := web.Provision(context.Background(), tenant)
		webDone <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("web provisioner did not enter its nginx mutation")
	}

	tlsTenant := *tenant
	cert, key := selfSignedPEM(t, "safe.example")
	tlsTenant.Domains = []provisioner.DomainInfo{{
		Name:       "safe.example",
		SSLEnabled: true,
		CustomCert: cert,
		CustomKey:  key,
	}}
	tls := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).WithDomlogsDir(domlogsDir)
	tlsDone := make(chan error, 1)
	go func() {
		_, err := tls.Provision(context.Background(), &tlsTenant)
		tlsDone <- err
	}()
	select {
	case err := <-tlsDone:
		t.Fatalf("SSL mutation interleaved with web mutation: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	close(release)
	require.NoError(t, <-webDone)
	require.NoError(t, <-tlsDone)
	assert.FileExists(t, filepath.Join(certDir, "safe.example", "cert.pem"))
}

// selfSignedPEM returns a certificate for domain and its key; the SSL
// provisioner refuses a custom certificate it cannot parse.
func selfSignedPEM(t *testing.T, domain string) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(k)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}
