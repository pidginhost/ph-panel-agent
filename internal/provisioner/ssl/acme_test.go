package ssl_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/ssl"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func testCertPEM(t *testing.T, domains ...string) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domains[0]},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     domains,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(k)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestPartitionByChallengeClass(t *testing.T) {
	domains := []provisioner.DomainInfo{
		{Name: "a.com", SSLEnabled: true},
		{Name: "b.com", SSLEnabled: true},
		{Name: "c.com", SSLEnabled: true},
	}
	classify := func(d provisioner.DomainInfo) (string, string) {
		if d.Name == "c.com" {
			return "dns-01", "knot"
		}
		return "http-01", ""
	}
	bundles := ssl.PartitionByChallengeClass(domains, classify)
	assert.Len(t, bundles, 2, "should split into HTTP-01 and DNS-01 groups")

	httpCount, dnsCount := 0, 0
	for _, b := range bundles {
		if b.ChallengeType == "http-01" {
			httpCount = len(b.Domains)
		} else {
			dnsCount = len(b.Domains)
		}
	}
	assert.Equal(t, 2, httpCount)
	assert.Equal(t, 1, dnsCount)
}

func TestACMEHelperProvision(t *testing.T) {
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	certDir := t.TempDir()
	configDir := t.TempDir()
	socketDir := t.TempDir()

	certPEM, keyPEM := testCertPEM(t, "example.com", "www.example.com")

	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)

	issuer := &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM}

	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir:  domlogsDir,
		Issuer:      issuer,
		BundleStore: bs,
		CertDir:     certDir,
		ConfigDir:   configDir,
		SocketDir:   socketDir,
		Platform:    nil,
		SolverFor: func(challengeType, dnsProvider string, domainRoots map[string]solver.Webroot) challenge.Provider {
			return nil // MockIssuer ignores the solver
		},
		ClassifyDomain: func(d provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})

	tenant := &provisioner.TenantInfo{
		ID:       "t-1",
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", SSLEnabled: true, DocumentRoot: "public_html"},
			{Name: "www.example.com", SSLEnabled: true, DocumentRoot: "public_html"},
			{Name: "nosslsite.com", SSLEnabled: false},
		},
	}

	result, err := helper.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Greater(t, result.Changed, 0)

	// Verify certs installed for both domains
	for _, domain := range []string{"example.com", "www.example.com"} {
		_, err := os.Stat(filepath.Join(certDir, domain, "cert.pem"))
		assert.NoError(t, err, "cert.pem should exist for %s", domain)
		_, err = os.Stat(filepath.Join(certDir, domain, "key.pem"))
		assert.NoError(t, err, "key.pem should exist for %s", domain)
	}

	// Verify bundle metadata was stored
	bundles, err := bs.ListByTenant("t-1")
	require.NoError(t, err)
	assert.Len(t, bundles, 1)
	assert.ElementsMatch(t, []string{"example.com", "www.example.com"}, bundles[0].Domains)
}

// TestACMEHelperRefusesVhostRewriteWithoutTenantLogDir proves the
// post-issuance rewrite never points nginx at a tenant log dir the web
// provisioner has not prepared.
func TestACMEHelperRefusesVhostRewriteWithoutTenantLogDir(t *testing.T) {
	certDir := t.TempDir()
	configDir := t.TempDir()
	certPEM, keyPEM := testCertPEM(t, "example.com")
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir:  filepath.Join(t.TempDir(), "domlogs"),
		Issuer:      &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM},
		BundleStore: acme.NewBundleStore(store),
		CertDir:     certDir,
		ConfigDir:   configDir,
		SocketDir:   t.TempDir(),
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider {
			return nil
		},
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})
	tenant := &provisioner.TenantInfo{
		ID: "t-1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{Name: "example.com", SSLEnabled: true}},
	}

	_, err = helper.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "log dir")
	assert.NoFileExists(t, filepath.Join(configDir, "example.com.conf"))
}

func TestACMEHelperReplacesMatchingVhostSymlinkWithoutFollowingIt(t *testing.T) {
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	certDir := t.TempDir()
	configDir := t.TempDir()
	socketDir := t.TempDir()
	certPEM, keyPEM := testCertPEM(t, "example.com")
	domainDir := filepath.Join(certDir, "example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0640))
	tenant := &provisioner.TenantInfo{
		ID: "t-1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{
			Name: "example.com", SSLEnabled: true, DocumentRoot: "public_html",
		}},
	}
	expected, err := nginx.RenderVHost(tenant, tenant.Domains[0], socketDir, certDir)
	require.NoError(t, err)
	outside := filepath.Join(t.TempDir(), "outside.conf")
	require.NoError(t, os.WriteFile(outside, []byte(expected), 0600))
	confPath := filepath.Join(configDir, "example.com.conf")
	require.NoError(t, os.Symlink(outside, confPath))

	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)
	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir:  domlogsDir,
		Issuer:      &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM},
		BundleStore: bs,
		CertDir:     certDir,
		ConfigDir:   configDir,
		SocketDir:   socketDir,
		SolverFor: func(_, _ string, _ map[string]solver.Webroot) challenge.Provider {
			return nil
		},
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})

	_, err = helper.Provision(context.Background(), tenant)
	require.NoError(t, err)

	outsideBody, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, expected, string(outsideBody))
	info, err := os.Lstat(confPath)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "managed vhost must replace a matching destination symlink")
}

// Issue 2: Test that obsolete bundle cert files are cleaned from disk
func TestACMEHelperCleansObsoleteBundleCertFiles(t *testing.T) {
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	certDir := t.TempDir()
	configDir := t.TempDir()

	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)

	// Pre-create an "existing" bundle for old-domain.com in the store
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:      "old-bundle",
		TenantID:      "t-1",
		Domains:       []string{"old-domain.com"},
		ChallengeType: "http-01",
		IssuedAt:      time.Now().Add(-60 * 24 * time.Hour),
		ExpiresAt:     time.Now().Add(30 * 24 * time.Hour),
	}))
	// Also create cert files on disk for old-domain.com
	oldDomainDir := filepath.Join(certDir, "old-domain.com")
	require.NoError(t, os.MkdirAll(oldDomainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(oldDomainDir, "cert.pem"), []byte("old-cert"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(oldDomainDir, "key.pem"), []byte("old-key"), 0640))

	certPEM, keyPEM := testCertPEM(t, "new-domain.com")
	issuer := &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM}

	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir:  domlogsDir,
		Issuer:      issuer,
		BundleStore: bs,
		CertDir:     certDir,
		ConfigDir:   configDir,
		SocketDir:   t.TempDir(),
		SolverFor: func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider {
			return nil
		},
		ClassifyDomain: func(d provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})

	// Now provision with only new-domain.com (old-domain.com removed)
	tenant := &provisioner.TenantInfo{
		ID:       "t-1",
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "new-domain.com", SSLEnabled: true},
		},
	}

	_, err = helper.Provision(context.Background(), tenant)
	require.NoError(t, err)

	// Verify old-domain.com cert dir was removed (Issue 2)
	_, statErr := os.Stat(oldDomainDir)
	assert.True(t, os.IsNotExist(statErr), "old-domain.com cert dir should be removed")

	// Verify old bundle was deleted from store
	rec, err := bs.Get("old-bundle")
	require.NoError(t, err)
	assert.Nil(t, rec, "old bundle should be deleted from store")
}

// Issue 4: Test that CertMu is used during provisioning
func TestACMEHelperUsesCertMu(t *testing.T) {
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	certDir := t.TempDir()
	certPEM, keyPEM := testCertPEM(t, "mu-test.com")

	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	certMu := &sync.Mutex{}
	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir:  domlogsDir,
		Issuer:      &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM},
		BundleStore: acme.NewBundleStore(store),
		CertDir:     certDir,
		ConfigDir:   t.TempDir(),
		SocketDir:   t.TempDir(),
		CertMu:      certMu,
		SolverFor: func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider {
			return nil
		},
		ClassifyDomain: func(d provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})

	tenant := &provisioner.TenantInfo{
		ID:       "t-1",
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "mu-test.com", SSLEnabled: true},
		},
	}

	result, err := helper.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.FileExists(t, filepath.Join(certDir, "mu-test.com", "cert.pem"))
}

// Issue 5: Test that ManagesOwnTLS skips ACME provisioning
func TestACMEHelperSkipsWhenManagesOwnTLS(t *testing.T) {
	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		ManagesOwnTLS: true,
	})

	tenant := &provisioner.TenantInfo{
		ID: "t-1",
		Domains: []provisioner.DomainInfo{
			{Name: "skip.com", SSLEnabled: true},
		},
	}

	result, err := helper.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed)
}

// issuerFunc adapts a function to acme.CertIssuer for error injection.
type issuerFunc func(ctx context.Context, domains []string, challengeType string) (cert, key []byte, err error)

func (f issuerFunc) Issue(ctx context.Context, domains []string, challengeType string, _ challenge.Provider) ([]byte, []byte, error) {
	return f(ctx, domains, challengeType)
}

// preparedDomlogsDir returns a domlogs base holding the tenant log dir the
// web provisioner prepares earlier in every pass; TLS rewrites require it.
func preparedDomlogsDir(t *testing.T, username string) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "domlogs")
	_, err := domlogs.EnsureTenantDir(base, username, -1)
	require.NoError(t, err)
	return base
}

func newFailableHelper(t *testing.T, certDir string, bs *acme.BundleStore, issue issuerFunc) *ssl.ACMEHelper {
	t.Helper()
	return ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		Issuer:      issue,
		DomlogsDir:  preparedDomlogsDir(t, "alice"),
		BundleStore: bs,
		CertDir:     certDir,
		ConfigDir:   t.TempDir(),
		SocketDir:   t.TempDir(),
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider {
			return nil
		},
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})
}

// TestACMEHelperProvisionFailsWhenAllIssuanceFails pins the
// false-success fix: when every issuance attempt (bundle and
// individual fallback) fails, Provision must return an error so the
// orchestrator reports the tenant unconverged, instead of a nil error
// that told the panel the tenant provisioned fine with no cert.
func TestACMEHelperProvisionFailsWhenAllIssuanceFails(t *testing.T) {
	certDir := t.TempDir()
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)

	helper := newFailableHelper(t, certDir, bs, func(context.Context, []string, string) ([]byte, []byte, error) {
		return nil, nil, assert.AnError
	})

	tenant := &provisioner.TenantInfo{
		ID: "t-1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", SSLEnabled: true, DocumentRoot: "public_html"},
			{Name: "www.example.com", SSLEnabled: true, DocumentRoot: "public_html"},
		},
	}

	result, err := helper.Provision(context.Background(), tenant)
	require.Error(t, err, "all-domains issuance failure must fail the provision")
	require.NotNil(t, result)
	assert.Zero(t, result.Changed)
	assert.Contains(t, err.Error(), "example.com")
	assert.Contains(t, err.Error(), "www.example.com")
}

// TestACMEHelperProvisionReportsPartialIssuanceFailure: one domain
// issued, one failed. The error must name the failed domain (so
// idempotent retry re-runs it) while the issued cert still lands on
// disk with its bundle record.
func TestACMEHelperProvisionReportsPartialIssuanceFailure(t *testing.T) {
	certDir := t.TempDir()
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)

	goodCert, goodKey := testCertPEM(t, "good.com")
	helper := newFailableHelper(t, certDir, bs, func(_ context.Context, domains []string, _ string) ([]byte, []byte, error) {
		for _, d := range domains {
			if d == "bad.com" {
				return nil, nil, assert.AnError
			}
		}
		return goodCert, goodKey, nil
	})

	tenant := &provisioner.TenantInfo{
		ID: "t-1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "good.com", SSLEnabled: true, DocumentRoot: "public_html"},
			{Name: "bad.com", SSLEnabled: true, DocumentRoot: "public_html"},
		},
	}

	result, err := helper.Provision(context.Background(), tenant)
	require.Error(t, err, "a failed domain must surface as a provision error")
	require.NotNil(t, result)
	assert.Contains(t, err.Error(), "bad.com")
	assert.NotContains(t, err.Error(), "good.com")

	_, statErr := os.Stat(filepath.Join(certDir, "good.com", "cert.pem"))
	assert.NoError(t, statErr, "successfully issued cert must still be installed")
	assert.Greater(t, result.Changed, 0, "the successful issuance must still count")
}

func TestACMEHelperFallbackCertificatesAreIdempotent(t *testing.T) {
	tests := []struct {
		name    string
		domains []string
	}{
		{name: "two domains", domains: []string{"one.example.com", "two.example.com"}},
		{name: "three domains", domains: []string{"one.example.net", "two.example.net", "three.example.net"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			bs := acme.NewBundleStore(store)

			certs := make(map[string][]byte, len(tt.domains))
			keys := make(map[string][]byte, len(tt.domains))
			for _, domain := range tt.domains {
				certs[domain], keys[domain] = testCertPEM(t, domain)
			}

			var issueCalls int
			helper := newFailableHelper(t, certDir, bs, func(_ context.Context, domains []string, _ string) ([]byte, []byte, error) {
				issueCalls++
				if len(domains) > 1 {
					return nil, nil, assert.AnError
				}
				return certs[domains[0]], keys[domains[0]], nil
			})

			tenant := &provisioner.TenantInfo{ID: "t-1", Username: "alice", HomeDir: t.TempDir()}
			for _, domain := range tt.domains {
				tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{
					Name: domain, SSLEnabled: true, DocumentRoot: "public_html",
				})
			}

			first, err := helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, len(tt.domains), first.Changed)
			assert.Equal(t, len(tt.domains)+1, issueCalls, "one SAN attempt plus one attempt per domain")

			second, err := helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Zero(t, second.Changed, "valid individual fallback certs must be reused")
			assert.Equal(t, len(tt.domains)+1, issueCalls, "a converged reconcile must not contact the CA again")

			bundles, err := bs.ListByTenant(tenant.ID)
			require.NoError(t, err)
			assert.Len(t, bundles, len(tt.domains), "individual bundle metadata must remain renewable")
		})
	}
}

func TestACMEHelperFallbackMetadataFailureFailsProvision(t *testing.T) {
	tests := []struct {
		name   string
		domain string
	}{
		// A failed SAN request falls back to one request per domain. A
		// one-domain bundle has no fallback: its request was already its own.
		{name: "fallback after a failed SAN request", domain: "metadata.example.com"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			bs := acme.NewBundleStore(store)
			certPEM, keyPEM := testCertPEM(t, tt.domain)

			var calls int
			helper := newFailableHelper(t, certDir, bs, func(_ context.Context, _ []string, _ string) ([]byte, []byte, error) {
				calls++
				if calls == 1 {
					return nil, nil, assert.AnError
				}
				require.NoError(t, store.Close())
				return certPEM, keyPEM, nil
			})

			result, err := helper.Provision(context.Background(), &provisioner.TenantInfo{
				ID: "t-1", Username: "alice", HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{
					{Name: tt.domain, SSLEnabled: true},
					{Name: "second-" + tt.domain, SSLEnabled: true},
				},
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "store fallback bundle metadata")
			require.NotNil(t, result)
			assert.Equal(t, 1, result.Changed, "the installed certificate must trigger an nginx reload")
		})
	}
}

func TestACMEHelperObsoleteCleanupStaysConfinedAndRetryable(t *testing.T) {
	tests := []struct {
		name   string
		domain string
	}{
		{name: "parent traversal", domain: "../outside"},
		{name: "control character", domain: "bad\nname"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			certDir := filepath.Join(root, "certs")
			outside := filepath.Join(root, "outside")
			require.NoError(t, os.MkdirAll(outside, 0755))
			require.NoError(t, os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0600))

			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			bs := acme.NewBundleStore(store)
			require.NoError(t, bs.Put(&acme.BundleRecord{
				BundleID: "obsolete", TenantID: "t-1", Domains: []string{tt.domain},
				ChallengeType: "http-01", ExpiresAt: time.Now().Add(24 * time.Hour),
			}))

			helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
				BundleStore: bs, CertDir: certDir, ConfigDir: t.TempDir(), SocketDir: t.TempDir(),
			})
			result, err := helper.Provision(context.Background(), &provisioner.TenantInfo{ID: "t-1"})

			require.Error(t, err)
			require.NotNil(t, result)
			assert.FileExists(t, filepath.Join(outside, "keep"), "cleanup must not escape cert_dir")
			record, getErr := bs.Get("obsolete")
			require.NoError(t, getErr)
			assert.NotNil(t, record, "failed cleanup must retain metadata for retry")
		})
	}
}

// HTTP-01 tokens are written as root into tenant document roots. The solver
// must be anchored at the tenant home, which the tenant cannot replace, so
// that every component below it is checked rather than followed.
func TestACMEHelperAnchorsHTTP01WebrootsAtTenantHome(t *testing.T) {
	certPEM, keyPEM := testCertPEM(t, "example.com", "shop.example.com")
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	var got map[string]solver.Webroot
	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir:  preparedDomlogsDir(t, "alice"),
		Issuer:      &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM},
		BundleStore: acme.NewBundleStore(store),
		CertDir:     t.TempDir(),
		ConfigDir:   t.TempDir(),
		SocketDir:   t.TempDir(),
		SolverFor: func(_, _ string, domainRoots map[string]solver.Webroot) challenge.Provider {
			got = domainRoots
			return nil
		},
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) { return "http-01", "" },
	})

	home := t.TempDir()
	_, err = helper.Provision(context.Background(), &provisioner.TenantInfo{
		ID:       "t-1",
		Username: "alice",
		HomeDir:  home,
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", SSLEnabled: true},
			{Name: "shop.example.com", SSLEnabled: true, DocumentRoot: "sites/shop"},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]solver.Webroot{
		"example.com":      {Base: home, Dir: filepath.Join(home, "public_html")},
		"shop.example.com": {Base: home, Dir: filepath.Join(home, "sites", "shop")},
	}, got)
}

func TestStaticCertificateCoversAliases(t *testing.T) {
	ssl.UseStaticWebroots(t, t.TempDir())
	for _, fallback := range []bool{false, true} {
		t.Run(map[bool]string{true: "individual", false: "bundle"}[fallback], func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "state"))
			require.NoError(t, err)
			defer store.Close()
			bs := acme.NewBundleStore(store)
			var calls [][]string
			helper := newFailableHelper(t, t.TempDir(), bs, func(_ context.Context, names []string, _ string) ([]byte, []byte, error) {
				calls = append(calls, names)
				if fallback && len(calls) == 1 {
					return nil, nil, assert.AnError
				}
				cert, key := testCertPEM(t, names...)
				return cert, key, nil
			})
			tenant := &provisioner.TenantInfo{ID: "t1", Username: "alice", HomeDir: t.TempDir(), Domains: []provisioner.DomainInfo{
				{Name: "x.ro", DocumentRoot: "sites/x.ro/current", SSLEnabled: true, Aliases: []string{"www.x.ro"}, StaticSite: &provisioner.StaticSiteInfo{Site: "x.ro", Placeholder: true}},
				{Name: "other.ro", DocumentRoot: "public_html", SSLEnabled: true},
			}}
			for range 2 {
				_, err = helper.Provision(t.Context(), tenant)
				require.NoError(t, err)
			}
			require.NotEmpty(t, calls)
			assert.ElementsMatch(t, []string{"x.ro", "other.ro", "www.x.ro"}, calls[0])
			if fallback {
				require.Len(t, calls, 3)
				assert.ElementsMatch(t, []string{"x.ro", "www.x.ro"}, calls[1])
			} else {
				require.Len(t, calls, 1)
			}
			tenant.Domains[0].Aliases = []string{"extra.ro"}
			_, err = helper.Provision(t.Context(), tenant)
			require.NoError(t, err)
			assert.Contains(t, calls[len(calls)-1], "extra.ro")
		})
	}
}

func TestStaticCustomCertificateMustCoverAliases(t *testing.T) {
	s := newStaticTLS(t, false)
	s.tenant.Domains[0].Aliases = []string{"www.site.example"}
	_, err := s.tls.Provision(t.Context(), s.tenant)
	require.ErrorContains(t, err, "does not cover www.site.example")
}

func TestPartitionByChallengeClassNameLimit(t *testing.T) {
	var sites []provisioner.DomainInfo
	for i := range 1000 {
		name := fmt.Sprintf("site%d.test", i)
		sites = append(sites, provisioner.DomainInfo{Name: name, Aliases: []string{"www." + name}, SSLEnabled: true})
	}
	classify := func(provisioner.DomainInfo) (string, string) { return "http-01", "" }
	groups := ssl.PartitionByChallengeClass(sites, classify)
	require.Len(t, groups, 20)
	for i, b := range groups {
		assert.Equal(t, sites[i*50:i*50+50], b.Domains)
	}
	sites[0].Aliases = nil
	sites[50].Aliases = append(sites[50].Aliases, "extra.test")
	groups = ssl.PartitionByChallengeClass(sites[:51], classify)
	require.Len(t, groups, 2)
	assert.Equal(t, sites[:50], groups[0].Domains)
	assert.Equal(t, sites[50:51], groups[1].Domains)
}

func TestACMEHelperReusesFullBundlesWhenAddingSite(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)
	var orders []int
	helper := newFailableHelper(t, t.TempDir(), bs, func(_ context.Context, names []string, _ string) ([]byte, []byte, error) {
		orders = append(orders, len(names))
		cert, key := testCertPEM(t, names...)
		return cert, key, nil
	})
	tenant := &provisioner.TenantInfo{ID: "t-1", Username: "alice", HomeDir: t.TempDir()}
	for i := range 52 {
		name := fmt.Sprintf("site%d.test", i)
		tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{Name: name, Aliases: []string{"www." + name}, SSLEnabled: true, DocumentRoot: "public_html"})
		if i >= 50 {
			for range 2 {
				_, err = helper.Provision(t.Context(), tenant)
				require.NoError(t, err)
				bundles, err := bs.ListByTenant(tenant.ID)
				require.NoError(t, err)
				require.Len(t, bundles, 2)
			}
		}
	}
	assert.Equal(t, []int{100, 2, 4}, orders)
}
