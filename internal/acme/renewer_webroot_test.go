package acme_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type countingIssuer struct {
	names           []string
	calls           int
	certPEM, keyPEM []byte
}

func (c *countingIssuer) Issue(_ context.Context, names []string, _ string, _ challenge.Provider) ([]byte, []byte, error) {
	c.names = names
	c.calls++
	return c.certPEM, c.keyPEM, nil
}

type webrootFixture struct {
	store   *state.Store
	bundles *acme.BundleStore
	certDir string
	oldCert []byte
}

// seedExpiringHTTP01Bundle stores an expiring http-01 bundle and cert for
// domain plus a desired tenant "alice" serving it from docRoot.
func seedExpiringHTTP01Bundle(t *testing.T, domain, docRoot string) webrootFixture {
	t.Helper()
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	certDir := t.TempDir()
	expiresIn := 10 * 24 * time.Hour
	certPEM, keyPEM := makeTestCert(t, time.Now().Add(expiresIn), domain)
	domainDir := filepath.Join(certDir, domain)
	require.NoError(t, os.MkdirAll(domainDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0o640))
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:      "b-webroot",
		TenantID:      "t-webroot",
		Domains:       []string{domain},
		IssuedAt:      time.Now().Add(-80 * 24 * time.Hour),
		ExpiresAt:     time.Now().Add(expiresIn),
		ChallengeType: "http-01",
	}))
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id:       "t-webroot",
		Username: "alice",
		Domains: []*agentv1.Domain{
			{Name: domain, DocumentRoot: docRoot, SslEnabled: true, Ssl: &agentv1.SSLConfig{Acme: true}},
		},
	}}}
	desiredBytes, err := proto.Marshal(desired)
	require.NoError(t, err)
	require.NoError(t, store.Set("desired_state", "current", desiredBytes))
	return webrootFixture{store: store, bundles: bs, certDir: certDir, oldCert: certPEM}
}

// TestRenewerRefusesWebrootOutsideHome proves the root-run renewer never
// builds an HTTP-01 webroot outside the tenant home. The renewal is
// recorded as failed before the CA is contacted and the existing
// certificate stays in place.
func TestRenewerRefusesWebrootOutsideHome(t *testing.T) {
	const domain = "escape.example.com"
	f := seedExpiringHTTP01Bundle(t, domain, "../../etc")
	issuer := &countingIssuer{}
	var webroots []map[string]solver.Webroot
	emitter := &captureEmitter{}
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:      issuer,
		BundleStore: f.bundles,
		StateStore:  f.store,
		CertDir:     f.certDir,
		HomeBase:    t.TempDir(),
		Window:      30 * 24 * time.Hour,
		SolverFor: func(_, _ string, roots map[string]solver.Webroot) challenge.Provider {
			webroots = append(webroots, roots)
			return nil
		},
		EventEmitter: emitter,
	})

	renewed, err := renewer.CheckAndRenew(context.Background())

	require.NoError(t, err)
	assert.Zero(t, renewed)
	assert.Zero(t, issuer.calls, "the CA must not be contacted for an unsafe webroot")
	assert.Empty(t, webroots, "no solver may be built with an unsafe webroot")
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "cert_renewal_failed", events[0].Type)
	assert.Contains(t, events[0].Message, "document root")
	cert, readErr := os.ReadFile(filepath.Join(f.certDir, domain, "cert.pem"))
	require.NoError(t, readErr)
	assert.Equal(t, f.oldCert, cert)
	record, getErr := f.bundles.Get("b-webroot")
	require.NoError(t, getErr)
	require.NotNil(t, record)
	assert.Equal(t, 1, record.ConsecutiveFailures)
}

// TestRenewerResolvesAbsoluteWebrootInsideHome pins the webroot for an
// absolute document root under the home: it must be that directory, not
// the home joined with the absolute path a second time.
func TestRenewerResolvesAbsoluteWebrootInsideHome(t *testing.T) {
	const domain = "abs.example.com"
	homeBase := t.TempDir()
	docRoot := filepath.Join(homeBase, "alice", "public_html")
	f := seedExpiringHTTP01Bundle(t, domain, docRoot)
	freshCert, freshKey := makeTestCert(t, time.Now().Add(90*24*time.Hour), domain)
	issuer := &countingIssuer{certPEM: freshCert, keyPEM: freshKey}
	var webroots []map[string]solver.Webroot
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:      issuer,
		BundleStore: f.bundles,
		StateStore:  f.store,
		CertDir:     f.certDir,
		HomeBase:    homeBase,
		Window:      30 * 24 * time.Hour,
		SolverFor: func(_, _ string, roots map[string]solver.Webroot) challenge.Provider {
			webroots = append(webroots, roots)
			return nil
		},
	})

	renewed, err := renewer.CheckAndRenew(context.Background())

	require.NoError(t, err)
	assert.Equal(t, 1, renewed)
	assert.Equal(t, 1, issuer.calls)
	require.Len(t, webroots, 1)
	assert.Equal(t, map[string]solver.Webroot{
		domain: {Base: filepath.Join(homeBase, "alice"), Dir: docRoot},
	}, webroots[0], "the webroot is the absolute root itself, anchored at the tenant home")
}

func TestRenewerDNS01DoesNotRequireWebroot(t *testing.T) {
	for _, root := range []string{"/srv/legacy-site", "../legacy-site", "public html"} {
		t.Run(root, func(t *testing.T) {
			const domain = "dns.example.com"
			f := seedExpiringHTTP01Bundle(t, domain, root)
			bundle, err := f.bundles.Get("b-webroot")
			require.NoError(t, err)
			bundle.ChallengeType = "dns-01"
			bundle.DNSProvider = "knot"
			require.NoError(t, f.bundles.Put(bundle))
			freshCert, freshKey := makeTestCert(t, time.Now().Add(90*24*time.Hour), domain)
			issuer := &countingIssuer{certPEM: freshCert, keyPEM: freshKey}
			renewer := acme.NewRenewer(acme.RenewerConfig{
				Issuer: issuer, BundleStore: f.bundles, StateStore: f.store,
				CertDir: f.certDir, HomeBase: t.TempDir(),
				SolverFor: func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider {
					assert.Equal(t, "dns-01", ct)
					assert.Equal(t, "knot", dp)
					assert.Empty(t, roots, "DNS-01 must not receive unused filesystem paths")
					return nil
				},
			})

			renewed, err := renewer.CheckAndRenew(context.Background())

			require.NoError(t, err)
			assert.Equal(t, 1, renewed)
			assert.Equal(t, 1, issuer.calls)
			cert, err := os.ReadFile(filepath.Join(f.certDir, domain, "cert.pem"))
			require.NoError(t, err)
			assert.Equal(t, freshCert, cert)
			bundle, err = f.bundles.Get("b-webroot")
			require.NoError(t, err)
			assert.Zero(t, bundle.ConsecutiveFailures)
		})
	}
}

func TestRenewalStaticAliases(t *testing.T) {
	const domain = "example.com"
	f := seedExpiringHTTP01Bundle(t, domain, "sites/example.com/current")
	bundle, err := f.bundles.Get("b-webroot")
	require.NoError(t, err)
	bundle.StaticAliases = []string{"www.example.com", "other.com"}
	bundle.ChallengeType = "dns-01"
	require.NoError(t, f.bundles.Put(bundle))
	cert, key := makeTestCert(t, time.Now().Add(90*24*time.Hour), domain, "www.example.com", "other.com")
	issuer := &countingIssuer{certPEM: cert, keyPEM: key}
	renewer := acme.NewRenewer(acme.RenewerConfig{Issuer: issuer, BundleStore: f.bundles, StateStore: f.store, CertDir: f.certDir, HomeBase: t.TempDir(), SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil }})
	for _, aliases := range [][]string{{"other.com"}, {"other.com", "www.example.com"}} {
		state, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t-webroot", Username: "alice", Domains: []*agentv1.Domain{{Name: domain, SslEnabled: true, StaticSite: &agentv1.StaticSite{Site: domain}, Aliases: aliases}}}}})
		require.NoError(t, err)
		require.NoError(t, f.store.Set("desired_state", "current", state))
		n, err := renewer.CheckAndRenew(t.Context())
		require.NoError(t, err)
		if len(aliases) == 1 {
			assert.Zero(t, n)
			assert.Zero(t, issuer.calls, "a removed alias must not be renewed")
		} else {
			assert.Equal(t, 1, n)
			assert.ElementsMatch(t, []string{domain, "other.com", "www.example.com"}, issuer.names)
			assert.NoDirExists(t, filepath.Join(f.certDir, "other.com"))
		}
	}
}

func TestRenewalAliasesOfEverySite(t *testing.T) {
	const domain = "example.com"
	f := seedExpiringHTTP01Bundle(t, domain, "public_html")
	bundle, err := f.bundles.Get("b-webroot")
	require.NoError(t, err)
	bundle.StaticAliases = []string{"www.example.com", "other.com"}
	bundle.ChallengeType = "dns-01"
	require.NoError(t, f.bundles.Put(bundle))
	cert, key := makeTestCert(t, time.Now().Add(90*24*time.Hour), domain, "www.example.com", "other.com")
	issuer := &countingIssuer{certPEM: cert, keyPEM: key}
	renewer := acme.NewRenewer(acme.RenewerConfig{Issuer: issuer, BundleStore: f.bundles, StateStore: f.store, CertDir: f.certDir, HomeBase: t.TempDir(), SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil }})
	for _, aliases := range [][]string{{"other.com"}, {"other.com", "www.example.com"}} {
		state, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t-webroot", Username: "alice", Domains: []*agentv1.Domain{{Name: domain, SslEnabled: true, Aliases: aliases}}}}})
		require.NoError(t, err)
		require.NoError(t, f.store.Set("desired_state", "current", state))
		n, err := renewer.CheckAndRenew(t.Context())
		require.NoError(t, err)
		if len(aliases) == 1 {
			assert.Zero(t, n)
			assert.Zero(t, issuer.calls, "a removed alias must not be renewed")
		} else {
			assert.Equal(t, 1, n)
			assert.ElementsMatch(t, []string{domain, "other.com", "www.example.com"}, issuer.names)
			assert.NoDirExists(t, filepath.Join(f.certDir, "other.com"))
		}
	}
}
