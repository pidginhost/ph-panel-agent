package acme_test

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
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func makeTestCert(t *testing.T, notAfter time.Time, domains ...string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domains[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     domains,
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestRenewerRenewsExpiringCerts(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	certDir := t.TempDir()

	// Create an expiring cert on disk
	expiresIn := 10 * 24 * time.Hour // 10 days -- inside 30-day window
	certPEM, keyPEM := makeTestCert(t, time.Now().Add(expiresIn), "example.com")
	domainDir := filepath.Join(certDir, "example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0640))

	// Store bundle metadata
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:      "b1",
		TenantID:      "t-1",
		Domains:       []string{"example.com"},
		ChallengeType: "http-01",
		ExpiresAt:     time.Now().Add(expiresIn),
	}))

	// Store desired state with this tenant
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t-1",
			Username: "alice",
			Status:   "active",
			Domains:  []*agentv1.Domain{{Name: "example.com", SslEnabled: true, DocumentRoot: "public_html"}},
		}},
	}
	data, _ := proto.Marshal(desired)
	require.NoError(t, store.Set("desired_state", "current", data))

	// Fresh cert from mock issuer
	freshCert, freshKey := makeTestCert(t, time.Now().Add(90*24*time.Hour), "example.com")
	issuer := &acme.MockIssuer{CertPEM: freshCert, KeyPEM: freshKey}

	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:      issuer,
		BundleStore: bs,
		StateStore:  store,
		CertDir:     certDir,
		HomeBase:    t.TempDir(),
		Window:      30 * 24 * time.Hour,
		SolverFor:   func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
	})

	renewed, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, renewed)

	// Verify metadata updated
	rec, _ := bs.Get("b1")
	require.NotNil(t, rec)
	assert.Equal(t, 0, rec.ConsecutiveFailures)
	assert.True(t, rec.ExpiresAt.After(time.Now().Add(80*24*time.Hour)))

	// Check alerts
	alerts := renewer.DrainAlerts()
	require.Len(t, alerts, 1)
	assert.Equal(t, "info", alerts[0].Severity)

	// Both public paths must retain the shared publication link.
	for _, name := range []string{"cert.pem", "key.pem"} {
		target, err := os.Readlink(filepath.Join(domainDir, name))
		require.NoError(t, err, "%s must resolve through the live pair", name)
		assert.Equal(t, filepath.Join("live", name), target)
	}
	gotCert, err := os.ReadFile(filepath.Join(domainDir, "cert.pem"))
	require.NoError(t, err)
	assert.Equal(t, freshCert, gotCert)
	gotKey, err := os.ReadFile(filepath.Join(domainDir, "key.pem"))
	require.NoError(t, err)
	assert.Equal(t, freshKey, gotKey)
}

// Renewal writes HTTP-01 tokens as root into tenant document roots, so the
// solver must be anchored at the tenant home rather than at any path the
// tenant can replace.
func TestRenewerAnchorsHTTP01WebrootsAtTenantHome(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	certDir := t.TempDir()
	expiresIn := 10 * 24 * time.Hour
	certPEM, keyPEM := makeTestCert(t, time.Now().Add(expiresIn), "example.com")
	domainDir := filepath.Join(certDir, "example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0o640))
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID: "b1", TenantID: "t-1", Domains: []string{"example.com"},
		ChallengeType: "http-01", ExpiresAt: time.Now().Add(expiresIn),
	}))
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-1", Username: "alice", Status: "active",
		Domains: []*agentv1.Domain{{Name: "example.com", SslEnabled: true}},
	}}}
	data, err := proto.Marshal(desired)
	require.NoError(t, err)
	require.NoError(t, store.Set("desired_state", "current", data))
	freshCert, freshKey := makeTestCert(t, time.Now().Add(90*24*time.Hour), "example.com")

	homeBase := t.TempDir()
	var got map[string]solver.Webroot
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:      &acme.MockIssuer{CertPEM: freshCert, KeyPEM: freshKey},
		BundleStore: bs,
		StateStore:  store,
		CertDir:     certDir,
		HomeBase:    homeBase,
		Window:      30 * 24 * time.Hour,
		SolverFor: func(_, _ string, roots map[string]solver.Webroot) challenge.Provider {
			got = roots
			return nil
		},
	})

	renewed, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, renewed)
	home := filepath.Join(homeBase, "alice")
	assert.Equal(t, map[string]solver.Webroot{
		"example.com": {Base: home, Dir: filepath.Join(home, "public_html")},
	}, got)
}

func TestRenewerSerializesNginxReloadWithConfigMutations(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	certDir := t.TempDir()
	expiresIn := 10 * 24 * time.Hour
	certPEM, keyPEM := makeTestCert(t, time.Now().Add(expiresIn), "example.com")
	domainDir := filepath.Join(certDir, "example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0640))
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID: "b1", TenantID: "t-1", Domains: []string{"example.com"},
		ChallengeType: "http-01", ExpiresAt: time.Now().Add(expiresIn),
	}))
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-1", Username: "alice", Status: "active",
		Domains: []*agentv1.Domain{{
			Name: "example.com", SslEnabled: true, DocumentRoot: "public_html",
		}},
	}}}
	data, err := proto.Marshal(desired)
	require.NoError(t, err)
	require.NoError(t, store.Set("desired_state", "current", data))
	freshCert, freshKey := makeTestCert(t, time.Now().Add(90*24*time.Hour), "example.com")
	reloadEntered := make(chan struct{})
	exec := platform.NewMockExecutor()
	exec.Register("nginx", platform.CmdResult{}, nil)
	exec.RegisterFunc("systemctl", func(_ []string) (platform.CmdResult, error) {
		close(reloadEntered)
		return platform.CmdResult{}, nil
	})
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:      &acme.MockIssuer{CertPEM: freshCert, KeyPEM: freshKey},
		BundleStore: bs,
		StateStore:  store,
		CertDir:     certDir,
		HomeBase:    t.TempDir(),
		Window:      30 * 24 * time.Hour,
		SolverFor:   func(_, _ string, _ map[string]solver.Webroot) challenge.Provider { return nil },
		Platform:    platform.NewDebianProvider("debian", "13", exec),
	})

	unlock := nginx.LockConfigMutation()
	done := make(chan error, 1)
	go func() {
		_, err := renewer.CheckAndRenew(context.Background())
		done <- err
	}()
	interleaved := false
	select {
	case <-reloadEntered:
		interleaved = true
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	assert.False(t, interleaved, "certificate renewal must not reload nginx during a vhost/rules mutation")
	// Only a hang guard: a loaded -race CI runner can take over a second here.
	select {
	case <-reloadEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("renewal did not reload nginx after the configuration mutation completed")
	}
	require.NoError(t, <-done)
}

func TestRenewerSkipsFreshCerts(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)

	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:  "b1",
		TenantID:  "t-1",
		Domains:   []string{"fresh.com"},
		ExpiresAt: time.Now().Add(60 * 24 * time.Hour), // 60 days -- outside window
	}))

	// Need desired state so tenant lookup succeeds
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t-1",
			Username: "alice",
			Domains:  []*agentv1.Domain{{Name: "fresh.com", SslEnabled: true}},
		}},
	}
	data, _ := proto.Marshal(desired)
	require.NoError(t, store.Set("desired_state", "current", data))

	renewer := acme.NewRenewer(acme.RenewerConfig{
		BundleStore: bs,
		StateStore:  store,
		Window:      30 * 24 * time.Hour,
		SolverFor:   func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
	})

	renewed, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, renewed)
}

func TestRenewerDeletesStaleBundles(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)

	// Bundle for a tenant that no longer exists in desired state
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:  "stale",
		TenantID:  "gone-tenant",
		Domains:   []string{"gone.com"},
		ExpiresAt: time.Now().Add(10 * 24 * time.Hour),
	}))

	// Empty desired state
	data, _ := proto.Marshal(&agentv1.DesiredState{})
	require.NoError(t, store.Set("desired_state", "current", data))

	renewer := acme.NewRenewer(acme.RenewerConfig{
		BundleStore: bs,
		StateStore:  store,
		Window:      30 * 24 * time.Hour,
		SolverFor:   func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
	})

	_, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err)

	rec, _ := bs.Get("stale")
	assert.Nil(t, rec, "stale bundle should be deleted")
}

// Issue 1: Test that renewer skips bundles whose shape no longer matches desired state
func TestRenewerSkipsBundleWithChangedShape(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)

	// Bundle covers example.com and www.example.com
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:      "b-shape",
		TenantID:      "t-1",
		Domains:       []string{"example.com", "www.example.com"},
		ChallengeType: "http-01",
		ExpiresAt:     time.Now().Add(10 * 24 * time.Hour), // inside renewal window
	}))

	// But desired state only has example.com with SSL (www was removed)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t-1",
			Username: "alice",
			Domains: []*agentv1.Domain{
				{Name: "example.com", SslEnabled: true},
				// www.example.com is gone from desired state
			},
		}},
	}
	data, _ := proto.Marshal(desired)
	require.NoError(t, store.Set("desired_state", "current", data))

	issuer := &acme.MockIssuer{} // should not be called
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:      issuer,
		BundleStore: bs,
		StateStore:  store,
		CertDir:     t.TempDir(),
		HomeBase:    t.TempDir(),
		Window:      30 * 24 * time.Hour,
		SolverFor:   func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
	})

	renewed, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, renewed, "should skip bundle with changed shape")
}

// Issue 4: Test that cert mutex is used when provided
func TestRenewerUsesCertMu(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	certDir := t.TempDir()

	expiresIn := 10 * 24 * time.Hour
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:      "b-mu",
		TenantID:      "t-1",
		Domains:       []string{"mu.com"},
		ChallengeType: "http-01",
		ExpiresAt:     time.Now().Add(expiresIn),
	}))

	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "t-1",
			Username: "alice",
			Domains:  []*agentv1.Domain{{Name: "mu.com", SslEnabled: true}},
		}},
	}
	data, _ := proto.Marshal(desired)
	require.NoError(t, store.Set("desired_state", "current", data))

	freshCert, freshKey := makeTestCert(t, time.Now().Add(90*24*time.Hour), "mu.com")

	certMu := &sync.Mutex{}
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:      &acme.MockIssuer{CertPEM: freshCert, KeyPEM: freshKey},
		BundleStore: bs,
		StateStore:  store,
		CertDir:     certDir,
		HomeBase:    t.TempDir(),
		Window:      30 * 24 * time.Hour,
		CertMu:      certMu,
		SolverFor:   func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
	})

	renewed, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, renewed)

	// Verify cert was written
	assert.FileExists(t, filepath.Join(certDir, "mu.com", "cert.pem"))
}

// Issue 5: Test that ManagesOwnTLS skips renewal
func TestRenewerSkipsWhenManagesOwnTLS(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)

	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:  "b-skip",
		TenantID:  "t-1",
		Domains:   []string{"skip.com"},
		ExpiresAt: time.Now().Add(5 * 24 * time.Hour), // inside window
	}))

	renewer := acme.NewRenewer(acme.RenewerConfig{
		BundleStore:   bs,
		StateStore:    store,
		Window:        30 * 24 * time.Hour,
		ManagesOwnTLS: true, // this should cause skip
		SolverFor:     func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
	})

	renewed, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 0, renewed, "should skip when ManagesOwnTLS is true")
}

// captureEmitter records events pushed by the Renewer so tests can
// assert on the event type, severity and metadata. Safe for
// concurrent use by the renewer goroutine plus the test goroutine.
type captureEmitter struct {
	mu     sync.Mutex
	events []control.Event
}

func (c *captureEmitter) Emit(e control.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func (c *captureEmitter) snapshot() []control.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]control.Event, len(c.events))
	copy(out, c.events)
	return out
}

func TestRenewerEmitsCertRenewedEvent(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	certDir := t.TempDir()

	// Seed an expiring cert + bundle metadata. Window covers the
	// cert's expiry so the renewer will act on it.
	expiresIn := 10 * 24 * time.Hour
	certPEM, keyPEM := makeTestCert(t, time.Now().Add(expiresIn), "events.example.com")
	domainDir := filepath.Join(certDir, "events.example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0640))

	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:      "b-evt",
		TenantID:      "t-evt",
		Domains:       []string{"events.example.com"},
		IssuedAt:      time.Now().Add(-80 * 24 * time.Hour),
		ExpiresAt:     time.Now().Add(expiresIn),
		ChallengeType: "http-01",
	}))

	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-evt",
		Domains: []*agentv1.Domain{
			{Name: "events.example.com", DocumentRoot: "public_html", SslEnabled: true, Ssl: &agentv1.SSLConfig{Acme: true}},
		},
	}}}
	desiredBytes, _ := proto.Marshal(desired)
	require.NoError(t, store.Set("desired_state", "current", desiredBytes))

	freshCert, freshKey := makeTestCert(t, time.Now().Add(90*24*time.Hour), "events.example.com")
	issuer := &acme.MockIssuer{CertPEM: freshCert, KeyPEM: freshKey}

	emitter := &captureEmitter{}
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:       issuer,
		BundleStore:  bs,
		StateStore:   store,
		CertDir:      certDir,
		HomeBase:     t.TempDir(),
		Window:       30 * 24 * time.Hour,
		SolverFor:    func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
		EventEmitter: emitter,
	})

	renewed, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, renewed)

	events := emitter.snapshot()
	require.Len(t, events, 1, "exactly one renewal event expected")
	assert.Equal(t, "cert_renewed", events[0].Type)
	assert.Equal(t, "info", events[0].Severity)
	assert.NotEmpty(t, events[0].Message)
	assert.Equal(t, "b-evt", events[0].Metadata["bundle_id"])
}

// failingIssuer returns a deterministic error for every Issue call so
// the renewer's failure path runs.
type failingIssuer struct {
	err error
}

func (f *failingIssuer) Issue(_ context.Context, _ []string, _ string, _ challenge.Provider) ([]byte, []byte, error) {
	return nil, nil, f.err
}

func TestRenewerEmitsCertRenewalFailedEvent(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	certDir := t.TempDir()

	expiresIn := 10 * 24 * time.Hour
	certPEM, keyPEM := makeTestCert(t, time.Now().Add(expiresIn), "fail.example.com")
	domainDir := filepath.Join(certDir, "fail.example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0640))

	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:      "b-fail",
		TenantID:      "t-fail",
		Domains:       []string{"fail.example.com"},
		IssuedAt:      time.Now().Add(-80 * 24 * time.Hour),
		ExpiresAt:     time.Now().Add(expiresIn),
		ChallengeType: "http-01",
	}))

	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-fail",
		Domains: []*agentv1.Domain{
			{Name: "fail.example.com", DocumentRoot: "public_html", SslEnabled: true, Ssl: &agentv1.SSLConfig{Acme: true}},
		},
	}}}
	desiredBytes, _ := proto.Marshal(desired)
	require.NoError(t, store.Set("desired_state", "current", desiredBytes))

	emitter := &captureEmitter{}
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:       &failingIssuer{err: assert.AnError},
		BundleStore:  bs,
		StateStore:   store,
		CertDir:      certDir,
		HomeBase:     t.TempDir(),
		Window:       30 * 24 * time.Hour,
		SolverFor:    func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
		EventEmitter: emitter,
	})

	renewed, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err, "CheckAndRenew must not surface per-bundle errors")
	assert.Equal(t, 0, renewed)

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "cert_renewal_failed", events[0].Type)
	// Severity depends on consecutive failures; for a fresh bundle it
	// is "warn" (maps from "warning"). Accept either of the two valid
	// outcomes to keep the assertion robust to policy changes.
	assert.Contains(t, []string{"warn", "error"}, events[0].Severity)
	assert.Equal(t, "b-fail", events[0].Metadata["bundle_id"])
}

func TestRenewerNilEmitterIsNoOp(t *testing.T) {
	// Sanity check: a renewer with no emitter must still work.
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	certDir := t.TempDir()

	certPEM, keyPEM := makeTestCert(t, time.Now().Add(10*24*time.Hour), "noop.example.com")
	domainDir := filepath.Join(certDir, "noop.example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), certPEM, 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), keyPEM, 0640))
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID: "b-noop", TenantID: "t-noop",
		Domains: []string{"noop.example.com"}, IssuedAt: time.Now().Add(-80 * 24 * time.Hour),
		ExpiresAt: time.Now().Add(10 * 24 * time.Hour), ChallengeType: "http-01",
	}))
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-noop",
		Domains: []*agentv1.Domain{
			{Name: "noop.example.com", DocumentRoot: "public_html", SslEnabled: true, Ssl: &agentv1.SSLConfig{Acme: true}},
		},
	}}}
	desiredBytes, _ := proto.Marshal(desired)
	require.NoError(t, store.Set("desired_state", "current", desiredBytes))

	freshCert, freshKey := makeTestCert(t, time.Now().Add(90*24*time.Hour), "noop.example.com")
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:      &acme.MockIssuer{CertPEM: freshCert, KeyPEM: freshKey},
		BundleStore: bs,
		StateStore:  store,
		CertDir:     certDir,
		HomeBase:    t.TempDir(),
		Window:      30 * 24 * time.Hour,
		SolverFor:   func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
		// EventEmitter intentionally nil.
	})

	_, err := renewer.CheckAndRenew(context.Background())
	require.NoError(t, err, "renewer must operate normally without an emitter")
}

// cancellingIssuer stands for an issuance the agent's shutdown cut short.
type cancellingIssuer struct{ cancel context.CancelFunc }

func (c *cancellingIssuer) Issue(ctx context.Context, _ []string, _ string, _ challenge.Provider) ([]byte, []byte, error) {
	c.cancel()
	return nil, nil, ctx.Err()
}

// A renewal stopped by shutdown is not the CA's answer: no failure is
// counted and no alert is raised.
func TestRenewerShutdownIsNotARenewalFailure(t *testing.T) {
	store := openTestStore(t)
	bs := acme.NewBundleStore(store)
	expiresIn := 10 * 24 * time.Hour
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID:      "b-stop",
		TenantID:      "t-stop",
		Domains:       []string{"stop.example.com"},
		ChallengeType: "dns-01",
		DNSProvider:   "knot",
		ExpiresAt:     time.Now().Add(expiresIn),
	}))
	desired := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id:      "t-stop",
		Domains: []*agentv1.Domain{{Name: "stop.example.com", SslEnabled: true}},
	}}}
	data, _ := proto.Marshal(desired)
	require.NoError(t, store.Set("desired_state", "current", data))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	emitter := &captureEmitter{}
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer:       &cancellingIssuer{cancel: cancel},
		BundleStore:  bs,
		StateStore:   store,
		CertDir:      t.TempDir(),
		HomeBase:     t.TempDir(),
		Window:       30 * 24 * time.Hour,
		SolverFor:    func(ct, dp string, roots map[string]solver.Webroot) challenge.Provider { return nil },
		EventEmitter: emitter,
	})

	renewed, _ := renewer.CheckAndRenew(ctx)
	assert.Zero(t, renewed)
	assert.Empty(t, emitter.snapshot(), "no cert_renewal_failed event")
	assert.Empty(t, renewer.DrainAlerts())
	rec, err := bs.Get("b-stop")
	require.NoError(t, err)
	assert.Zero(t, rec.ConsecutiveFailures)
}
