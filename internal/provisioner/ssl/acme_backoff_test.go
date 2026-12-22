package ssl_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/ssl"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type eventLog struct {
	mu     sync.Mutex
	events []control.Event
}

func (l *eventLog) Emit(e control.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *eventLog) ofType(kind string) []control.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []control.Event
	for _, e := range l.events {
		if e.Type == kind {
			out = append(out, e)
		}
	}
	return out
}

// backoffFixture is an ACME helper whose CA refuses bad.example.com until
// working is set, with a clock the test moves.
type backoffFixture struct {
	helper        *ssl.ACMEHelper
	cfg           ssl.ACMEHelperConfig
	store         *state.Store
	dbPath        string
	bundles       *acme.BundleStore
	events        *eventLog
	now           time.Time
	working       bool
	calls         [][]string
	challengeType string
	dnsProvider   string
}

func newBackoffFixture(t *testing.T) *backoffFixture {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := state.Open(dbPath)
	require.NoError(t, err)
	f := &backoffFixture{store: store, dbPath: dbPath, bundles: acme.NewBundleStore(store), events: &eventLog{}, now: time.Now().UTC(), challengeType: "http-01"}
	t.Cleanup(func() { require.NoError(t, f.store.Close()) })
	f.cfg = ssl.ACMEHelperConfig{
		Issuer: issuerFunc(func(_ context.Context, domains []string, _ string) ([]byte, []byte, error) {
			f.calls = append(f.calls, domains)
			for _, d := range domains {
				if d == "bad.example.com" && !f.working {
					return nil, nil, errors.New("urn:ietf:params:acme:error:dns: NXDOMAIN looking up A for bad.example.com")
				}
			}
			cert, key := testCertPEM(t, domains...)
			return cert, key, nil
		}),
		DomlogsDir:   preparedDomlogsDir(t, "alice"),
		BundleStore:  f.bundles,
		CertDir:      t.TempDir(),
		ConfigDir:    t.TempDir(),
		SocketDir:    t.TempDir(),
		EventEmitter: f.events,
		Now:          func() time.Time { return f.now },
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider {
			return nil
		},
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return f.challengeType, f.dnsProvider
		},
	}
	f.helper = ssl.NewACMEHelper(f.cfg)
	return f
}

func (f *backoffFixture) reopen(t *testing.T) {
	t.Helper()
	require.NoError(t, f.store.Close())
	store, err := state.Open(f.dbPath)
	require.NoError(t, err)
	f.store = store
	f.bundles = acme.NewBundleStore(store)
	f.cfg.BundleStore = f.bundles
	f.helper = ssl.NewACMEHelper(f.cfg)
}

func (f *backoffFixture) tenant(t *testing.T, names ...string) *provisioner.TenantInfo {
	tenant := &provisioner.TenantInfo{ID: "t-1", Username: "alice", HomeDir: t.TempDir()}
	for _, name := range names {
		tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{Name: name, SSLEnabled: true, DocumentRoot: "public_html"})
	}
	return tenant
}

// calledFor counts CA requests that included domain.
func (f *backoffFixture) calledFor(domain string) int {
	n := 0
	for _, call := range f.calls {
		for _, d := range call {
			if d == domain {
				n++
				break
			}
		}
	}
	return n
}

// A domain whose DNS does not point at the node fails validation every
// time. Retrying it on every push and reconcile pass kept the hostname at
// the CA's failed-validation limit and made every push wait for the CA.
func TestACMEHelperBacksOffFailedIssuance(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "good.example.com", "bad.example.com")

	_, err := f.helper.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "bad.example.com")
	first := f.calledFor("bad.example.com")
	require.Positive(t, first)

	// Still cooling down: the failure is reported, the CA is not asked.
	f.now = f.now.Add(14 * time.Minute)
	_, err = f.helper.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "bad.example.com")
	assert.ErrorContains(t, err, "NXDOMAIN", "the last CA error stays visible")
	assert.Equal(t, first, f.calledFor("bad.example.com"))

	// Due again: retried on its own, never back in a SAN request.
	f.now = f.now.Add(2 * time.Minute)
	_, err = f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Equal(t, first+1, f.calledFor("bad.example.com"))
	assert.Equal(t, []string{"bad.example.com"}, f.calls[len(f.calls)-1])
}

func TestACMEHelperIssuanceBackoffSchedule(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "bad.example.com")
	for i, wait := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, time.Hour} {
		_, err := f.helper.Provision(context.Background(), tenant)
		require.Error(t, err)
		calls := f.calledFor("bad.example.com")
		f.now = f.now.Add(wait - time.Second)
		_, err = f.helper.Provision(context.Background(), tenant)
		require.Error(t, err)
		require.Equal(t, calls, f.calledFor("bad.example.com"), "attempt %d retried before %s", i+1, wait)
		f.now = f.now.Add(time.Second)
	}
}

// The panel raises its renewal alert from cert_renewal_failed and clears it
// on cert_renewed for the same bundle, so an initial issuance that keeps
// failing reaches the operator without anyone reading agent logs.
func TestACMEHelperReportsIssuanceFailureUntilIssued(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "bad.example.com")
	bundleID := acme.BundleID("t-1", "http-01", "", []string{"bad.example.com"})

	_, err := f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)
	failed := f.events.ofType("cert_renewal_failed")
	require.Len(t, failed, 1)
	assert.Equal(t, bundleID, failed[0].Metadata["bundle_id"])
	assert.Equal(t, "[bad.example.com]", failed[0].Metadata["domains"])
	assert.Equal(t, "1", failed[0].Metadata["consecutive_failures"])
	assert.Equal(t, "issue", failed[0].Metadata["phase"])

	// A pass inside the cooldown asks no CA and reports nothing new.
	_, err = f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)
	require.Len(t, f.events.ofType("cert_renewal_failed"), 1)

	f.now = f.now.Add(15 * time.Minute)
	f.working = true
	_, err = f.helper.Provision(context.Background(), tenant)
	require.NoError(t, err)
	issued := f.events.ofType("cert_renewed")
	require.Len(t, issued, 1)
	assert.Equal(t, bundleID, issued[0].Metadata["bundle_id"])

	// Success clears the record: a later failure starts the schedule again.
	failure, err := f.bundles.GetIssueFailure("t-1", "bad.example.com")
	require.NoError(t, err)
	assert.Nil(t, failure)
}

// A domain that leaves the tenant, or stops using ACME, drops its retry
// state, so a re-add is attempted at once.
func TestACMEHelperForgetsBackoffOfDomainsItNoLongerManages(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*provisioner.TenantInfo)
	}{
		{"removed", func(t *provisioner.TenantInfo) { t.Domains = t.Domains[:1] }},
		{"ssl disabled", func(t *provisioner.TenantInfo) { t.Domains[1].SSLEnabled = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBackoffFixture(t)
			tenant := f.tenant(t, "good.example.com", "bad.example.com")
			_, err := f.helper.Provision(context.Background(), tenant)
			require.Error(t, err)

			tc.change(tenant)
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			failure, err := f.bundles.GetIssueFailure("t-1", "bad.example.com")
			require.NoError(t, err)
			assert.Nil(t, failure)
		})
	}
}

func TestDeprovisionForgetsIssuanceBackoff(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "bad.example.com")
	_, err := f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)

	p := ssl.NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil)
	p.SetBundleStore(f.bundles)
	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	failure, err := f.bundles.GetIssueFailure("t-1", "bad.example.com")
	require.NoError(t, err)
	assert.Nil(t, failure)
}

func TestACMEHelperFailureEventsKeepTheirAgeAcrossRetries(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "bad.example.com")
	started := f.now
	for _, wait := range []time.Duration{0, 15 * time.Minute, 30 * time.Minute, time.Hour} {
		f.now = f.now.Add(wait)
		_, err := f.helper.Provision(context.Background(), tenant)
		require.Error(t, err)
		f.reopen(t)
	}
	failed := f.events.ofType("cert_renewal_failed")
	require.Len(t, failed, 4)
	for _, event := range failed {
		assert.Equal(t, started, event.OccurredAt, "retries must not reset the panel's one-hour alert threshold")
	}
	assert.Equal(t, "4", failed[3].Metadata["consecutive_failures"])
	assert.False(t, failed[3].OccurredAt.After(f.now.Add(-time.Hour)))
}

func TestACMEHelperRetainsRetryAfterInstallFailure(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "good.example.com", "bad.example.com")
	_, err := f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)
	failed := f.events.ofType("cert_renewal_failed")
	require.Len(t, failed, 1)

	blocked := filepath.Join(f.cfg.CertDir, "bad.example.com")
	require.NoError(t, os.WriteFile(blocked, []byte("blocked"), 0600))
	f.now = f.now.Add(15 * time.Minute)
	f.working = true
	_, err = f.helper.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "install cert")
	previous, err := f.bundles.GetIssueFailure(tenant.ID, "bad.example.com")
	require.NoError(t, err)
	require.NotNil(t, previous, "an uninstalled cert must not lose the individual retry and alert identity")
	require.NoError(t, os.Remove(blocked))
	f.reopen(t)

	_, err = f.helper.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"bad.example.com"}, f.calls[len(f.calls)-1])
	issued := f.events.ofType("cert_renewed")
	assert.Equal(t, failed[0].Metadata["bundle_id"], issued[len(issued)-1].Metadata["bundle_id"])
}

func TestACMEHelperResolvesFailureAfterChallengeChange(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "bad.example.com")
	_, err := f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)
	failed := f.events.ofType("cert_renewal_failed")
	require.Len(t, failed, 1)

	f.challengeType, f.dnsProvider = "dns-01", "knot"
	f.now = f.now.Add(15 * time.Minute)
	_, err = f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)
	failed = f.events.ofType("cert_renewal_failed")
	require.Len(t, failed, 2)
	assert.Equal(t, failed[0].Metadata["bundle_id"], failed[1].Metadata["bundle_id"], "one failure episode must keep one alert")
	f.reopen(t)
	f.now = f.now.Add(30 * time.Minute)
	f.working = true
	_, err = f.helper.Provision(context.Background(), tenant)
	require.NoError(t, err)
	var resolved []string
	for _, event := range f.events.ofType("cert_renewed") {
		resolved = append(resolved, event.Metadata["bundle_id"])
		assert.True(t, event.OccurredAt.After(failed[0].OccurredAt))
	}
	assert.Contains(t, resolved, failed[0].Metadata["bundle_id"])
}

func TestACMEHelperRetryReadFailurePreservesBundles(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "bad.example.com")
	id := acme.BundleID(tenant.ID, "http-01", "", []string{"bad.example.com"})
	rec := &acme.BundleRecord{BundleID: id, TenantID: tenant.ID, Domains: []string{"bad.example.com"}, ExpiresAt: time.Now().Add(-time.Hour)}
	require.NoError(t, f.bundles.Put(rec))
	require.NoError(t, f.store.Set("acme_issue_failures", tenant.ID+"|bad.example.com", []byte("invalid json")))
	_, err := f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Empty(t, f.calls)
	retained, err := f.bundles.Get(id)
	require.NoError(t, err)
	require.NotNil(t, retained, "unknown retry state must not delete renewal metadata")
}

func TestACMEHelperFinishesPersistedIssuanceWithoutAnotherOrder(t *testing.T) {
	for _, names := range [][]string{{"bad.example.com"}, {"good.example.com", "bad.example.com"}} {
		t.Run(names[0], func(t *testing.T) {
			f := newBackoffFixture(t)
			tenant := f.tenant(t, names...)
			_, err := f.helper.Provision(context.Background(), tenant)
			require.Error(t, err)
			previous, err := f.bundles.GetIssueFailure(tenant.ID, "bad.example.com")
			require.NoError(t, err)
			require.NotNil(t, previous)
			f.now = f.now.Add(15 * time.Minute)
			f.working = true
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			// Simulate interruption after cert and metadata persistence but
			// before the failure record was deleted.
			require.NoError(t, f.bundles.PutIssueFailure(previous))
			calls, events := len(f.calls), len(f.events.ofType("cert_renewed"))
			f.reopen(t)
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Len(t, f.calls, calls)
			assert.Len(t, f.events.ofType("cert_renewed"), events+1)
			failure, err := f.bundles.GetIssueFailure(tenant.ID, "bad.example.com")
			require.NoError(t, err)
			assert.Nil(t, failure)
		})
	}
}

func TestACMEHelperReaddedDomainResolvesIndividualAlert(t *testing.T) {
	for _, tc := range []struct {
		name    string
		removed bool
	}{{name: "reenabled"}, {name: "readded", removed: true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBackoffFixture(t)
			tenant := f.tenant(t, "good.example.com", "bad.example.com")
			_, err := f.helper.Provision(context.Background(), tenant)
			require.Error(t, err)
			failed := f.events.ofType("cert_renewal_failed")
			require.Len(t, failed, 1)
			domain := tenant.Domains[1]
			if tc.removed {
				tenant.Domains = tenant.Domains[:1]
			} else {
				tenant.Domains[1].SSLEnabled = false
			}
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			if tc.removed {
				tenant.Domains = append(tenant.Domains, domain)
			} else {
				tenant.Domains[1] = domain
			}
			f.working = true
			f.now = f.now.Add(time.Minute)
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err, "re-added domains issue without the old cooldown")
			var resolved []string
			for _, event := range f.events.ofType("cert_renewed") {
				resolved = append(resolved, event.Metadata["bundle_id"])
			}
			assert.Contains(t, resolved, failed[0].Metadata["bundle_id"])
		})
	}
}

func TestNoFallbackOnRateLimit(t *testing.T) {
	for _, at := range []int{1, 2} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			f := newBackoffFixture(t)
			calls := 0
			f.cfg.Issuer = issuerFunc(func(_ context.Context, _ []string, _ string) ([]byte, []byte, error) {
				calls++
				if calls < at {
					return nil, nil, assert.AnError
				}
				return nil, nil, fmt.Errorf("order refused: %w", &legoacme.ProblemDetails{HTTPStatus: 429, Type: legoacme.RateLimitedErrorType})
			})
			tenant := f.tenant(t, "one.example.com", "two.example.com", "three.example.com")
			_, err := ssl.NewACMEHelper(f.cfg).Provision(t.Context(), tenant)
			require.Error(t, err)
			assert.Equal(t, at, calls)
			failure, err := f.bundles.GetIssueFailure(tenant.ID, tenant.Domains[0].Name)
			require.NoError(t, err)
			assert.Nil(t, failure)
		})
	}
}
