package ssl_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// A panel-driven apply must neither wait for the CA nor fail for a CA-side
// refusal: it reports the certificate as pending and the reconciler issues
// it in the background.
func TestACMEHelperDefersIssuanceInPanelApply(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "good.example.com", "bad.example.com")
	apply := provisioner.DeferCertificateIssuance(context.Background())

	result, err := f.helper.Provision(apply, tenant)
	require.NoError(t, err)
	assert.Empty(t, f.calls, "a deferred apply asks no CA")
	assert.ElementsMatch(t, []string{"good.example.com", "bad.example.com"}, result.Pending)
	failures, err := f.bundles.ListIssueFailuresByTenant("t-1")
	require.NoError(t, err)
	assert.Empty(t, failures, "nothing was refused, so nothing backs off")
	assert.Empty(t, f.events.ofType("cert_renewal_failed"))

	// The background pass issues and records the refusal.
	_, err = f.helper.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "bad.example.com")
	calls := len(f.calls)

	// Inside the cooldown a deferred apply succeeds and has nothing pending:
	// good has its certificate and bad waits for its retry time.
	result, err = f.helper.Provision(apply, tenant)
	require.NoError(t, err)
	assert.Empty(t, result.Pending)
	assert.Equal(t, calls, len(f.calls))

	// Once the retry is due the domain is pending again, still without a
	// CA request inside the apply.
	f.now = f.now.Add(15 * time.Minute)
	result, err = f.helper.Provision(apply, tenant)
	require.NoError(t, err)
	assert.Equal(t, []string{"bad.example.com"}, result.Pending)
	assert.Equal(t, calls, len(f.calls))
}

// A domain added to a tenant needs a new SAN certificate. Until the
// background pass issues it, the bundle that already covers the other
// domains must stay recorded so it keeps serving and renewing.
func TestACMEHelperDeferredApplyKeepsServingBundle(t *testing.T) {
	f := newBackoffFixture(t)
	_, err := f.helper.Provision(context.Background(), f.tenant(t, "a.example.com"))
	require.NoError(t, err)
	before, err := f.bundles.ListByTenant("t-1")
	require.NoError(t, err)
	require.Len(t, before, 1)

	result, err := f.helper.Provision(provisioner.DeferCertificateIssuance(context.Background()),
		f.tenant(t, "a.example.com", "b.example.com"))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"a.example.com", "b.example.com"}, result.Pending)
	after, err := f.bundles.ListByTenant("t-1")
	require.NoError(t, err)
	require.Len(t, after, 1)
	assert.Equal(t, before[0].BundleID, after[0].BundleID)
}

func TestACMEHelperKeepsServingBundlesUntilReplacement(t *testing.T) {
	for _, tc := range []struct {
		name          string
		domains       []string
		challengeType string
		dnsProvider   string
	}{
		{name: "single domain replacement", domains: []string{"bad.example.com"}, challengeType: "http-01"},
		{name: "SAN fallback", domains: []string{"bad.example.com", "new.example.com"}, challengeType: "http-01"},
		{name: "challenge change", domains: []string{"bad.example.com"}, challengeType: "dns-01", dnsProvider: "knot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBackoffFixture(t)
			f.working = true
			_, err := f.helper.Provision(context.Background(), f.tenant(t, "bad.example.com", "old.example.com"))
			require.NoError(t, err)
			serving, err := f.bundles.ListByTenant("t-1")
			require.NoError(t, err)
			require.Len(t, serving, 1)
			// More than one old bundle can cover a domain during a transition.
			overlap := *serving[0]
			overlap.Domains = []string{"bad.example.com", "other.example.com"}
			overlap.BundleID = acme.BundleID("t-1", "http-01", "", overlap.Domains)
			require.NoError(t, f.bundles.Put(&overlap))
			serving = append(serving, &overlap)
			unrelated := *serving[0]
			unrelated.Domains = []string{"gone.example.com"}
			unrelated.BundleID = acme.BundleID("t-1", "http-01", "", unrelated.Domains)
			require.NoError(t, f.bundles.Put(&unrelated))

			f.working = false
			f.challengeType, f.dnsProvider = tc.challengeType, tc.dnsProvider
			tenant := f.tenant(t, tc.domains...)
			apply := provisioner.DeferCertificateIssuance(context.Background())
			for _, step := range []struct {
				name     string
				ctx      context.Context
				advance  time.Duration
				wantErr  bool
				wantCall bool
			}{
				{name: "deferred", ctx: apply},
				{name: "background refusal", ctx: context.Background(), wantErr: true, wantCall: true},
				{name: "deferred cooldown", ctx: apply},
				{name: "background cooldown", ctx: context.Background(), wantErr: true},
				{name: "deferred retry due", ctx: apply, advance: 15 * time.Minute},
				{name: "background retry refusal", ctx: context.Background(), wantErr: true, wantCall: true},
			} {
				f.now = f.now.Add(step.advance)
				calls := len(f.calls)
				_, err := f.helper.Provision(step.ctx, tenant)
				if step.wantErr {
					require.ErrorContains(t, err, "bad.example.com", step.name)
				} else {
					require.NoError(t, err, step.name)
				}
				assert.Equal(t, step.wantCall, len(f.calls) > calls, step.name)
				for _, old := range serving {
					retained, err := f.bundles.Get(old.BundleID)
					require.NoError(t, err)
					require.NotNil(t, retained, "%s must keep every serving bundle", step.name)
				}
			}
			removed, err := f.bundles.Get(unrelated.BundleID)
			require.NoError(t, err)
			assert.Nil(t, removed, "unrelated obsolete bundles still need cleanup")

			f.now = f.now.Add(30 * time.Minute)
			f.working = true
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			for _, old := range serving {
				retired, err := f.bundles.Get(old.BundleID)
				require.NoError(t, err)
				assert.Nil(t, retired, "successful replacement retires the old bundle")
			}
			current, err := f.bundles.ListByTenant(tenant.ID)
			require.NoError(t, err)
			assert.Len(t, current, len(tc.domains), "fallback certificates stay renewable")
		})
	}
}

func TestProvisionQueuesPendingCertificates(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	calls := 0
	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		Issuer: issuerFunc(func(context.Context, []string, string) ([]byte, []byte, error) {
			calls++
			return nil, nil, assert.AnError
		}),
		BundleStore: acme.NewBundleStore(store),
		CertDir:     t.TempDir(),
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider {
			return nil
		},
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})
	p := ssl.NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil)
	p.SetACMEHelper(helper)
	queue := provisioner.NewIssueQueue(4)
	p.SetIssueQueue(queue)
	tenant := &provisioner.TenantInfo{
		ID: "t-queue", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{Name: "queue.example.com", SSLEnabled: true}},
	}

	result, err := p.Provision(provisioner.DeferCertificateIssuance(context.Background()), tenant)
	require.NoError(t, err)
	assert.Zero(t, calls)
	assert.Contains(t, result.Messages, "ACME certificate pending: [queue.example.com]")
	select {
	case id := <-queue.C():
		assert.Equal(t, "t-queue", id)
	default:
		t.Fatal("tenant with a pending certificate was not queued")
	}

	// Outside a deferred apply the CA is asked and its refusal still fails
	// the pass, which the reconciler reports.
	_, err = p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "ACME provision")
	assert.Positive(t, calls)
	select {
	case id := <-queue.C():
		t.Fatalf("background pass queued %s again", id)
	default:
	}
}

// A one-domain bundle is that domain's own order. Asking again for it as an
// individual certificate in the same pass spent a second failed
// authorization against the CA's five per hostname per hour.
func TestACMEHelperSingleDomainFailureAsksCAOnce(t *testing.T) {
	f := newBackoffFixture(t)
	_, err := f.helper.Provision(context.Background(), f.tenant(t, "bad.example.com"))
	require.ErrorContains(t, err, "bad.example.com")
	assert.Equal(t, 1, f.calledFor("bad.example.com"))
	failures, err := f.bundles.ListIssueFailuresByTenant("t-1")
	require.NoError(t, err)
	require.Len(t, failures, 1)
	assert.Equal(t, 1, failures[0].Failures)
	failed := f.events.ofType("cert_renewal_failed")
	require.Len(t, failed, 1)
	assert.Equal(t, acme.BundleID("t-1", "http-01", "", []string{"bad.example.com"}), failed[0].Metadata["bundle_id"])
}
