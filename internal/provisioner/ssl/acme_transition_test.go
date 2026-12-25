package ssl_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestACMEHelperDoesNotRetireRenewalForStaleReplacement(t *testing.T) {
	for _, tc := range []struct {
		name        string
		deferred    bool
		retrying    bool
		cooldown    bool
		wantCalls   int
		wantPending bool
	}{
		{name: "deferred", deferred: true, wantPending: true},
		{name: "issuance failure", wantCalls: 1},
		{name: "deferred cooldown", deferred: true, retrying: true, cooldown: true},
		{name: "background cooldown", retrying: true, cooldown: true},
		{name: "deferred retry due", deferred: true, retrying: true, wantPending: true},
		{name: "background retry failure", retrying: true, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, removed := range []bool{false, true} {
				name := "challenge change"
				if removed {
					name = "removed SAN domain"
				}
				t.Run(name, func(t *testing.T) {
					f := newBackoffFixture(t)
					names := []string{"bad.example.com"}
					if removed {
						names = append(names, "removed.example.com")
					}
					f.challengeType, f.dnsProvider, f.working = "dns-01", "knot", true
					_, err := f.helper.Provision(context.Background(), f.tenant(t, names...))
					require.NoError(t, err)
					oldID := acme.BundleID("t-1", "dns-01", "knot", names)
					certPath := filepath.Join(f.cfg.CertDir, "bad.example.com", "cert.pem")
					keyPath := filepath.Join(f.cfg.CertDir, "bad.example.com", "key.pem")
					oldCert, err := os.ReadFile(certPath)
					require.NoError(t, err)
					oldKey, err := os.ReadFile(keyPath)
					require.NoError(t, err)

					// Overlapping records can survive an incomplete transition.
					// An expired record is not proof of a completed replacement.
					replacementID := acme.BundleID("t-1", "http-01", "", []string{"bad.example.com"})
					require.NoError(t, f.bundles.Put(&acme.BundleRecord{
						BundleID: replacementID, TenantID: "t-1", TenantUsername: "alice",
						Domains: []string{"bad.example.com"}, ChallengeType: "http-01",
						IssuedAt: f.now.Add(-90 * 24 * time.Hour), ExpiresAt: f.now.Add(-time.Hour),
					}))
					if tc.retrying {
						next := f.now.Add(-time.Minute)
						if tc.cooldown {
							next = f.now.Add(15 * time.Minute)
						}
						require.NoError(t, f.bundles.PutIssueFailure(&acme.IssueFailure{
							TenantID: "t-1", Domain: "bad.example.com", BundleID: replacementID,
							Failures: 1, FirstFailure: f.now.Add(-time.Hour), NextAttempt: next,
							LastError: "validation failed",
						}))
					}
					f.reopen(t)
					f.challengeType, f.dnsProvider, f.working = "http-01", "", false
					tenant := f.tenant(t, "bad.example.com")
					if removed {
						// The web stage withdraws a dropped domain's vhost first.
						require.NoError(t, os.Remove(filepath.Join(f.cfg.ConfigDir, "removed.example.com.conf")))
					}
					ctx := context.Background()
					if tc.deferred {
						ctx = provisioner.DeferCertificateIssuance(ctx)
					}
					calls := len(f.calls)
					result, err := f.helper.Provision(ctx, tenant)
					if tc.deferred {
						require.NoError(t, err)
					} else {
						require.ErrorContains(t, err, "bad.example.com")
					}
					assert.Equal(t, calls+tc.wantCalls, len(f.calls))
					if tc.wantPending {
						assert.Equal(t, []string{"bad.example.com"}, result.Pending)
					} else {
						assert.Empty(t, result.Pending)
					}
					old, err := f.bundles.Get(oldID)
					require.NoError(t, err)
					assert.NotNil(t, old, "retain serving renewal until replacement completes")
					cert, err := os.ReadFile(certPath)
					require.NoError(t, err)
					assert.Equal(t, oldCert, cert)
					key, err := os.ReadFile(keyPath)
					require.NoError(t, err)
					assert.Equal(t, oldKey, key)
					assert.NoDirExists(t, filepath.Join(f.cfg.CertDir, "removed.example.com"))

					f.reopen(t)
					f.working = true
					f.now = f.now.Add(time.Hour)
					_, err = f.helper.Provision(context.Background(), tenant)
					require.NoError(t, err)
					old, err = f.bundles.Get(oldID)
					require.NoError(t, err)
					assert.Nil(t, old, "completed replacement retires the old record")
					replacement, err := f.bundles.Get(replacementID)
					require.NoError(t, err)
					require.NotNil(t, replacement)
					assert.True(t, replacement.ExpiresAt.After(f.now))
				})
			}
		})
	}
}

func TestACMEHelperRetainsRenewalUntilChallengeReplacement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		domains []string
	}{
		{name: "single domain", domains: []string{"bad.example.com"}},
		{name: "partially replaced SAN", domains: []string{"good.example.com", "bad.example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBackoffFixture(t)
			tenant := f.tenant(t, tc.domains...)
			f.challengeType, f.dnsProvider, f.working = "dns-01", "knot", true
			_, err := f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			oldID := acme.BundleID(tenant.ID, "dns-01", "knot", tc.domains)
			certPath := filepath.Join(f.cfg.CertDir, "bad.example.com", "cert.pem")
			oldCert, err := os.ReadFile(certPath)
			require.NoError(t, err)

			// The new default changes the bundle ID even though the installed
			// DNS-01 certificate is still valid. HTTP-01 may fail independently.
			f.challengeType, f.dnsProvider, f.working = "http-01", "", false
			for pass := range 2 {
				_, err = f.helper.Provision(context.Background(), tenant)
				require.Error(t, err)
				old, err := f.bundles.Get(oldID)
				require.NoError(t, err)
				require.NotNil(t, old, "pass %d must retain renewal of the installed cert", pass)
				assert.Equal(t, "dns-01", old.ChallengeType)
				cert, err := os.ReadFile(certPath)
				require.NoError(t, err)
				assert.Equal(t, oldCert, cert)
				f.reopen(t) // Retention must survive a restart and the retry cooldown.
			}

			f.working = true
			f.now = f.now.Add(time.Hour)
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			old, err := f.bundles.Get(oldID)
			require.NoError(t, err)
			assert.Nil(t, old, "retire the old bundle after every domain has a replacement")
			for _, domain := range tc.domains {
				replacement, err := f.bundles.Get(acme.BundleID(tenant.ID, "http-01", "", []string{domain}))
				require.NoError(t, err)
				require.NotNil(t, replacement)
				assert.Equal(t, "http-01", replacement.ChallengeType)
			}
			calls := len(f.calls)
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Len(t, f.calls, calls, "a completed transition must not reissue again")
		})
	}
}

func TestACMEHelperRetainsRenewalAfterReplacementInstallFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stale bool
		retry bool
	}{
		{name: "new replacement"},
		{name: "stale replacement", stale: true},
		{name: "new fallback replacement", retry: true},
		{name: "stale fallback replacement", stale: true, retry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBackoffFixture(t)
			tenant := f.tenant(t, "good.example.com")
			f.challengeType, f.dnsProvider = "dns-01", "knot"
			_, err := f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			oldID := acme.BundleID(tenant.ID, "dns-01", "knot", []string{"good.example.com"})
			replacementID := acme.BundleID(tenant.ID, "http-01", "", []string{"good.example.com"})
			if tc.stale {
				require.NoError(t, f.bundles.Put(&acme.BundleRecord{
					BundleID: replacementID, TenantID: tenant.ID, TenantUsername: tenant.Username,
					Domains: []string{"good.example.com"}, ChallengeType: "http-01",
					IssuedAt: f.now.Add(-90 * 24 * time.Hour), ExpiresAt: f.now.Add(-time.Hour),
				}))
			}
			if tc.retry {
				require.NoError(t, f.bundles.PutIssueFailure(&acme.IssueFailure{
					TenantID: tenant.ID, Domain: "good.example.com", BundleID: replacementID,
					Failures: 1, FirstFailure: f.now.Add(-time.Hour), NextAttempt: f.now.Add(-time.Minute),
					LastError: "validation failed",
				}))
			}

			// Block installation after successful issuance. An intended or
			// expired replacement cannot retire the serving renewal record.
			keyPath := filepath.Join(f.cfg.CertDir, "good.example.com", "key.pem")
			require.NoError(t, os.Rename(keyPath, keyPath+".saved"))
			require.NoError(t, os.Mkdir(keyPath, 0700))
			f.challengeType, f.dnsProvider = "http-01", ""
			_, err = f.helper.Provision(context.Background(), tenant)
			require.ErrorContains(t, err, "install cert")
			old, err := f.bundles.Get(oldID)
			require.NoError(t, err)
			require.NotNil(t, old)

			require.NoError(t, os.Remove(keyPath))
			require.NoError(t, os.Rename(keyPath+".saved", keyPath))
			_, err = f.helper.Provision(context.Background(), tenant)
			require.NoError(t, err)
			old, err = f.bundles.Get(oldID)
			require.NoError(t, err)
			assert.Nil(t, old)
			replacement, err := f.bundles.Get(replacementID)
			require.NoError(t, err)
			require.NotNil(t, replacement)
			assert.True(t, replacement.ExpiresAt.After(f.now))
		})
	}
}

func TestACMEHelperCleansRemovedDomainDuringChallengeFailure(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "good.example.com", "bad.example.com")
	f.challengeType, f.dnsProvider, f.working = "dns-01", "knot", true
	_, err := f.helper.Provision(context.Background(), tenant)
	require.NoError(t, err)
	oldID := acme.BundleID(tenant.ID, "dns-01", "knot", []string{"good.example.com", "bad.example.com"})
	f.challengeType, f.dnsProvider, f.working = "http-01", "", false
	tenant.Domains = tenant.Domains[1:]
	// The web stage withdraws a dropped domain's vhost first.
	require.NoError(t, os.Remove(filepath.Join(f.cfg.ConfigDir, "good.example.com.conf")))
	_, err = f.helper.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.NoDirExists(t, filepath.Join(f.cfg.CertDir, "good.example.com"))
	old, err := f.bundles.Get(oldID)
	require.NoError(t, err)
	require.NotNil(t, old, "the remaining domain still needs a replacement")

	tenant.Domains = nil
	require.NoError(t, os.Remove(filepath.Join(f.cfg.ConfigDir, "bad.example.com.conf")))
	_, err = f.helper.Provision(context.Background(), tenant)
	require.NoError(t, err)
	old, err = f.bundles.Get(oldID)
	require.NoError(t, err)
	assert.Nil(t, old, "removed domains must not retain renewal records")
	assert.NoDirExists(t, filepath.Join(f.cfg.CertDir, "bad.example.com"))
}
