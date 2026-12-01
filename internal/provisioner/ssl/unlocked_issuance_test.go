package ssl_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// Under a tenant lock a DNS-01 order is only requested: the reconciler runs
// it, wait included, after releasing the lock, and its next pass installs
// the result without asking the CA again.
func TestACMEHelperRequestsDNS01OrdersOutsideTheTenantPass(t *testing.T) {
	f := newBackoffFixture(t)
	f.challengeType, f.dnsProvider = "dns-01", "knot"
	batch := provisioner.NewIssueBatch()
	ctx := provisioner.WithIssueBatch(context.Background(), batch)
	tenant := f.tenant(t, "a.example.com", "b.example.com")

	result, err := f.helper.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.Empty(t, f.calls, "no CA work inside the pass")
	assert.ElementsMatch(t, []string{"a.example.com", "b.example.com"}, result.Pending)
	assert.Equal(t, 1, batch.Requested())

	batch.Run(context.Background())
	require.Len(t, f.calls, 1)
	assert.Zero(t, batch.Requested())

	result, err = f.helper.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.Empty(t, result.Pending)
	assert.Len(t, f.calls, 1, "the pass installs the order's result")
	bundles, err := f.bundles.ListByTenant("t-1")
	require.NoError(t, err)
	require.Len(t, bundles, 1)
	assert.ElementsMatch(t, []string{"a.example.com", "b.example.com"}, bundles[0].Domains)
}

// A refused SAN order falls back to one order per name, each also run
// outside the pass; the refusal is recorded as before.
func TestACMEHelperRunsDNS01FallbackOutsideTheTenantPass(t *testing.T) {
	f := newBackoffFixture(t)
	f.challengeType, f.dnsProvider = "dns-01", "knot"
	batch := provisioner.NewIssueBatch()
	ctx := provisioner.WithIssueBatch(context.Background(), batch)
	tenant := f.tenant(t, "bad.example.com", "good.example.com")

	for range 3 {
		_, _ = f.helper.Provision(ctx, tenant)
		if batch.Requested() == 0 {
			break
		}
		calls := len(f.calls)
		batch.Run(context.Background())
		assert.Greater(t, len(f.calls), calls)
	}
	assert.Zero(t, batch.Requested())
	assert.Equal(t, [][]string{{"bad.example.com", "good.example.com"}, {"bad.example.com"}, {"good.example.com"}}, f.calls)
	failures, err := f.bundles.ListIssueFailuresByTenant("t-1")
	require.NoError(t, err)
	require.Len(t, failures, 1)
	assert.Equal(t, "bad.example.com", failures[0].Domain)
	assert.FileExists(t, filepath.Join(f.cfg.CertDir, "good.example.com", "cert.pem"))
}

// HTTP-01 writes into the tenant's document root and keeps running inside
// the pass.
func TestACMEHelperKeepsHTTP01InsideTheTenantPass(t *testing.T) {
	f := newBackoffFixture(t)
	batch := provisioner.NewIssueBatch()
	_, err := f.helper.Provision(provisioner.WithIssueBatch(context.Background(), batch), f.tenant(t, "a.example.com"))
	require.NoError(t, err)
	assert.Len(t, f.calls, 1)
	assert.Zero(t, batch.Requested())
}
