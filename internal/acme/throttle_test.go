package acme

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/challenge"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDirectoryCooldown(t *testing.T) {
	for _, header := range []string{"120", time.Now().UTC().Add(2 * time.Minute).Format(http.TimeFormat), "invalid", ""} {
		t.Run(header, func(t *testing.T) {
			var hits atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/dir" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"newNonce":"https://` + r.Host + `/nonce","newAccount":"https://` + r.Host + `/account","newOrder":"https://` + r.Host + `/order"}`))
					return
				}
				w.Header().Set("Replay-Nonce", "nonce")
				if r.URL.Path == "/nonce" {
					return
				}
				hits.Add(1)
				w.Header().Set("Retry-After", header)
				w.WriteHeader(http.StatusTooManyRequests)
			}))
			defer server.Close()
			store := newDirectoryTestAccounts(t)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			for _, name := range []string{"first.test", "next.test"} {
				client := NewCustomClient(store, "admin@example.com", server.URL+"/dir", roots)
				_, _, err := client.Issue(t.Context(), []string{name}, "http-01", nil)
				require.ErrorContains(t, err, "retry after")
			}
			assert.Equal(t, int32(1), hits.Load())
		})
	}
}

func TestRetryDeadline(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		header string
		want   time.Duration
	}{
		{"60", time.Minute}, {now.Add(2 * time.Hour).Format(http.TimeFormat), 2 * time.Hour}, {"junk", 15 * time.Minute}, {"0", 15 * time.Minute}, {now.Add(-time.Hour).Format(http.TimeFormat), 15 * time.Minute},
	} {
		assert.Equal(t, now.Add(tc.want), retryDeadline(now, tc.header))
	}
}

func TestRenewerStopsOnRateLimit(t *testing.T) {
	store := newDirectoryTestAccounts(t).store
	bs := NewBundleStore(store)
	tenant := &agentv1.Tenant{Id: "lab", Username: "alice"}
	for _, name := range []string{"a.test", "b.test"} {
		tenant.Domains = append(tenant.Domains, &agentv1.Domain{Name: name, SslEnabled: true, DocumentRoot: "public_html"})
		require.NoError(t, bs.Put(&BundleRecord{TenantID: "lab", BundleID: name, Domains: []string{name}, ChallengeType: "http-01", ExpiresAt: time.Now().Add(time.Hour)}))
	}
	data, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{tenant}})
	require.NoError(t, err)
	require.NoError(t, store.Set("desired_state", "current", data))
	r := NewRenewer(RenewerConfig{Issuer: quotaIssuer{}, BundleStore: bs, StateStore: store, HomeBase: t.TempDir(), CertDir: t.TempDir(), SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil }})
	n, err := r.CheckAndRenew(t.Context())
	require.NoError(t, err)
	assert.Zero(t, n)
	require.Len(t, r.DrainAlerts(), 1)
}

type quotaIssuer struct{}

func (quotaIssuer) Issue(context.Context, []string, string, challenge.Provider) ([]byte, []byte, error) {
	return nil, nil, &legoacme.ProblemDetails{HTTPStatus: 429}
}
