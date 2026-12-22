package acme_test

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/ssl"
)

type failedName struct {
	name string
	err  error
}

func (e failedName) Error() string        { return e.err.Error() }
func (e failedName) Unwrap() error        { return e.err }
func (e failedName) Has(name string) bool { return e.name == name }

type splitIssuer struct {
	t      *testing.T
	failed string
	calls  [][]string
}

func (s *splitIssuer) Issue(_ context.Context, names []string, _ string, _ challenge.Provider) ([]byte, []byte, error) {
	s.calls = append(s.calls, names)
	for _, n := range names {
		if n == s.failed {
			return nil, nil, failedName{n, &legoacme.ProblemDetails{Type: legoacme.DNSErrorType, HTTPStatus: 400}}
		}
	}
	cert, key := makeTestCert(s.t, time.Now().Add(90*24*time.Hour), names...)
	return cert, key, nil
}
func TestRenewalSplitsBadSiteOnly(t *testing.T) {
	for _, bad := range []string{"b.test", "www.b.test"} {
		t.Run(bad, func(t *testing.T) {
			st := openTestStore(t)
			bs := acme.NewBundleStore(st)
			dir := t.TempDir()
			tenant := &agentv1.Tenant{Id: "id", Username: "alice"}
			sites := &provisioner.TenantInfo{ID: "id", Username: "alice", HomeDir: t.TempDir()}
			names := []string{"a.test", "b.test", "c.test"}
			for _, name := range names {
				var aliases []string
				if name == "b.test" {
					aliases = []string{"www.b.test"}
				}
				tenant.Domains = append(tenant.Domains, &agentv1.Domain{Name: name, Aliases: aliases, DocumentRoot: "public_html", SslEnabled: true})
				sites.Domains = append(sites.Domains, provisioner.DomainInfo{Name: name, Aliases: aliases, DocumentRoot: "public_html", SSLEnabled: true})
				_, err := provisioner.InstallCertPair(filepath.Join(dir, name), []byte("original"), []byte("key"))
				require.NoError(t, err)
			}
			data, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{tenant}})
			require.NoError(t, err)
			require.NoError(t, st.Set("desired_state", "current", data))
			require.NoError(t, bs.Put(&acme.BundleRecord{BundleID: "old", TenantID: "id", ChallengeType: "http-01", Domains: names, StaticAliases: []string{"www.b.test"}, ExpiresAt: time.Now().Add(time.Hour)}))
			issuer := &splitIssuer{t: t, failed: bad}
			factory := func(string, string, map[string]solver.Webroot) challenge.Provider { return nil }
			cfg := acme.RenewerConfig{Issuer: issuer, StateStore: st, BundleStore: bs, CertDir: dir, CertMu: &sync.Mutex{}, HomeBase: t.TempDir(), SolverFor: factory}
			n, err := acme.NewRenewer(cfg).CheckAndRenew(t.Context())
			require.NoError(t, err)
			require.Equal(t, 1, n)
			require.Len(t, issuer.calls, 2)
			assert.ElementsMatch(t, []string{"a.test", "c.test"}, issuer.calls[1])
			for _, name := range names {
				cert, err := os.ReadFile(filepath.Join(dir, name, "cert.pem"))
				require.NoError(t, err)
				assert.Equal(t, name == "b.test", string(cert) == "original")
			}
			issuer.failed = ""
			n, err = acme.NewRenewer(cfg).CheckAndRenew(t.Context())
			require.NoError(t, err)
			require.Equal(t, 1, n)
			require.Len(t, issuer.calls, 3)
			assert.ElementsMatch(t, []string{"b.test", "www.b.test"}, issuer.calls[2])
			logs := t.TempDir()
			_, err = domlogs.EnsureTenantDir(logs, "alice", -1)
			require.NoError(t, err)
			helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{Issuer: issuer, BundleStore: bs, CertDir: dir, ConfigDir: t.TempDir(), DomlogsDir: logs, SocketDir: t.TempDir(), SolverFor: factory, ClassifyDomain: func(provisioner.DomainInfo) (string, string) { return "http-01", "" }})
			_, err = helper.Provision(t.Context(), sites)
			require.NoError(t, err)
			assert.Len(t, issuer.calls, 3)
			records, err := bs.All()
			require.NoError(t, err)
			assert.Len(t, records, 2)
		})
	}
}
