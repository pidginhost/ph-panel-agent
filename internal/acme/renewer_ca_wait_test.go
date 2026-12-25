package acme_test

import (
	"errors"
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
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// The certificate lock is free while the CA works, so an account can change
// under a renewal. Neither the CA's certificate nor its refusal may then touch
// the names or the record the renewal started from.
func TestRenewalDiscardsAccountChangedDuringCAWait(t *testing.T) {
	refused := errors.New("CA refused")
	badSite := failedName{"bad.example", &legoacme.ProblemDetails{Type: legoacme.DNSErrorType, HTTPStatus: 400}}
	domains := func(names ...string) []*agentv1.Domain {
		out := make([]*agentv1.Domain, 0, len(names))
		for _, name := range names {
			out = append(out, &agentv1.Domain{Name: name, DocumentRoot: "public_html", SslEnabled: true})
		}
		return out
	}
	for _, change := range []string{"bundle deleted", "bundle replaced", "pair replaced", "pair removed", "domain dropped", "alias added", "own certificate", "removal started", "account removed"} {
		for result, issueErr := range map[string]error{"issued": nil, "refused": refused, "one site refused": badSite} {
			t.Run(change+"/"+result, func(t *testing.T) {
				store := openTestStore(t)
				bundles := acme.NewBundleStore(store)
				save := func(tenants ...*agentv1.Tenant) {
					data, err := proto.Marshal(&agentv1.DesiredState{Tenants: tenants})
					require.NoError(t, err)
					require.NoError(t, store.Set("desired_state", "current", data))
				}
				save(&agentv1.Tenant{Id: "a", Username: "alice", Domains: domains("good.example", "bad.example")})
				record := &acme.BundleRecord{
					BundleID: "bundle", TenantID: "a", Domains: []string{"good.example", "bad.example"},
					ChallengeType: "dns-01", ExpiresAt: time.Now().Add(time.Hour),
				}
				require.NoError(t, bundles.Put(record))
				certDir := t.TempDir()
				for _, name := range record.Domains {
					_, err := provisioner.InstallCertPair(filepath.Join(certDir, name), []byte("current"), []byte("key"))
					require.NoError(t, err)
				}

				certMu := &sync.Mutex{}
				var want []*acme.BundleRecord
				calls := 0
				events := &captureEmitter{}
				renewer := acme.NewRenewer(acme.RenewerConfig{
					BundleStore: bundles, StateStore: store, CertDir: certDir, CertMu: certMu, EventEmitter: events,
					SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
					Issuer: publicationIssuer(func() ([]byte, []byte, error) {
						calls++
						if !assert.True(t, certMu.TryLock(), "a CA wait must leave certificate work to other accounts") {
							return nil, nil, refused
						}
						defer certMu.Unlock()
						switch change {
						case "pair replaced":
							_, err := provisioner.InstallCertPair(filepath.Join(certDir, "good.example"), []byte("replacement"), []byte("replacement-key"))
							require.NoError(t, err)
						case "pair removed":
							require.NoError(t, os.RemoveAll(filepath.Join(certDir, "good.example")))
						case "bundle deleted":
							require.NoError(t, bundles.Delete("bundle"))
						case "bundle replaced":
							record.ExpiresAt = time.Now().Add(90 * 24 * time.Hour)
							require.NoError(t, bundles.Put(record))
						case "domain dropped":
							save(&agentv1.Tenant{Id: "a", Username: "alice", Domains: domains("good.example")},
								&agentv1.Tenant{Id: "b", Username: "bob", Domains: domains("bad.example")})
						case "alias added":
							changed := domains("good.example", "bad.example")
							changed[0].Aliases = []string{"www.good.example"}
							save(&agentv1.Tenant{Id: "a", Username: "alice", Domains: changed})
						case "own certificate":
							changed := domains("good.example", "bad.example")
							changed[0].Ssl = &agentv1.SSLConfig{CustomCert: []byte("custom")}
							save(&agentv1.Tenant{Id: "a", Username: "alice", Domains: changed})
						case "removal started":
							save(&agentv1.Tenant{Id: "a", Username: "alice", Status: "removing", Domains: domains("good.example", "bad.example")})
						case "account removed":
							save()
						}
						var err error
						want, err = bundles.All()
						require.NoError(t, err)
						return []byte("renewed"), []byte("renewed-key"), issueErr
					}),
				})

				renewed, err := renewer.CheckAndRenew(t.Context())
				require.NoError(t, err)
				assert.Zero(t, renewed)
				if change == "removal started" {
					renewed, err = renewer.CheckAndRenew(t.Context())
					require.NoError(t, err)
					assert.Zero(t, renewed)
				}
				assert.Equal(t, 1, calls)
				for _, name := range []string{"good.example", "bad.example"} {
					cert, err := os.ReadFile(filepath.Join(certDir, name, "cert.pem"))
					if name == "good.example" && change == "pair removed" {
						assert.ErrorIs(t, err, os.ErrNotExist)
						continue
					}
					require.NoError(t, err)
					wantCert := "current"
					if name == "good.example" && change == "pair replaced" {
						wantCert = "replacement"
					}
					assert.Equal(t, wantCert, string(cert))
				}
				got, err := bundles.All()
				require.NoError(t, err)
				assert.Equal(t, want, got, "a superseded renewal must leave the records alone")
				assert.Empty(t, events.events)
			})
		}
	}
}

func TestRenewalRefreshesTenantBeforeDeletingStaleBundle(t *testing.T) {
	store := openTestStore(t)
	bundles := acme.NewBundleStore(store)
	desired := &agentv1.DesiredState{}
	save := func(id string) {
		name := id + ".example"
		desired.Tenants = append(desired.Tenants, &agentv1.Tenant{Id: id, Domains: []*agentv1.Domain{{Name: name, SslEnabled: true}}})
		data, err := proto.Marshal(desired)
		require.NoError(t, err)
		require.NoError(t, store.Set("desired_state", "current", data))
	}
	save("a")
	for _, id := range []string{"a", "b"} {
		require.NoError(t, bundles.Put(&acme.BundleRecord{BundleID: id, TenantID: id, Domains: []string{id + ".example"}, ChallengeType: "dns-01"}))
	}
	calls := 0
	r := acme.NewRenewer(acme.RenewerConfig{
		BundleStore: bundles, StateStore: store, CertDir: t.TempDir(),
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
		Issuer: publicationIssuer(func() ([]byte, []byte, error) {
			calls++
			if calls == 1 {
				save("b")
			}
			return []byte("new"), []byte("new-key"), nil
		}),
	})
	count, err := r.CheckAndRenew(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, count)
	got, err := bundles.Get("b")
	require.NoError(t, err)
	assert.NotNil(t, got)
}
