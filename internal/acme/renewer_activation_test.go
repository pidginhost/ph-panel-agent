package acme_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestRenewalRetriesActivationAfterRestart(t *testing.T) {
	for _, failure := range []string{"reload", "validation", "last bundle removed"} {
		t.Run(failure, func(t *testing.T) {
			store := openTestStore(t)
			bundles := acme.NewBundleStore(store)
			require.NoError(t, bundles.Put(&acme.BundleRecord{
				BundleID: "bundle", TenantID: "tenant", Domains: []string{"site.example"},
				ChallengeType: "http-01", ExpiresAt: time.Now().Add(time.Hour),
			}))
			data, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
				Id: "tenant", Username: "alice", Domains: []*agentv1.Domain{{Name: "site.example", SslEnabled: true}},
			}}})
			require.NoError(t, err)
			require.NoError(t, store.Set("desired_state", "current", data))
			cert, key := makeTestCert(t, time.Now().Add(90*24*time.Hour), "site.example")
			issues, reloads, validations := 0, 0, 0
			fail := true
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
				validations++
				if fail && failure == "validation" {
					return platform.CmdResult{ExitCode: 1}, nil
				}
				return platform.CmdResult{}, nil
			})
			exec.RegisterFunc("systemctl", func([]string) (platform.CmdResult, error) {
				reloads++
				if fail {
					return platform.CmdResult{}, errors.New("reload failed")
				}
				return platform.CmdResult{}, nil
			})
			cfg := acme.RenewerConfig{
				BundleStore: bundles, StateStore: store, CertDir: t.TempDir(), HomeBase: t.TempDir(),
				Platform:  platform.NewDebianProvider("debian", "13", exec),
				SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
				Issuer: publicationIssuer(func() ([]byte, []byte, error) {
					issues++
					return cert, key, nil
				}),
			}
			count, err := acme.NewRenewer(cfg).CheckAndRenew(context.Background())
			require.Error(t, err)
			assert.Equal(t, 1, count)
			assert.Equal(t, 1, validations)
			if failure == "validation" {
				assert.Zero(t, reloads)
			}
			if failure == "last bundle removed" {
				require.NoError(t, bundles.Delete("bundle"))
			}
			before := reloads
			fail = false
			r := acme.NewRenewer(cfg)
			count, err = r.CheckAndRenew(context.Background())
			require.NoError(t, err)
			assert.Zero(t, count)
			assert.Equal(t, 1, issues, "activation must not request another certificate")
			assert.Equal(t, before+1, reloads)
			assert.Equal(t, 2, validations)
			_, err = r.CheckAndRenew(context.Background())
			require.NoError(t, err)
			assert.Equal(t, before+1, reloads, "successful activation must clear pending work")
		})
	}
}

func TestPartialRenewalPublicationStillActivates(t *testing.T) {
	store := openTestStore(t)
	bundles := acme.NewBundleStore(store)
	names := []string{"first.example", "second.example"}
	require.NoError(t, bundles.Put(&acme.BundleRecord{
		BundleID: "bundle", TenantID: "tenant", Domains: names,
		ChallengeType: "http-01", ExpiresAt: time.Now().Add(time.Hour),
	}))
	data, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "tenant", Username: "alice", Domains: []*agentv1.Domain{
			{Name: names[0], SslEnabled: true}, {Name: names[1], SslEnabled: true},
		},
	}}})
	require.NoError(t, err)
	require.NoError(t, store.Set("desired_state", "current", data))
	certDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(certDir, names[1]), []byte("not a directory"), 0o600))
	cert, key := makeTestCert(t, time.Now().Add(90*24*time.Hour), names...)
	exec := platform.NewMockExecutor()
	reloads := 0
	exec.RegisterFunc("systemctl", func([]string) (platform.CmdResult, error) {
		reloads++
		assert.FileExists(t, filepath.Join(certDir, names[0], "cert.pem"))
		return platform.CmdResult{}, nil
	})
	exec.Register("nginx", platform.CmdResult{}, nil)
	r := acme.NewRenewer(acme.RenewerConfig{
		BundleStore: bundles, StateStore: store, CertDir: certDir, HomeBase: t.TempDir(),
		Platform:  platform.NewDebianProvider("debian", "13", exec),
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
		Issuer:    &acme.MockIssuer{CertPEM: cert, KeyPEM: key},
	})
	count, err := r.CheckAndRenew(context.Background())
	require.ErrorContains(t, err, "install cert for second.example")
	assert.Zero(t, count, "partial publication is not a successful bundle renewal")
	assert.Equal(t, 1, reloads)
	record, err := bundles.Get("bundle")
	require.NoError(t, err)
	assert.Equal(t, 1, record.ConsecutiveFailures)
	assert.WithinDuration(t, time.Now().Add(time.Hour), record.ExpiresAt, time.Minute)
}
