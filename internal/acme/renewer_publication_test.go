package acme_test

import (
	"context"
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
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

type publicationIssuer func() ([]byte, []byte, error)

func (f publicationIssuer) Issue(context.Context, []string, string, challenge.Provider) ([]byte, []byte, error) {
	return f()
}

func TestRenewalPublicationWaitsForNginxReaders(t *testing.T) {
	for _, action := range []string{"unchanged", "deleted", "replaced", "canceled"} {
		t.Run(action, func(t *testing.T) {
			store := openTestStore(t)
			bundles := acme.NewBundleStore(store)
			record := &acme.BundleRecord{
				BundleID: "bundle", TenantID: "tenant", Domains: []string{"example.com"},
				ChallengeType: "http-01", ExpiresAt: time.Now().Add(time.Hour),
			}
			require.NoError(t, bundles.Put(record))
			data, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
				Id: "tenant", Username: "alice",
				Domains: []*agentv1.Domain{{Name: "example.com", SslEnabled: true}},
			}}})
			require.NoError(t, err)
			require.NoError(t, store.Set("desired_state", "current", data))
			certDir := t.TempDir()
			dir := filepath.Join(certDir, "example.com")
			_, err = provisioner.InstallCertPair(dir, []byte("old-cert"), []byte("old-key"))
			require.NoError(t, err)
			certMu := &sync.Mutex{}
			issued := make(chan struct{})
			renewer := acme.NewRenewer(acme.RenewerConfig{
				BundleStore: bundles, StateStore: store, CertDir: certDir, HomeBase: t.TempDir(), CertMu: certMu,
				SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
				Issuer: publicationIssuer(func() ([]byte, []byte, error) {
					if certMu.TryLock() {
						certMu.Unlock()
						t.Error("renewal must hold CertMu during CA work")
					}
					close(issued)
					return []byte("new-cert"), []byte("new-key"), nil
				}),
			})
			unlockConfig := sync.OnceFunc(nginx.LockConfigMutation())
			defer unlockConfig()
			type outcome struct {
				count int
				err   error
			}
			done := make(chan outcome, 1)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				count, err := renewer.CheckAndRenew(ctx)
				done <- outcome{count, err}
			}()
			select {
			case <-issued:
			case <-time.After(5 * time.Second):
				t.Fatal("CA work must not wait for the nginx config lock")
			}
			require.Eventually(t, certMu.TryLock, 5*time.Second, time.Millisecond,
				"renewal must release CertMu before waiting for the nginx config lock")
			unlockCert := sync.OnceFunc(certMu.Unlock)
			defer unlockCert()
			for _, name := range []string{"cert", "key"} {
				got, err := os.ReadFile(filepath.Join(dir, name+".pem"))
				require.NoError(t, err)
				assert.Equal(t, "old-"+name, string(got), "nginx must finish both reads before publication")
			}
			switch action {
			case "deleted":
				require.NoError(t, bundles.Delete(record.BundleID))
				require.NoError(t, os.RemoveAll(dir))
			case "replaced":
				record.ExpiresAt = time.Now().Add(90 * 24 * time.Hour)
				require.NoError(t, bundles.Put(record))
			case "canceled":
				cancel()
			}
			unlockCert()
			unlockConfig()
			select {
			case result := <-done:
				if action == "canceled" {
					require.ErrorIs(t, result.err, context.Canceled)
				} else {
					require.NoError(t, result.err)
				}
				if action == "unchanged" {
					assert.Equal(t, 1, result.count)
				} else {
					assert.Zero(t, result.count, "a superseded renewal must not publish")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("renewal did not complete after the config lock was released")
			}
			if action == "deleted" {
				assert.NoDirExists(t, dir)
				got, err := bundles.Get(record.BundleID)
				require.NoError(t, err)
				assert.Nil(t, got)
			} else {
				want := "new-cert"
				if action != "unchanged" {
					want = "old-cert"
				}
				got, err := os.ReadFile(filepath.Join(dir, "cert.pem"))
				require.NoError(t, err)
				assert.Equal(t, want, string(got))
			}
		})
	}
}
