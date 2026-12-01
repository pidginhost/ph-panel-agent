package ssl_test

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestCertificateInstallersWaitForNginxReaders(t *testing.T) {
	for _, mode := range []string{"direct", "bundle", "fallback"} {
		t.Run(mode, func(t *testing.T) {
			certDir := t.TempDir()
			configDir := t.TempDir()
			cert, key := testCertPEM(t, "example.com", "www.example.com")
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			defer store.Close()
			certMu := &sync.Mutex{}
			started := make(chan struct{}, 1)
			helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
				CertDir: certDir, ConfigDir: configDir, SocketDir: t.TempDir(),
				DomlogsDir: preparedDomlogsDir(t, "alice"), CertMu: certMu,
				BundleStore:    acme.NewBundleStore(store),
				SolverFor:      func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
				ClassifyDomain: func(provisioner.DomainInfo) (string, string) { return "http-01", "" },
				Issuer: issuerFunc(func(_ context.Context, domains []string, _ string) ([]byte, []byte, error) {
					if mode == "fallback" && len(domains) > 1 {
						return nil, nil, errors.New("SAN refused")
					}
					select {
					case started <- struct{}{}:
					default:
					}
					return cert, key, nil
				}),
			})
			tenant := &provisioner.TenantInfo{
				ID: "tenant", Username: "alice", HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{{Name: "example.com", SSLEnabled: true}, {Name: "www.example.com", SSLEnabled: true}},
			}
			unlock := sync.OnceFunc(nginx.LockConfigMutation())
			defer unlock()
			done := make(chan error, 1)
			go func() {
				if mode == "direct" {
					p := ssl.NewProvisioner(certDir, configDir, "", nil)
					p.SetACMEHelper(helper)
					started <- struct{}{}
					done <- p.InstallCertificate(context.Background(), "example.com", cert, key)
					return
				}
				_, err := helper.Provision(context.Background(), tenant)
				done <- err
			}()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("certificate work did not start")
			}
			select {
			case err := <-done:
				t.Fatalf("installer returned while nginx held the config lock: %v", err)
			case <-time.After(100 * time.Millisecond):
			}
			for _, domain := range tenant.Domains {
				assert.NoFileExists(t, filepath.Join(certDir, domain.Name, "cert.pem"))
				assert.NoFileExists(t, filepath.Join(certDir, domain.Name, "key.pem"))
			}
			if certMu.TryLock() {
				certMu.Unlock()
			} else {
				t.Error("installer must wait for config before taking CertMu")
			}
			unlock()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Fatal("installer did not complete after nginx released the config lock")
			}
			assert.FileExists(t, filepath.Join(certDir, "example.com", "cert.pem"))
			assert.FileExists(t, filepath.Join(certDir, "example.com", "key.pem"))
		})
	}
}
