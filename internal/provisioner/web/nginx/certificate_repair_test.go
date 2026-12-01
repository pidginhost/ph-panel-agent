package nginx_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func TestCertificateReaderRepairActivatesUnchangedVhost(t *testing.T) {
	for _, mode := range []string{"domain", "subdomain", "suspended"} {
		for _, reloadFails := range []bool{false, true} {
			name := mode + map[bool]string{false: "/success", true: "/retry reload"}[reloadFails]
			t.Run(name, func(t *testing.T) {
				const domain = "site.example"
				certDir, configDir := t.TempDir(), t.TempDir()
				_, err := provisioner.InstallCertPair(filepath.Join(certDir, domain), []byte("cert"), []byte("key"))
				require.NoError(t, err)
				plat := &recordingPlatform{webUser: "www-data"}
				p := newTestProvisioner(configDir, t.TempDir(), certDir, plat).
					WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).WithSuspendedDir(t.TempDir())
				tenant := &provisioner.TenantInfo{
					Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: testTenantGID(),
				}
				apply := p.Provision
				if mode == "subdomain" {
					tenant.Subdomains = []provisioner.SubdomainInfo{{Name: domain, SSLEnabled: true}}
				} else {
					tenant.Domains = []provisioner.DomainInfo{{Name: domain, SSLEnabled: true}}
					if mode == "suspended" {
						apply = p.Suspend
					}
				}
				_, err = apply(context.Background(), tenant)
				require.NoError(t, err)
				confPath := filepath.Join(configDir, domain+".conf")
				before, err := os.ReadFile(confPath)
				require.NoError(t, err)
				include, err := provisioner.CertPairConfigPath(filepath.Join(certDir, domain))
				require.NoError(t, err)
				require.NoError(t, os.Remove(include))
				checks, reloads := plat.configValidateCalls, plat.serviceReloadCalls
				fault := errors.New("reload failed")
				if reloadFails {
					plat.serviceReloadErr = fault
				}

				result, err := apply(context.Background(), tenant)
				if reloadFails {
					require.ErrorIs(t, err, fault)
				} else {
					require.NoError(t, err)
				}
				require.NotNil(t, result)
				assert.Positive(t, result.Changed)
				assert.Equal(t, checks+1, plat.configValidateCalls)
				assert.Equal(t, reloads+1, plat.serviceReloadCalls)
				assert.FileExists(t, include)
				after, err := os.ReadFile(confPath)
				require.NoError(t, err)
				assert.Equal(t, before, after, "the changed include must activate even when vhost text is unchanged")

				plat.serviceReloadErr = nil
				result, err = apply(context.Background(), tenant)
				require.NoError(t, err)
				assert.Zero(t, result.Changed)
				if reloadFails {
					reloads++
					checks++
				}
				assert.Equal(t, checks+1, plat.configValidateCalls)
				assert.Equal(t, reloads+1, plat.serviceReloadCalls)
			})
		}
	}
}

type readerRepairPlatform struct {
	*recordingPlatform
	validate func() error
}

func (p *readerRepairPlatform) ValidateServiceConfig(context.Context, string) error {
	p.configValidateCalls++
	return p.validate()
}

func TestCertificateReaderRepairRetainsPendingWork(t *testing.T) {
	for _, failure := range []string{"rejected", "interrupted", "vhost write"} {
		t.Run(failure, func(t *testing.T) {
			const domain = "site.example"
			certDir, configDir := t.TempDir(), t.TempDir()
			domainDir := filepath.Join(certDir, domain)
			_, err := provisioner.InstallCertPair(domainDir, []byte("cert"), []byte("key"))
			require.NoError(t, err)
			previous, err := os.Readlink(filepath.Join(domainDir, "live"))
			require.NoError(t, err)
			plat := &readerRepairPlatform{
				recordingPlatform: &recordingPlatform{webUser: "www-data"},
				validate:          func() error { return nil },
			}
			p := newTestProvisioner(configDir, t.TempDir(), certDir, plat).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
			tenant := &provisioner.TenantInfo{
				Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: testTenantGID(),
				Domains: []provisioner.DomainInfo{{Name: domain, SSLEnabled: true}},
			}
			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			checks, reloads := plat.configValidateCalls, plat.serviceReloadCalls
			include, err := provisioner.CertPairConfigPath(domainDir)
			require.NoError(t, err)
			// A root nginx master can still read the previous mode on reversal.
			require.NoError(t, os.Chmod(include, 0o600))
			fault := errors.New("validation interrupted")
			plat.validate = func() error {
				if failure == "interrupted" {
					return fault
				}
				live, err := os.Readlink(filepath.Join(domainDir, "live"))
				if err != nil {
					return err
				}
				if live != previous {
					return platform.ErrServiceConfigRejected
				}
				return nil
			}
			confPath := filepath.Join(configDir, domain+".conf")
			before, err := os.ReadFile(confPath)
			require.NoError(t, err)
			if failure == "vhost write" {
				require.NoError(t, os.Remove(confPath))
				require.NoError(t, os.Mkdir(confPath, 0o755))
			}

			_, err = p.Provision(context.Background(), tenant)
			require.Error(t, err)
			live, readErr := os.Readlink(filepath.Join(domainDir, "live"))
			require.NoError(t, readErr)
			switch failure {
			case "rejected":
				require.ErrorIs(t, err, nginx.ErrConfigReverted)
				assert.Equal(t, previous, live)
				assert.Equal(t, checks+2, plat.configValidateCalls)
			case "interrupted":
				require.ErrorIs(t, err, fault)
				assert.NotEqual(t, previous, live)
				assert.Equal(t, checks+1, plat.configValidateCalls)
			case "vhost write":
				assert.NotEqual(t, previous, live)
				assert.Equal(t, checks, plat.configValidateCalls)
				require.NoError(t, os.Remove(confPath))
				require.NoError(t, os.WriteFile(confPath, before, 0o644))
			}
			assert.Equal(t, reloads, plat.serviceReloadCalls)

			plat.validate = func() error { return nil }
			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, reloads+1, plat.serviceReloadCalls, "activation must survive an interrupted pass")
			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, reloads+1, plat.serviceReloadCalls)
		})
	}
}
