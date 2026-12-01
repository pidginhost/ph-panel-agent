package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

// certCleanup stands in for the ssl stage, which this package cannot import
// (ssl reaches the server package, which imports this one). Like ssl, it
// deletes the certificate directory of every dropped or deleted domain.
type certCleanup struct{ certDir string }

func (c certCleanup) remove(domains []provisioner.DomainInfo) (*provisioner.Result, error) {
	for _, d := range domains {
		if err := os.RemoveAll(filepath.Join(c.certDir, d.Name)); err != nil {
			return nil, err
		}
	}
	return &provisioner.Result{}, nil
}

func (certCleanup) Name() string { return "ssl" }
func (c certCleanup) Provision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return c.remove(t.RemovedDomains)
}
func (c certCleanup) Deprovision(_ context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return c.remove(t.Domains)
}
func (certCleanup) Suspend(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}
func (c certCleanup) Resume(ctx context.Context, t *provisioner.TenantInfo) (*provisioner.Result, error) {
	return c.Provision(ctx, t)
}
func (certCleanup) Validate(context.Context) error { return nil }

func TestRestoredVhostRetainsCertificateUntilWebSucceeds(t *testing.T) {
	for _, operation := range []string{"drop domain", "delete tenant"} {
		t.Run(operation, func(t *testing.T) {
			configDir, certDir, domlogsDir := t.TempDir(), t.TempDir(), t.TempDir()
			logrotateDir := t.TempDir()
			tenant := &provisioner.TenantInfo{
				ID: "t1", Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: 1001,
				Domains: []provisioner.DomainInfo{{Name: "removed.example", SSLEnabled: true}},
			}
			pairDir := filepath.Join(certDir, "removed.example")
			_, err := provisioner.InstallCertPair(pairDir, []byte("test certificate"), []byte("test key"))
			require.NoError(t, err)
			web := nginx.NewProvisioner(configDir, "/run/phpanel", certDir, nil).
				WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)
			_, err = web.Provision(context.Background(), tenant)
			require.NoError(t, err)
			confPath := filepath.Join(configDir, "removed.example.conf")
			oldConfig, err := os.ReadFile(confPath)
			require.NoError(t, err)

			rejectRemoval := true
			exec := platform.NewMockExecutor()
			exec.Register("getent", platform.CmdResult{Stdout: "alice:x:1001:"}, nil)
			exec.Register("usermod", platform.CmdResult{}, nil)
			exec.Register("systemctl", platform.CmdResult{}, nil)
			exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
				_, statErr := os.Stat(confPath)
				if rejectRemoval && os.IsNotExist(statErr) {
					return platform.CmdResult{ExitCode: 1, Stderr: "config rejected after vhost removal"}, nil
				}
				return platform.CmdResult{}, nil
			})
			web = nginx.NewProvisioner(configDir, "/run/phpanel", certDir, platform.NewDebianProvider("debian", "13", exec)).
				WithLogrotateDir(logrotateDir).WithDomlogsDir(domlogsDir)
			registry := provisioner.NewRegistry()
			registry.Register(web)
			registry.Register(certCleanup{certDir: certDir})
			o := New(registry, t.TempDir(), false, true, false)
			kind, order := applyChain, provisionOrder
			var apply provisionFunc = func(p provisioner.Provisioner, ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
				return p.Provision(ctx, tenant)
			}
			if operation == "drop domain" {
				tenant.RemovedDomains, tenant.Domains = tenant.Domains, nil
			} else {
				kind, order = deleteChain, teardownOrder
				apply = func(p provisioner.Provisioner, ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
					return p.Deprovision(ctx, tenant)
				}
			}

			results, err := o.runProvisioners(context.Background(), tenant, apply, order, kind)
			require.NoError(t, err)
			require.Len(t, results, 2)
			assert.False(t, results[0].Success)
			assert.False(t, results[1].Success)
			require.NotEmpty(t, results[1].Errors)
			assert.Contains(t, results[1].Errors[0], "web")
			current, err := os.ReadFile(confPath)
			require.NoError(t, err)
			assert.Equal(t, oldConfig, current)
			assert.FileExists(t, filepath.Join(pairDir, "cert.pem"))
			assert.FileExists(t, filepath.Join(pairDir, "key.pem"))
			assert.FileExists(t, filepath.Join(logrotateDir, "phpanel-alice"))

			rejectRemoval = false
			results, err = o.runProvisioners(context.Background(), tenant, apply, order, kind)
			require.NoError(t, err)
			require.Len(t, results, 2)
			for _, result := range results {
				assert.True(t, result.Success, "%s: %v", result.Name, result.Errors)
			}
			assert.NoFileExists(t, confPath)
			assert.NoDirExists(t, pairDir)
			if operation == "delete tenant" {
				assert.NoFileExists(t, filepath.Join(logrotateDir, "phpanel-alice"))
			}
		})
	}
}
