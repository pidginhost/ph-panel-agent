package ssl_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
)

func TestProvisionForgetsObsoleteBackoffAfterCertificateFailure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		wantErr string
	}{
		{"certificate write", "write private key"},
		{"vhost render", "render tls vhost"},
		{"vhost write", "write tls vhost"},
		{"reload", "reload nginx"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBackoffFixture(t)
			tenant := f.tenant(t, "custom.example.com", "disabled.example.com", "managed.example.com")
			tenant.Domains[0].CustomCert, tenant.Domains[0].CustomKey = testCertPEM(t, "custom.example.com")
			tenant.Domains[1].SSLEnabled = false
			for _, domain := range []string{"removed.example.com", "disabled.example.com", "custom.example.com", "managed.example.com"} {
				require.NoError(t, f.bundles.PutIssueFailure(&acme.IssueFailure{
					TenantID: tenant.ID, Domain: domain, Failures: 1, NextAttempt: f.now.Add(time.Hour),
				}))
			}
			other := &acme.IssueFailure{TenantID: "other", Domain: "removed.example.com", Failures: 1}
			require.NoError(t, f.bundles.PutIssueFailure(other))

			exec := platform.NewMockExecutor()
			exec.Register("nginx", platform.CmdResult{}, nil)
			reloadErr := errors.New("reload unavailable")
			exec.Register("systemctl", platform.CmdResult{}, reloadErr)
			p := ssl.NewProvisioner(f.cfg.CertDir, f.cfg.ConfigDir, f.cfg.SocketDir,
				platform.NewDebianProvider("debian", "13", exec)).WithDomlogsDir(f.cfg.DomlogsDir)
			p.SetBundleStore(f.bundles)
			switch tc.name {
			case "certificate write":
				require.NoError(t, os.MkdirAll(filepath.Join(f.cfg.CertDir, "custom.example.com", "key.pem"), 0o700))
			case "vhost render":
				tenant.Domains[0].ErrorPages = []provisioner.ErrorPageInfo{{StatusCode: 418, Content: "invalid"}}
			case "vhost write":
				require.NoError(t, os.Mkdir(filepath.Join(f.cfg.ConfigDir, "custom.example.com.conf"), 0o700))
			}

			_, err := p.Provision(context.Background(), tenant)
			require.ErrorContains(t, err, tc.wantErr)
			if tc.name == "reload" {
				assert.ErrorIs(t, err, reloadErr)
			}
			for _, domain := range []string{"removed.example.com", "disabled.example.com", "custom.example.com"} {
				failure, err := f.bundles.GetIssueFailure(tenant.ID, domain)
				require.NoError(t, err)
				assert.Nil(t, failure, "obsolete retry state for %s must not survive a failed pass", domain)
			}
			managed, err := f.bundles.GetIssueFailure(tenant.ID, "managed.example.com")
			require.NoError(t, err)
			require.NotNil(t, managed, "still-managed domains must keep their backoff")
			assert.Equal(t, f.now.Add(time.Hour), managed.NextAttempt)
			otherAfter, err := f.bundles.GetIssueFailure(other.TenantID, other.Domain)
			require.NoError(t, err)
			assert.Equal(t, other, otherAfter, "cleanup must be tenant-scoped")
		})
	}
}

func TestProvisionReportsCertificateAndBackoffCleanupErrors(t *testing.T) {
	f := newBackoffFixture(t)
	tenant := f.tenant(t, "custom.example.com")
	tenant.Domains[0].CustomCert, tenant.Domains[0].CustomKey = testCertPEM(t, "custom.example.com")
	p := ssl.NewProvisioner(f.cfg.CertDir, f.cfg.ConfigDir, f.cfg.SocketDir, nil).WithDomlogsDir(f.cfg.DomlogsDir)
	p.SetBundleStore(f.bundles)
	require.NoError(t, os.MkdirAll(filepath.Join(f.cfg.CertDir, "custom.example.com", "key.pem"), 0o700))
	require.NoError(t, f.store.Close())

	_, err := p.Provision(context.Background(), tenant)
	assert.ErrorContains(t, err, "write private key")
	assert.ErrorContains(t, err, "list issuance backoff")
}
