package ssl_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// TestCustomCertificateRevertsWhenNginxRejectsIt proves a certificate
// install nginx rejects comes back out, certificate files and TLS vhost
// alike, so the rejected domain does not fail nginx -t for the whole node.
func TestCustomCertificateRevertsWhenNginxRejectsIt(t *testing.T) {
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: t.TempDir(), GID: testTenantGID(),
		Domains: []provisioner.DomainInfo{{Name: "rejected.example", SSLEnabled: true}},
	}
	web := nginx.NewProvisioner(nginxDir, "/run/phpanel", certDir, nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(domlogsDir)
	_, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)
	confPath := filepath.Join(nginxDir, "rejected.example.conf")
	httpOnly, err := os.ReadFile(confPath)
	require.NoError(t, err)

	exec := platform.NewMockExecutor()
	exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
		data, err := os.ReadFile(confPath)
		if err == nil && strings.Contains(string(data), "ssl_certificate") {
			return platform.CmdResult{ExitCode: 1, Stderr: "nginx: [emerg] cannot load certificate"}, nil
		}
		return platform.CmdResult{}, err
	})
	exec.Register("systemctl", platform.CmdResult{}, nil)
	tls := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", platform.NewDebianProvider("debian", "13", exec)).
		WithDomlogsDir(domlogsDir)
	tenant.Domains[0].CustomCert, tenant.Domains[0].CustomKey = testCertPEM(t, "rejected.example")

	_, err = tls.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "cannot load certificate")
	current, err := os.ReadFile(confPath)
	require.NoError(t, err)
	assert.Equal(t, string(httpOnly), string(current))
	assert.NoFileExists(t, filepath.Join(certDir, "rejected.example", "cert.pem"))
	assert.NoFileExists(t, filepath.Join(certDir, "rejected.example", "key.pem"))
	for _, rec := range exec.History() {
		assert.NotEqual(t, "systemctl", rec.Command, "a rejected config must not be reloaded")
	}
}

func TestCustomCertificateRevertKeepsRenewalState(t *testing.T) {
	for _, tc := range []struct {
		name       string
		rejectNew  bool
		rejectOld  bool
		wantOld    bool
		wantChecks int
	}{
		{name: "accepted", wantChecks: 1},
		{name: "reverted", rejectNew: true, wantOld: true, wantChecks: 2},
		{name: "already invalid", rejectNew: true, rejectOld: true, wantChecks: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const domain = "secure.example"
			certDir, configDir := t.TempDir(), t.TempDir()
			oldCert, oldKey := testCertPEM(t, domain)
			newCert, newKey := testCertPEM(t, domain)
			_, err := provisioner.InstallCertPair(filepath.Join(certDir, domain), oldCert, oldKey)
			require.NoError(t, err)
			store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, store.Close()) })
			bundles := acme.NewBundleStore(store)
			record := &acme.BundleRecord{
				BundleID: "previous", TenantID: "t1", TenantUsername: "alice",
				Domains: []string{domain, "other.example"}, ChallengeType: "dns-01", DNSProvider: "knot",
			}
			require.NoError(t, bundles.Put(record))
			certMu := &sync.Mutex{}
			checks := 0
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
				checks++
				// A competing install can prune the pair needed by the revert.
				unlocked := certMu.TryLock()
				if unlocked {
					certMu.Unlock()
				}
				assert.False(t, unlocked, "certificate swaps must stay locked through validation and restore")
				cert, readErr := os.ReadFile(filepath.Join(certDir, domain, "cert.pem"))
				if readErr != nil {
					return platform.CmdResult{}, readErr
				}
				old := bytes.Equal(cert, oldCert)
				if (old && tc.rejectOld) || (!old && tc.rejectNew) {
					return platform.CmdResult{ExitCode: 1, Stderr: "rejected certificate"}, nil
				}
				return platform.CmdResult{}, nil
			})
			exec.Register("systemctl", platform.CmdResult{}, nil)
			p := ssl.NewProvisioner(certDir, configDir, "/run/phpanel", platform.NewDebianProvider("debian", "13", exec)).
				WithDomlogsDir(preparedDomlogsDir(t, "alice"))
			p.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
				BundleStore: bundles, CertMu: certMu, Ready: func() bool { return false },
			}))
			tenant := &provisioner.TenantInfo{
				ID: "t1", Username: "alice", HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{{Name: domain, SSLEnabled: true, CustomCert: newCert, CustomKey: newKey}},
			}
			_, err = p.Provision(context.Background(), tenant)
			if tc.rejectNew {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tc.wantChecks, checks)
			current, err := bundles.Get(record.BundleID)
			require.NoError(t, err)
			wantCert := newCert
			if tc.wantOld {
				assert.Equal(t, record, current, "the restored certificate must retain its renewal record")
				wantCert = oldCert
			} else {
				assert.Nil(t, current)
			}
			cert, err := os.ReadFile(filepath.Join(certDir, domain, "cert.pem"))
			require.NoError(t, err)
			assert.Equal(t, wantCert, cert)
		})
	}
}
