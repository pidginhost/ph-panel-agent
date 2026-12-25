package ssl_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/ssl"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// movedDomain is x.example after it left account A, which still needs its old
// shared certificate record for y.example, and joined account B: B's vhost
// and certificate are on disk.
type movedDomain struct {
	p       *ssl.Provisioner
	bundles *acme.BundleStore
	vhost   string
	cert    string
	issue   error
}

func tenantWith(t *testing.T, id string, names ...string) *provisioner.TenantInfo {
	t.Helper()
	tenant := &provisioner.TenantInfo{ID: id, Username: "alice", HomeDir: t.TempDir()}
	for _, name := range names {
		tenant.Domains = append(tenant.Domains, provisioner.DomainInfo{Name: name, SSLEnabled: true, DocumentRoot: "public_html"})
	}
	return tenant
}

func newMovedDomain(t *testing.T) *movedDomain {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	certDir, configDir := t.TempDir(), t.TempDir()
	m := &movedDomain{
		bundles: acme.NewBundleStore(store),
		vhost:   filepath.Join(configDir, "x.example.conf"),
		cert:    filepath.Join(certDir, "x.example", "cert.pem"),
	}
	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		Issuer: issuerFunc(func(_ context.Context, names []string, _ string) ([]byte, []byte, error) {
			if m.issue != nil {
				return nil, nil, m.issue
			}
			cert, key := testCertPEM(t, names...)
			return cert, key, nil
		}),
		BundleStore:    m.bundles,
		CertDir:        certDir,
		ConfigDir:      configDir,
		SocketDir:      t.TempDir(),
		SolverFor:      func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) { return "http-01", "" },
	})
	m.p = ssl.NewProvisioner(certDir, configDir, t.TempDir(), nil).WithDomlogsDir(preparedDomlogsDir(t, "alice"))
	m.p.SetACMEHelper(helper)

	_, err = m.p.Provision(t.Context(), tenantWith(t, "A", "x.example", "y.example"))
	require.NoError(t, err)

	// A drops x.example; the web stage withdraws its vhost first.
	require.NoError(t, os.Remove(m.vhost))
	m.issue = errors.New("CA refused")
	dropped := tenantWith(t, "A", "y.example")
	dropped.RemovedDomains = []provisioner.DomainInfo{{Name: "x.example", SSLEnabled: true}}
	_, err = m.p.Provision(t.Context(), dropped)
	require.Error(t, err)
	require.NoFileExists(t, m.cert, "the pass that drops a domain removes its certificate")

	m.issue = nil
	_, err = m.p.Provision(t.Context(), tenantWith(t, "B", "x.example"))
	require.NoError(t, err)
	require.FileExists(t, m.vhost)
	require.FileExists(t, m.cert)
	m.issue = errors.New("CA refused")
	return m
}

func TestCertificateOfMovedDomainSurvivesFormerOwner(t *testing.T) {
	removed := []provisioner.DomainInfo{{Name: "x.example", SSLEnabled: true}}
	for name, pass := range map[string]func(*movedDomain) error{
		"later pass with the old shared record": func(m *movedDomain) error {
			_, err := m.p.Provision(t.Context(), tenantWith(t, "A", "y.example"))
			return err
		},
		"repeated removal": func(m *movedDomain) error {
			tenant := tenantWith(t, "A", "y.example")
			tenant.RemovedDomains = removed
			_, err := m.p.Provision(t.Context(), tenant)
			return err
		},
		"repeated removal while suspended": func(m *movedDomain) error {
			tenant := tenantWith(t, "A", "y.example")
			tenant.RemovedDomains = removed
			_, err := m.p.Suspend(t.Context(), tenant)
			return err
		},
		"retried account deletion": func(m *movedDomain) error {
			_, err := m.p.Deprovision(t.Context(), tenantWith(t, "A", "x.example", "y.example"))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMovedDomain(t)
			_ = pass(m)
			assert.FileExists(t, m.cert, "the vhost of the new owner still names this certificate")
		})
	}
}

// Files left by a pass that failed before the certificate stage still go,
// because no later pass sees the removal.
func TestObsoleteRecordStillRemovesUnusedCertificate(t *testing.T) {
	m := newMovedDomain(t)
	require.NoError(t, os.Remove(m.vhost))
	_, _ = m.p.Provision(t.Context(), tenantWith(t, "A", "y.example"))
	assert.NoFileExists(t, m.cert)
}

func TestObsoleteRecordRespectsTLSVhostWhenFormerAccountDisablesTLS(t *testing.T) {
	m := newMovedDomain(t)
	old := tenantWith(t, "A", "x.example")
	old.Domains[0].SSLEnabled = false
	_, err := m.p.Provision(t.Context(), old)
	require.NoError(t, err)
	assert.FileExists(t, m.cert)
}

func TestDisabledTLSRemovesUnreferencedCertificate(t *testing.T) {
	m := newMovedDomain(t)
	tenant := tenantWith(t, "B", "x.example")
	tenant.Domains[0].SSLEnabled = false
	require.NoError(t, os.WriteFile(m.vhost, []byte("server { listen 80; }"), 0o600))
	_, err := m.p.Provision(t.Context(), tenant)
	require.NoError(t, err)
	assert.NoFileExists(t, m.cert)
}
