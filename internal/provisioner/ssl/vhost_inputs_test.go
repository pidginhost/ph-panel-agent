package ssl_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// TestProvisionRejectsUnsafeVHostInputsBeforeCertInstall proves the SSL
// provisioner refuses a custom-certificate domain whose document root or
// alias could not be rendered safely before it installs the certificate or
// rewrites the vhost.
func TestProvisionRejectsUnsafeVHostInputsBeforeCertInstall(t *testing.T) {
	customCert, customKey := testCertPEM(t, "secure.example.com")
	tests := []struct {
		name       string
		domain     provisioner.DomainInfo
		wantDocErr bool
	}{
		{
			name:       "document root outside home",
			domain:     provisioner.DomainInfo{Name: "secure.example.com", DocumentRoot: "/etc"},
			wantDocErr: true,
		},
		{
			name:       "document root directive injection",
			domain:     provisioner.DomainInfo{Name: "secure.example.com", DocumentRoot: "public_html; include /etc/shadow"},
			wantDocErr: true,
		},
		{
			name:   "alias injection",
			domain: provisioner.DomainInfo{Name: "secure.example.com", Aliases: []string{"www.secure.example.com;"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			nginxDir := t.TempDir()
			p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)
			domain := tt.domain
			domain.SSLEnabled = true
			domain.CustomCert = customCert
			domain.CustomKey = customKey
			tenant := &provisioner.TenantInfo{
				ID: "t1", Username: "alice", HomeDir: "/home/alice",
				Domains: []provisioner.DomainInfo{domain},
			}

			_, err := p.Provision(context.Background(), tenant)

			require.Error(t, err)
			if tt.wantDocErr {
				require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot)
			} else {
				require.ErrorContains(t, err, "server alias")
			}
			assert.NoDirExists(t, filepath.Join(certDir, "secure.example.com"))
			entries, readErr := os.ReadDir(nginxDir)
			require.NoError(t, readErr)
			assert.Empty(t, entries, "no vhost may be written")
		})
	}
}

// TestACMEHelperRefusesHTTP01WebrootOutsideHome proves the HTTP-01 webroot
// map never carries a document root that escapes the tenant home: the
// helper reports the domain and never asks the CA for a certificate, so the
// root-run solver cannot write challenge files outside the home.
func TestACMEHelperRefusesHTTP01WebrootOutsideHome(t *testing.T) {
	certDir := t.TempDir()
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)

	var issued [][]string
	var webroots []map[string]solver.Webroot
	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		Issuer: issuerFunc(func(_ context.Context, domains []string, _ string) ([]byte, []byte, error) {
			issued = append(issued, domains)
			return nil, nil, assert.AnError
		}),
		BundleStore: bs,
		CertDir:     certDir,
		ConfigDir:   t.TempDir(),
		SocketDir:   t.TempDir(),
		SolverFor: func(_ string, _ string, roots map[string]solver.Webroot) challenge.Provider {
			webroots = append(webroots, roots)
			return nil
		},
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})
	tenant := &provisioner.TenantInfo{
		ID: "t-1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "escape.example.com", SSLEnabled: true, DocumentRoot: "/etc"},
		},
	}

	_, err = helper.Provision(context.Background(), tenant)

	require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot)
	assert.Contains(t, err.Error(), "escape.example.com")
	assert.Empty(t, issued, "the CA must not be asked for a domain with an unsafe webroot")
	assert.Empty(t, webroots, "no solver may be built with an unsafe webroot")
	assert.NoDirExists(t, filepath.Join(certDir, "escape.example.com"))
}
