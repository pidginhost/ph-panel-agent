package ssl_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

// TestTLSRewriteKeepsSymlinkGuard proves both SSL vhost rewrite paths
// (custom certificate and post-issuance ACME) keep the cross-owner symlink
// guard in the HTTPS server block, and that the web provisioner renders the
// very same bytes once the certificate exists, so neither provisioner can
// drop the guard the other wrote.
func TestTLSRewriteKeepsSymlinkGuard(t *testing.T) {
	customCert, customKey := testCertPEM(t, "guard.example")
	for _, viaACME := range []bool{false, true} {
		name := "custom certificate"
		if viaACME {
			name = "acme helper"
		}
		t.Run(name, func(t *testing.T) {
			certDir := t.TempDir()
			nginxDir := t.TempDir()
			domlogsDir := filepath.Join(t.TempDir(), "domlogs")
			homeDir := t.TempDir()
			tenant := &provisioner.TenantInfo{
				ID: "t1", Username: "alice", HomeDir: homeDir, GID: testTenantGID(),
				Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
				Domains: []provisioner.DomainInfo{{Name: "guard.example", SSLEnabled: true}},
			}
			web := nginx.NewProvisioner(nginxDir, "/run/phpanel", certDir, nil).
				WithLogrotateDir(t.TempDir()).
				WithDomlogsDir(domlogsDir)
			_, err := web.Provision(context.Background(), tenant)
			require.NoError(t, err)

			tls := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).
				WithDomlogsDir(domlogsDir)
			if viaACME {
				store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
				require.NoError(t, err)
				defer store.Close()
				tls.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
					Issuer:      &acme.MockIssuer{CertPEM: customCert, KeyPEM: customKey},
					BundleStore: acme.NewBundleStore(store),
					CertDir:     certDir,
					ConfigDir:   nginxDir,
					SocketDir:   "/run/phpanel",
					SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider {
						return nil
					},
					ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
						return "http-01", ""
					},
				}))
			} else {
				tenant.Domains[0].CustomCert = customCert
				tenant.Domains[0].CustomKey = customKey
			}
			_, err = tls.Provision(context.Background(), tenant)
			require.NoError(t, err)

			confPath := filepath.Join(nginxDir, "guard.example.conf")
			rewritten, err := os.ReadFile(confPath)
			require.NoError(t, err)
			conf := string(rewritten)
			guard := "\n    disable_symlinks if_not_owner from=" + homeDir + ";\n"
			tlsStart := strings.Index(conf, "listen 443 ssl;")
			require.GreaterOrEqual(t, tlsStart, 0, "vhost was not rewritten for TLS:\n%s", conf)
			assert.Contains(t, conf[tlsStart:], guard, "HTTPS server block must refuse cross-owner symlinks")
			assert.Equal(t, 1, strings.Count(conf, "disable_symlinks"),
				"only the HTTPS block serves files; the port 80 block redirects")

			_, err = web.Provision(context.Background(), tenant)
			require.NoError(t, err)
			rerendered, err := os.ReadFile(confPath)
			require.NoError(t, err)
			assert.Equal(t, conf, string(rerendered), "web and SSL must render the TLS vhost identically")
		})
	}
}
