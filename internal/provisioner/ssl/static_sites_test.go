package ssl_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/ssl"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type liveRelease struct{ live *nginx.LiveRelease }

func (r liveRelease) Live(context.Context, *provisioner.TenantInfo, string, string) (*nginx.LiveRelease, error) {
	return r.live, nil
}

// staticTLS runs the web and SSL provisioners for a static domain over a
// fake nginx whose nginx -t fails, as the real one does, when a vhost
// includes a rules file that does not exist.
type staticTLS struct {
	t         *testing.T
	viaACME   bool
	plat      platform.Platform
	certDir   string
	nginxDir  string
	domlogs   string
	staticDir string
	acmeBase  string
	unguard   func()
	certPEM   []byte
	keyPEM    []byte
	web       *nginx.Provisioner
	tls       *ssl.Provisioner
	tenant    *provisioner.TenantInfo
	rulesPath string
	confPath  string

	mu         sync.Mutex
	failReload bool
	reloads    int
	missing    []string
}

func newStaticTLS(t *testing.T, viaACME bool) *staticTLS {
	t.Helper()
	root := t.TempDir()
	nginxDir := filepath.Join(root, "nginx", "sites-enabled")
	certDir := filepath.Join(root, "certs")
	domlogsDir := filepath.Join(root, "domlogs")
	staticDir := filepath.Join(root, "static")
	homeDir := filepath.Join(root, "home", "alice")
	for _, dir := range []string{nginxDir, certDir, homeDir} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
	}
	const domain = "site.example"
	s := &staticTLS{
		t: t, viaACME: viaACME,
		certDir: certDir, nginxDir: nginxDir, domlogs: domlogsDir, staticDir: staticDir,
		acmeBase:  filepath.Join(root, "static-acme"),
		rulesPath: filepath.Join(staticDir, domain+".conf"),
		confPath:  filepath.Join(nginxDir, domain+".conf"),
	}
	t.Cleanup(func() { s.unguard() })
	t.Cleanup(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		assert.Empty(t, s.missing, "nginx -t must never find a static vhost without its rules file")
	})

	exec := platform.NewMockExecutor()
	exec.Register("getent", platform.CmdResult{Stdout: fmt.Sprintf("alice:x:%d:", testTenantGID())}, nil)
	exec.Register("usermod", platform.CmdResult{}, nil)
	exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		data, err := os.ReadFile(s.confPath)
		if os.IsNotExist(err) {
			return platform.CmdResult{}, nil
		}
		require.NoError(t, err)
		scanner := bufio.NewScanner(bytes.NewReader(data))
		for scanner.Scan() {
			include, ok := strings.CutPrefix(strings.TrimSpace(scanner.Text()), "include "+staticDir)
			if !ok {
				continue
			}
			path := staticDir + strings.TrimSuffix(include, ";")
			if _, err := os.Stat(path); err != nil {
				s.missing = append(s.missing, path)
				return platform.CmdResult{ExitCode: 1, Stderr: "open() " + path + " failed"}, nil
			}
		}
		return platform.CmdResult{}, nil
	})
	exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(args) > 0 && args[0] == "reload" {
			if s.failReload {
				return platform.CmdResult{ExitCode: 1, Stderr: "reload failed"}, nil
			}
			s.reloads++
		}
		return platform.CmdResult{}, nil
	})
	plat := platform.NewDebianProvider("debian", "13", exec)
	s.plat = plat

	certPEM, keyPEM := testCertPEM(t, domain)
	s.tenant = &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: homeDir, UID: testTenantUID(), GID: testTenantGID(),
		Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{{
			Name:         domain,
			SSLEnabled:   true,
			DocumentRoot: provisioner.StaticDocumentRoot(domain),
			StaticSite:   &provisioner.StaticSiteInfo{SPAMode: "auto", ReleaseID: "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11", Site: domain},
		}},
	}
	if !viaACME {
		s.tenant.Domains[0].CustomCert = certPEM
		s.tenant.Domains[0].CustomKey = keyPEM
	}
	s.certPEM, s.keyPEM = certPEM, keyPEM
	s.restart()
	return s
}

// restart builds both provisioners as a new agent process does, the web
// one guarding the node's nginx checks.
func (s *staticTLS) restart() {
	t := s.t
	if s.unguard != nil {
		s.unguard()
	}
	s.web = nginx.NewProvisioner(s.nginxDir, "/run/phpanel", s.certDir, s.plat).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(s.domlogs).
		WithStaticDir(s.staticDir).
		WithStaticReleases(liveRelease{live: &nginx.LiveRelease{ID: "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11", Config: redirectConfig(t)}})
	s.unguard = s.web.GuardStaticRules()
	s.restartTLS()
}

// restartTLS builds a new SSL provisioner; its ACME helper has no bundle
// yet, so it issues and rewrites the TLS vhost again.
func (s *staticTLS) restartTLS() {
	t, certPEM, keyPEM := s.t, s.certPEM, s.keyPEM
	s.tls = ssl.NewProvisioner(s.certDir, s.nginxDir, "/run/phpanel", s.plat).WithDomlogsDir(s.domlogs)
	if s.viaACME {
		ssl.UseStaticWebroots(t, s.acmeBase)
		store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
		// Before the helper, as the agent wires it.
		s.tls.SetStaticSites(s.web)
		s.tls.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
			Issuer:      &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM},
			BundleStore: acme.NewBundleStore(store),
			CertDir:     s.certDir,
			ConfigDir:   s.nginxDir,
			SocketDir:   "/run/phpanel",
			SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider {
				return nil
			},
			ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
				return "http-01", ""
			},
		}))
	} else {
		s.tls.SetStaticSites(s.web)
	}
}

func (s *staticTLS) pass(t *testing.T) {
	t.Helper()
	_, err := s.web.Provision(context.Background(), s.tenant)
	require.NoError(t, err)
	_, err = s.tls.Provision(context.Background(), s.tenant)
	require.NoError(t, err)
}

func redirectConfig(t *testing.T) *siteconfig.Config {
	t.Helper()
	c, err := siteconfig.Parse([]byte("[[redirects]]\nfrom = \"/old\"\nto = \"/new\"\n"))
	require.NoError(t, err)
	return c
}

// TestTLSRewriteRestoresMissingStaticRules proves both TLS rewrite paths put
// a static site's missing rules file back before nginx -t sees the vhost
// that includes it, with the rules last written or, after a restart, the
// rules without a file, and render the vhost the web pass writes.
func TestTLSRewriteRestoresMissingStaticRules(t *testing.T) {
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		for _, restart := range []bool{false, true} {
			s := newStaticTLS(t, viaACME)
			s.pass(t)
			vhost, err := os.ReadFile(s.confPath)
			require.NoError(t, err)
			require.Contains(t, string(vhost), "listen 443 ssl;")
			require.Contains(t, string(vhost), "include "+s.rulesPath+";")
			rules, err := os.ReadFile(s.rulesPath)
			require.NoError(t, err)
			require.Contains(t, string(rules), "return 301")
			if restart {
				s.restart()
			}
			s.rewriteTLS()

			require.NoError(t, os.Remove(s.rulesPath))
			_, err = s.tls.Provision(context.Background(), s.tenant)
			require.NoError(t, err)
			restored, err := os.ReadFile(s.rulesPath)
			require.NoError(t, err, "the TLS rewrite puts the rules back")
			if restart {
				assert.NotContains(t, string(restored), "return 301", "the rules without a file")
				assert.Contains(t, s.web.StaticStatus("site.example").Warning, "the site is served without its rules")
			} else {
				assert.Equal(t, string(rules), string(restored), "as the web pass last wrote them")
			}

			_, err = s.web.Provision(context.Background(), s.tenant)
			require.NoError(t, err)
			again, err := os.ReadFile(s.rulesPath)
			require.NoError(t, err)
			assert.Equal(t, string(rules), string(again), "the owner's pass brings the live version's rules back")
		}
	})
}

// TestTLSVHostWebAndSSLRenderAlike proves web and SSL render the static TLS
// vhost identically.
func TestTLSVHostWebAndSSLRenderAlike(t *testing.T) {
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		s := newStaticTLS(t, viaACME)
		s.pass(t)
		vhost, err := os.ReadFile(s.confPath)
		require.NoError(t, err)

		_, err = s.web.Provision(context.Background(), s.tenant)
		require.NoError(t, err)
		again, err := os.ReadFile(s.confPath)
		require.NoError(t, err)
		assert.Equal(t, string(vhost), string(again), "web and SSL render the static TLS vhost identically")
	})
}

// TestStaticLoadedAfterTLSReload proves a reload the SSL provisioner does
// counts for the web provisioner's static status.
func TestStaticLoadedAfterTLSReload(t *testing.T) {
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		s := newStaticTLS(t, viaACME)
		s.mu.Lock()
		s.failReload = true
		s.mu.Unlock()
		_, err := s.web.Provision(context.Background(), s.tenant)
		require.Error(t, err)
		status := s.web.StaticStatus("site.example")
		require.True(t, status.Configured)
		require.False(t, status.Loaded)

		s.mu.Lock()
		s.failReload = false
		s.mu.Unlock()
		_, err = s.tls.Provision(context.Background(), s.tenant)
		require.NoError(t, err)
		assert.True(t, s.web.StaticStatus("site.example").Loaded)
	})
}

// TestStaticLoadedOnlyAfterTheTLSReload proves a vhost that becomes static
// in a TLS rewrite is not loaded before a reload that contains it.
func TestStaticLoadedOnlyAfterTheTLSReload(t *testing.T) {
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		s := newStaticTLS(t, viaACME)
		static := s.tenant.Domains[0]
		plain := static
		plain.StaticSite, plain.DocumentRoot = nil, "public_html"
		s.tenant.Domains[0] = plain
		s.pass(t)
		require.False(t, s.web.StaticStatus("site.example").Configured)

		// The web pass that makes it static fails before any write; the
		// TLS rewrite writes the static vhost, and its reload fails.
		s.tenant.Domains[0] = static
		s.rewriteTLS()
		s.mu.Lock()
		s.failReload = true
		s.mu.Unlock()
		_, err := s.tls.Provision(context.Background(), s.tenant)
		require.Error(t, err)
		require.Contains(t, readFile(t, s.confPath), "include "+s.rulesPath+";")
		status := s.web.StaticStatus("site.example")
		assert.True(t, status.Configured)
		assert.False(t, status.Loaded, "the reload that contains it failed")

		s.mu.Lock()
		s.failReload = false
		s.mu.Unlock()
		_, err = s.tls.Provision(context.Background(), s.tenant)
		require.NoError(t, err)
		assert.True(t, s.web.StaticStatus("site.example").Loaded)
	})
}

// rewriteTLS makes the next SSL pass write the TLS vhost again: a new
// custom certificate, or a new ACME issuance.
func (s *staticTLS) rewriteTLS() {
	if s.viaACME {
		s.restartTLS()
		return
	}
	s.tenant.Domains[0].CustomCert, s.tenant.Domains[0].CustomKey = testCertPEM(s.t, "site.example")
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}
