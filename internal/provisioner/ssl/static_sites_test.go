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
		rulesPath: filepath.Join(staticDir, domain+".conf"),
		confPath:  filepath.Join(nginxDir, domain+".conf"),
	}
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
	s.web = nginx.NewProvisioner(nginxDir, "/run/phpanel", certDir, plat).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir).
		WithStaticDir(staticDir).
		WithStaticReleases(liveRelease{live: &nginx.LiveRelease{ID: "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11"}})
	s.tls = ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", plat).WithDomlogsDir(domlogsDir)
	if viaACME {
		ssl.UseStaticWebroots(t, filepath.Join(root, "static-acme"))
		store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
		// Before the helper, as the agent wires it.
		s.tls.SetStaticSites(s.web)
		s.tls.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
			Issuer:      &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM},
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
		s.tenant.Domains[0].CustomCert = certPEM
		s.tenant.Domains[0].CustomKey = keyPEM
		s.tls.SetStaticSites(s.web)
	}
	return s
}

func (s *staticTLS) pass(t *testing.T) {
	t.Helper()
	_, err := s.web.Provision(context.Background(), s.tenant)
	require.NoError(t, err)
	_, err = s.tls.Provision(context.Background(), s.tenant)
	require.NoError(t, err)
}

// TestTLSRewriteRestoresMissingStaticRules proves both TLS rewrite paths put
// a static site's missing rules file back before nginx -t sees the vhost
// that includes it, and render the vhost the web pass writes.
func TestTLSRewriteRestoresMissingStaticRules(t *testing.T) {
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		s := newStaticTLS(t, viaACME)
		s.pass(t)
		vhost, err := os.ReadFile(s.confPath)
		require.NoError(t, err)
		require.Contains(t, string(vhost), "listen 443 ssl;")
		require.Contains(t, string(vhost), "include "+s.rulesPath+";")
		rules, err := os.ReadFile(s.rulesPath)
		require.NoError(t, err)

		require.NoError(t, os.Remove(s.rulesPath))
		_, err = s.tls.Provision(context.Background(), s.tenant)
		require.NoError(t, err)
		restored, err := os.ReadFile(s.rulesPath)
		require.NoError(t, err, "the TLS rewrite puts the rules back")
		assert.Equal(t, string(rules), string(restored), "as the web pass last wrote them")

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
