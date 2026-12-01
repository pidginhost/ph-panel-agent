package ssl_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/domlogs"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

var (
	fakeCert = []byte("-----BEGIN CERTIFICATE-----\nfakecert\n-----END CERTIFICATE-----\n")
	fakeKey  = []byte("-----BEGIN PRIVATE KEY-----\nfakekey\n-----END PRIVATE KEY-----\n")
)

func TestSSLProvisionerName(t *testing.T) {
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)
	assert.Equal(t, "ssl", p.Name())
}

func TestInstallCustomCert(t *testing.T) {
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)

	err := p.InstallCertificate(context.Background(), "example.com", fakeCert, fakeKey)
	require.NoError(t, err)

	certPath := filepath.Join(certDir, "example.com", "cert.pem")
	keyPath := filepath.Join(certDir, "example.com", "key.pem")

	// Verify cert.pem exists and has correct permissions (0644)
	certInfo, err := os.Stat(certPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0644), certInfo.Mode().Perm())

	// Verify key.pem exists and has correct permissions (0640)
	keyInfo, err := os.Stat(keyPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0640), keyInfo.Mode().Perm())

	// Verify file contents
	certData, err := os.ReadFile(certPath)
	require.NoError(t, err)
	assert.Equal(t, fakeCert, certData)

	keyData, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	assert.Equal(t, fakeKey, keyData)
}

func TestGetCertificateInfo(t *testing.T) {
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)
	ctx := context.Background()

	t.Run("nil for missing cert", func(t *testing.T) {
		info, err := p.GetCertificateInfo(ctx, "missing.example.com")
		require.NoError(t, err)
		assert.Nil(t, info)
	})

	t.Run("nil when only cert.pem exists", func(t *testing.T) {
		domain := "onlycert.example.com"
		domainDir := filepath.Join(certDir, domain)
		require.NoError(t, os.MkdirAll(domainDir, 0755))
		require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), fakeCert, 0644))

		info, err := p.GetCertificateInfo(ctx, domain)
		require.NoError(t, err)
		assert.Nil(t, info)
	})

	t.Run("non-nil when both files exist", func(t *testing.T) {
		domain := "both.example.com"
		domainDir := filepath.Join(certDir, domain)
		require.NoError(t, os.MkdirAll(domainDir, 0755))
		require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), fakeCert, 0644))
		require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), fakeKey, 0640))

		info, err := p.GetCertificateInfo(ctx, domain)
		require.NoError(t, err)
		require.NotNil(t, info)
		assert.Equal(t, domain, info.Domain)
		assert.Equal(t, filepath.Join(certDir, domain, "cert.pem"), info.CertPath)
		assert.Equal(t, filepath.Join(certDir, domain, "key.pem"), info.KeyPath)
	})
}

func TestProvisionInstallsCustomCerts(t *testing.T) {
	customCert, customKey := testCertPEM(t, "secure.example.com")
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).WithDomlogsDir(domlogsDir)
	ctx := context.Background()

	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{
			{
				Name:       "secure.example.com",
				SSLEnabled: true,
				CustomCert: customCert,
				CustomKey:  customKey,
				PHPVersion: "8.3",
			},
		},
	}

	result, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.Contains(t, result.Messages, "custom cert installed: secure.example.com")

	// Verify cert files were installed
	certPath := filepath.Join(certDir, "secure.example.com", "cert.pem")
	keyPath := filepath.Join(certDir, "secure.example.com", "key.pem")
	assert.FileExists(t, certPath)
	assert.FileExists(t, keyPath)

	// Verify the vhost conf was written with SSL directives
	confPath := filepath.Join(nginxDir, "secure.example.com.conf")
	assert.FileExists(t, confPath)

	confData, err := os.ReadFile(confPath)
	require.NoError(t, err)
	confStr := string(confData)

	assert.True(t, strings.Contains(confStr, "listen 443 ssl"), "vhost should contain listen 443 ssl")
	assert.True(t, strings.Contains(confStr, "ssl_certificate"), "vhost should contain ssl_certificate directive")
	assert.True(t, strings.Contains(confStr, "return 301 https://"), "vhost should redirect HTTP to HTTPS")
	assert.Contains(t, confStr, "fastcgi_pass unix:/run/phpanel/alice/alice.php-8.3.sock;",
		"custom-certificate rewrites must preserve per-domain PHP routing")
}

func TestProvisionCustomCertificateReplacesVhostSymlinkWithoutFollowingIt(t *testing.T) {
	customCert, customKey := testCertPEM(t, "secure.example.com")
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.conf")
	require.NoError(t, os.WriteFile(outside, []byte("operator-owned\n"), 0600))
	confPath := filepath.Join(nginxDir, "secure.example.com.conf")
	require.NoError(t, os.Symlink(outside, confPath))
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).WithDomlogsDir(domlogsDir)
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{
			Name:       "secure.example.com",
			SSLEnabled: true,
			CustomCert: customCert,
			CustomKey:  customKey,
		}},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	outsideBody, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "operator-owned\n", string(outsideBody))
	info, err := os.Lstat(confPath)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "managed vhost must replace a destination symlink")
}

func TestProvisionRejectsWAFVHostWithoutPreparedRules(t *testing.T) {
	customCert, customKey := testCertPEM(t, "guarded.example")
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	modsecDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).
		WithModsecDir(modsecDir)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  "/home/alice",
		Domains: []provisioner.DomainInfo{{
			Name:       "guarded.example",
			SSLEnabled: true,
			WAFMode:    provisioner.WAFModeOn,
			CustomCert: customCert,
			CustomKey:  customKey,
		}},
	}
	confPath := filepath.Join(nginxDir, "guarded.example.conf")
	require.NoError(t, os.WriteFile(confPath, []byte("known-good vhost\n"), 0644))

	_, err := p.Provision(context.Background(), tenant)

	require.ErrorContains(t, err, "WAF")
	assert.NoDirExists(t, filepath.Join(certDir, "guarded.example"),
		"WAF preflight must run before certificate or vhost mutation")
	conf, readErr := os.ReadFile(confPath)
	require.NoError(t, readErr)
	assert.Equal(t, "known-good vhost\n", string(conf))
}

func TestProvisionRejectsUnsafeVhostNameWhenWAFIsOff(t *testing.T) {
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{
			Name:       "bad;include",
			SSLEnabled: true,
			CustomCert: fakeCert,
			CustomKey:  fakeKey,
		}},
	}

	_, err := p.Provision(context.Background(), tenant)

	require.ErrorContains(t, err, "invalid WAF domain name")
	assert.NoDirExists(t, filepath.Join(certDir, "bad;include"))
	assert.NoFileExists(t, filepath.Join(nginxDir, "bad;include.conf"))
}

func TestProvisionPreservesPreparedWAFWhenInstallingCustomCertificate(t *testing.T) {
	customCert, customKey := testCertPEM(t, "guarded.example")
	// Shared with the web provisioner, which prepares the tenant log dir.
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	modsecDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(modsecDir, ".ready"), []byte("phpanel-waf-v1\n"), 0644))
	for _, name := range []string{"modsecurity.conf", "crs.conf", "csm-pack.conf"} {
		require.NoError(t, os.WriteFile(filepath.Join(modsecDir, name), []byte("present\n"), 0644))
	}
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains: []provisioner.DomainInfo{{
			Name:       "guarded.example",
			SSLEnabled: true,
			WAFMode:    provisioner.WAFModeOn,
		}},
	}
	web := nginx.NewProvisioner(nginxDir, "/run/phpanel", certDir, nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(domlogsDir).
		WithModsecDir(modsecDir)
	_, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenant.Domains[0].CustomCert = customCert
	tenant.Domains[0].CustomKey = customKey
	tls := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).WithDomlogsDir(domlogsDir).
		WithModsecDir(modsecDir)
	_, err = tls.Provision(context.Background(), tenant)
	require.NoError(t, err)

	conf, err := os.ReadFile(filepath.Join(nginxDir, "guarded.example.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(conf), "listen 443 ssl")
	assert.Contains(t, string(conf), "modsecurity on;")
	assert.Contains(t, string(conf), filepath.Join(modsecDir, "domains", "guarded.example.conf"))
}

func TestSetACMEHelperUsesProvisionerModsecDir(t *testing.T) {
	// Shared with the web provisioner, which prepares the tenant log dir.
	domlogsDir := filepath.Join(t.TempDir(), "domlogs")
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	modsecDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(modsecDir, ".ready"), []byte("phpanel-waf-v1\n"), 0644))
	for _, name := range []string{"modsecurity.conf", "crs.conf", "csm-pack.conf"} {
		require.NoError(t, os.WriteFile(filepath.Join(modsecDir, name), []byte("present\n"), 0644))
	}
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{
			Name: "guarded.example", SSLEnabled: true, WAFMode: provisioner.WAFModeOn,
		}},
	}
	web := nginx.NewProvisioner(nginxDir, "/run/phpanel", certDir, nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(domlogsDir).
		WithModsecDir(modsecDir)
	_, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)

	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	tls := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).WithDomlogsDir(domlogsDir).
		WithModsecDir(modsecDir)
	tls.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir:  domlogsDir,
		Issuer:      &acme.MockIssuer{CertPEM: fakeCert, KeyPEM: fakeKey},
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

	_, err = tls.Provision(context.Background(), tenant)
	require.NoError(t, err)

	conf, err := os.ReadFile(filepath.Join(nginxDir, "guarded.example.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(conf), filepath.Join(modsecDir, "domains", "guarded.example.conf"))
}

// TestTLSRewriteKeepsTenantLogsInDomlogs proves both SSL vhost rewrite
// paths (custom certificate and post-issuance ACME) keep nginx logging
// into the web provisioner's domlogs tree rather than the tenant home.
func TestTLSRewriteKeepsTenantLogsInDomlogs(t *testing.T) {
	customCert, customKey := testCertPEM(t, "logs.example")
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
				Domains: []provisioner.DomainInfo{{Name: "logs.example", SSLEnabled: true}},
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

			conf, err := os.ReadFile(filepath.Join(nginxDir, "logs.example.conf"))
			require.NoError(t, err)
			assert.Contains(t, string(conf), "listen 443 ssl")
			assert.Contains(t, string(conf), "access_log "+filepath.Join(domlogsDir, "alice", "logs.example-access.log")+";")
			assert.Contains(t, string(conf), "error_log  "+filepath.Join(domlogsDir, "alice", "logs.example-error.log")+";")
			assert.NotContains(t, string(conf), filepath.Join(homeDir, "logs"))
		})
	}
}

// TestTLSRewriteRequiresPreparedTenantLogDir proves the SSL provisioner
// never writes a vhost whose log paths point at a tenant log dir the web
// provisioner has not prepared: nginx -t would then fail for every tenant
// on the host.
func TestTLSRewriteRequiresPreparedTenantLogDir(t *testing.T) {
	customCert, customKey := testCertPEM(t, "logs.example")
	for _, defect := range []string{"missing", "writable", "symlinked base", "planted log"} {
		t.Run(defect, func(t *testing.T) {
			certDir := t.TempDir()
			nginxDir := t.TempDir()
			domlogsDir := filepath.Join(t.TempDir(), "domlogs")
			if defect != "missing" {
				dir, err := domlogs.EnsureTenantDir(domlogsDir, "alice", -1)
				require.NoError(t, err)
				switch defect {
				case "writable":
					require.NoError(t, os.Chmod(dir, 0777))
				case "symlinked base":
					require.NoError(t, os.Rename(domlogsDir, domlogsDir+"-real"))
					require.NoError(t, os.Symlink(domlogsDir+"-real", domlogsDir))
				case "planted log":
					require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "victim"), filepath.Join(dir, "logs.example-access.log")))
				}
			}
			confPath := filepath.Join(nginxDir, "logs.example.conf")
			require.NoError(t, os.WriteFile(confPath, []byte("previous\n"), 0o644))
			tenant := &provisioner.TenantInfo{
				ID: "t1", Username: "alice", HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{{Name: "logs.example", SSLEnabled: true, CustomCert: customCert, CustomKey: customKey}},
			}
			tls := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).WithDomlogsDir(domlogsDir)
			_, err := tls.Provision(context.Background(), tenant)
			require.Error(t, err)
			body, readErr := os.ReadFile(confPath)
			require.NoError(t, readErr)
			assert.Equal(t, "previous\n", string(body))
			assert.NoDirExists(t, filepath.Join(certDir, "logs.example"))
		})
	}
}

func TestProvisionRejectsStaleWAFModeBeforeTLSRewrite(t *testing.T) {
	customCert, customKey := testCertPEM(t, "guarded.example")
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	modsecDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(modsecDir, ".ready"), []byte("phpanel-waf-v1\n"), 0644))
	for _, name := range []string{"modsecurity.conf", "crs.conf", "csm-pack.conf"} {
		require.NoError(t, os.WriteFile(filepath.Join(modsecDir, name), []byte("present\n"), 0644))
	}
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  t.TempDir(),
		Domains: []provisioner.DomainInfo{{
			Name: "guarded.example", WAFMode: provisioner.WAFModeOn,
		}},
	}
	web := nginx.NewProvisioner(nginxDir, "/run/phpanel", certDir, nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).
		WithModsecDir(modsecDir)
	_, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)
	confPath := filepath.Join(nginxDir, "guarded.example.conf")
	before, err := os.ReadFile(confPath)
	require.NoError(t, err)

	tenant.Domains[0].WAFMode = provisioner.WAFModeDetect
	tenant.Domains[0].SSLEnabled = true
	tenant.Domains[0].CustomCert = customCert
	tenant.Domains[0].CustomKey = customKey
	tls := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil).
		WithModsecDir(modsecDir)
	_, err = tls.Provision(context.Background(), tenant)

	require.ErrorContains(t, err, "do not match the requested mode")
	after, readErr := os.ReadFile(confPath)
	require.NoError(t, readErr)
	assert.Equal(t, before, after)
	assert.NoDirExists(t, filepath.Join(certDir, "guarded.example"))
}

func TestProvisionRejectsPartialCustomCertificate(t *testing.T) {
	tests := []struct {
		name string
		cert []byte
		key  []byte
	}{
		{name: "certificate without key", cert: fakeCert},
		{name: "key without certificate", key: fakeKey},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
			result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Domains: []provisioner.DomainInfo{{
					Name: "partial.example.com", SSLEnabled: true, CustomCert: tt.cert, CustomKey: tt.key,
				}},
			})

			require.Error(t, err)
			assert.Nil(t, result)
			assert.Contains(t, err.Error(), "certificate and key must both be provided")
			assert.NoDirExists(t, filepath.Join(certDir, "partial.example.com"))
		})
	}
}

func TestProvisionSurfacesCertificateLookupErrors(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "cert root is a file"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			certDir := filepath.Join(root, "certs")
			require.NoError(t, os.WriteFile(certDir, []byte("not a directory"), 0600))

			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
			result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  "/home/alice",
				Domains:  []provisioner.DomainInfo{{Name: "lookup.example.com", SSLEnabled: true}},
			})

			require.Error(t, err)
			assert.Nil(t, result)
			assert.Contains(t, err.Error(), "inspect certificate")
		})
	}
}

func TestProvisionSkipsNonSSLDomains(t *testing.T) {
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)
	ctx := context.Background()

	tenant := &provisioner.TenantInfo{
		ID:       "t2",
		Username: "bob",
		HomeDir:  "/home/bob",
		Domains: []provisioner.DomainInfo{
			{
				Name:       "plain.example.com",
				SSLEnabled: false,
			},
		},
	}

	result, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed)
	assert.Empty(t, result.Messages)
}

func TestProvisionACMEPending(t *testing.T) {
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)
	ctx := context.Background()

	tenant := &provisioner.TenantInfo{
		ID:       "t3",
		Username: "carol",
		HomeDir:  "/home/carol",
		Domains: []provisioner.DomainInfo{
			{
				Name:       "pending.example.com",
				SSLEnabled: true,
				// No CustomCert/CustomKey — ACME pending
			},
		},
	}

	result, err := p.Provision(ctx, tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed)
	assert.Contains(t, result.Messages, "cert needed (ACME pending): pending.example.com")
}

// The agent builds the ACME helper at startup even when no ACME email is
// configured yet, so a later SetFleetConfig push can enable issuance without
// a restart. Until then the helper must behave as if ACME were absent.
func TestProvisionWaitsForACMEReady(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	var ready bool
	var calls int
	helper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		Issuer: issuerFunc(func(context.Context, []string, string) ([]byte, []byte, error) {
			calls++
			return nil, nil, assert.AnError
		}),
		Ready:       func() bool { return ready },
		BundleStore: acme.NewBundleStore(store),
		CertDir:     t.TempDir(),
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider {
			return nil
		},
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	})
	p := ssl.NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil)
	p.SetACMEHelper(helper)
	tenant := &provisioner.TenantInfo{
		ID: "t-ready", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{Name: "ready.example.com", SSLEnabled: true}},
	}

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Contains(t, result.Messages, "cert needed (ACME pending): ready.example.com")
	assert.Zero(t, calls, "no issuance before an ACME email is configured")

	ready = true
	_, err = p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "ACME provision")
	assert.NotZero(t, calls, "issuance starts once the helper is ready")
}

func TestProvisionPreservesPartialACMEResultOnFailure(t *testing.T) {
	certDir := t.TempDir()
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)
	goodCert, goodKey := testCertPEM(t, "good-wrapper.example.com")

	helper := newFailableHelper(t, certDir, bs, func(_ context.Context, domains []string, _ string) ([]byte, []byte, error) {
		for _, domain := range domains {
			if domain == "bad-wrapper.example.com" {
				return nil, nil, assert.AnError
			}
		}
		return goodCert, goodKey, nil
	})
	p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
	p.SetACMEHelper(helper)

	result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
		ID: "t-1", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "good-wrapper.example.com", SSLEnabled: true},
			{Name: "bad-wrapper.example.com", SSLEnabled: true},
		},
	})

	require.Error(t, err)
	require.NotNil(t, result)
	assert.Equal(t, 1, result.Changed)
	assert.FileExists(t, filepath.Join(certDir, "good-wrapper.example.com", "cert.pem"))
}

func TestProvisionReportsACMEAndReloadFailures(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "partial issuance followed by reload failure"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			bs := acme.NewBundleStore(store)
			goodCert, goodKey := testCertPEM(t, "good-errors.example.com")

			helper := newFailableHelper(t, certDir, bs, func(_ context.Context, domains []string, _ string) ([]byte, []byte, error) {
				for _, domain := range domains {
					if domain == "bad-errors.example.com" {
						return nil, nil, errors.New("issuance failed")
					}
				}
				return goodCert, goodKey, nil
			})
			exec := platform.NewMockExecutor()
			exec.Register("nginx", platform.CmdResult{}, nil)
			exec.Register("systemctl", platform.CmdResult{}, errors.New("reload failed"))
			plat := platform.NewDebianProvider("debian", "13", exec)
			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), plat)
			p.SetACMEHelper(helper)

			result, err := p.Provision(context.Background(), &provisioner.TenantInfo{
				ID: "t-errors", Username: "alice", HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{
					{Name: "good-errors.example.com", SSLEnabled: true},
					{Name: "bad-errors.example.com", SSLEnabled: true},
				},
			})

			require.Error(t, err)
			require.NotNil(t, result)
			assert.Equal(t, 1, result.Changed)
			assert.ErrorContains(t, err, "ACME provision")
			assert.ErrorContains(t, err, "issuance failed")
			assert.ErrorContains(t, err, "reload after ACME")
			assert.ErrorContains(t, err, "reload failed")
		})
	}
}

func TestProvisionRetriesFailedACMEReloadAfterCertificatesConverge(t *testing.T) {
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	tests := []struct {
		name string
	}{
		{name: "reload failure remains pending across reconcile"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			bs := acme.NewBundleStore(store)
			certPEM, keyPEM := testCertPEM(t, "retry-reload.example.com")

			var issueCalls int
			helper := newFailableHelper(t, certDir, bs, func(_ context.Context, _ []string, _ string) ([]byte, []byte, error) {
				issueCalls++
				return certPEM, keyPEM, nil
			})
			exec := platform.NewMockExecutor()
			exec.Register("nginx", platform.CmdResult{}, nil)
			var reloadCalls int
			exec.RegisterFunc("systemctl", func(_ []string) (platform.CmdResult, error) {
				reloadCalls++
				if reloadCalls == 1 {
					return platform.CmdResult{}, errors.New("reload failed")
				}
				return platform.CmdResult{}, nil
			})
			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), platform.NewDebianProvider("debian", "13", exec)).WithDomlogsDir(domlogsDir)
			p.SetACMEHelper(helper)
			tenant := &provisioner.TenantInfo{
				ID: "t-reload", Username: "alice", HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{{Name: "retry-reload.example.com", SSLEnabled: true}},
			}

			first, err := p.Provision(context.Background(), tenant)
			require.Error(t, err)
			require.NotNil(t, first)
			assert.ErrorContains(t, err, "reload failed")
			assert.Equal(t, 1, issueCalls)

			second, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			require.NotNil(t, second)
			assert.Zero(t, second.Changed, "a reload retry must not reissue an already valid certificate")
			assert.Equal(t, 1, issueCalls, "the retry must reuse the converged certificate")
			assert.Equal(t, 2, reloadCalls, "the failed reload must be retried on the next reconcile")
		})
	}
}

func TestProvisionReloadsWhenACMEOnlyRewritesVhost(t *testing.T) {
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	tests := []struct {
		name string
	}{
		{name: "valid certificate with stale vhost"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			configDir := t.TempDir()
			domain := "vhost-reload.example.com"
			certPEM, keyPEM := testCertPEM(t, domain)

			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			bs := acme.NewBundleStore(store)
			require.NoError(t, bs.Put(&acme.BundleRecord{
				BundleID: acme.BundleID("t-vhost", "http-01", "", []string{domain}),
				TenantID: "t-vhost", TenantUsername: "alice", Domains: []string{domain},
				ChallengeType: "http-01", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(90 * 24 * time.Hour),
			}))

			exec := platform.NewMockExecutor()
			exec.Register("nginx", platform.CmdResult{}, nil)
			var reloadCalls int
			exec.RegisterFunc("systemctl", func(_ []string) (platform.CmdResult, error) {
				reloadCalls++
				return platform.CmdResult{}, nil
			})
			p := ssl.NewProvisioner(certDir, configDir, t.TempDir(), platform.NewDebianProvider("debian", "13", exec)).WithDomlogsDir(domlogsDir)
			require.NoError(t, p.InstallCertificate(context.Background(), domain, certPEM, keyPEM))
			require.NoError(t, os.WriteFile(filepath.Join(configDir, domain+".conf"), []byte("stale vhost"), 0644))
			p.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
				DomlogsDir: domlogsDir,
				Issuer: issuerFunc(func(context.Context, []string, string) ([]byte, []byte, error) {
					return nil, nil, errors.New("valid certificate must not be reissued")
				}),
				BundleStore: bs,
				CertDir:     certDir,
				ConfigDir:   configDir,
				SocketDir:   t.TempDir(),
				SolverFor:   func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
				ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
					return "http-01", ""
				},
			}))

			tenant := &provisioner.TenantInfo{
				ID: "t-vhost", Username: "alice", HomeDir: t.TempDir(),
				Domains: []provisioner.DomainInfo{{Name: domain, SSLEnabled: true}},
			}
			result, err := p.Provision(context.Background(), tenant)

			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Zero(t, result.Changed, "rewriting a vhost must not pretend the certificate changed")
			assert.Equal(t, 1, reloadCalls, "nginx must reload the corrected TLS vhost")
			conf, readErr := os.ReadFile(filepath.Join(configDir, domain+".conf"))
			require.NoError(t, readErr)
			assert.Contains(t, string(conf), "listen 443 ssl")

			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, 1, reloadCalls, "an unchanged vhost must not trigger another reload")
		})
	}
}

func TestDeprovisionRemovesCerts(t *testing.T) {
	certDir := t.TempDir()
	nginxDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", nil)
	ctx := context.Background()

	// Pre-install a cert
	domain := "remove.example.com"
	err := p.InstallCertificate(ctx, domain, fakeCert, fakeKey)
	require.NoError(t, err)

	// Verify cert dir exists before deprovision
	domainDir := filepath.Join(certDir, domain)
	assert.DirExists(t, domainDir)

	tenant := &provisioner.TenantInfo{
		ID:       "t4",
		Username: "dave",
		Domains: []provisioner.DomainInfo{
			{Name: domain},
		},
	}

	result, err := p.Deprovision(ctx, tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.Contains(t, result.Messages, "certs removed: "+domain)

	// Cert dir should be gone
	_, statErr := os.Stat(domainDir)
	assert.True(t, os.IsNotExist(statErr), "cert dir should be removed after deprovision")
}

func TestDeprovisionIsIdempotent(t *testing.T) {
	tests := []struct {
		name       string
		tenant     *provisioner.TenantInfo
		createCert bool
		wantFirst  int
	}{
		{
			name:       "existing domain",
			tenant:     &provisioner.TenantInfo{Domains: []provisioner.DomainInfo{{Name: "one.example.com"}}},
			createCert: true,
			wantFirst:  1,
		},
		{
			name:      "missing domain",
			tenant:    &provisioner.TenantInfo{Domains: []provisioner.DomainInfo{{Name: "missing.example.com"}}},
			wantFirst: 0,
		},
		{
			name: "duplicate domain and subdomain",
			tenant: &provisioner.TenantInfo{
				Domains:    []provisioner.DomainInfo{{Name: "duplicate.example.com"}},
				Subdomains: []provisioner.SubdomainInfo{{Name: "duplicate.example.com"}},
			},
			createCert: true,
			wantFirst:  1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			if tt.createCert {
				name := tt.tenant.Domains[0].Name
				require.NoError(t, os.MkdirAll(filepath.Join(certDir, name), 0755))
			}
			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)

			first, err := p.Deprovision(context.Background(), tt.tenant)
			require.NoError(t, err)
			assert.Equal(t, tt.wantFirst, first.Changed)

			second, err := p.Deprovision(context.Background(), tt.tenant)
			require.NoError(t, err)
			assert.Zero(t, second.Changed, "a repeated teardown must report no changes")
		})
	}
}

// TestDeprovisionRemovesSubdomainCerts pins a teardown leak: cert
// dirs for subdomains were left on disk forever because Deprovision
// only walked tenant.Domains.
func TestDeprovisionRemovesSubdomainCerts(t *testing.T) {
	certDir := t.TempDir()
	subDir := filepath.Join(certDir, "blog.example.com")
	require.NoError(t, os.MkdirAll(subDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(subDir, "cert.pem"), []byte("x"), 0644))

	p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
	tenant := &provisioner.TenantInfo{
		ID: "t-1", Username: "alice",
		Subdomains: []provisioner.SubdomainInfo{
			{Name: "blog.example.com", SSLEnabled: true},
		},
	}

	_, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)

	_, statErr := os.Stat(subDir)
	assert.True(t, os.IsNotExist(statErr), "subdomain cert dir must be removed on deprovision")
}

// Certificates stay while a tenant is suspended, but not those of a domain
// the tenant dropped: that Domain DELETE reaches ssl only as a suspend pass.
// An unsafe removed name refuses the pass before anything is removed.
func TestSuspendRemovesDroppedDomainCerts(t *testing.T) {
	certDir := t.TempDir()
	for _, name := range []string{"kept.example.com", "gone.example.com"} {
		dir := filepath.Join(certDir, name)
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("x"), 0o644))
	}
	p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
	tenant := &provisioner.TenantInfo{
		ID: "t-1", Username: "alice",
		Domains:        []provisioner.DomainInfo{{Name: "kept.example.com", SSLEnabled: true}},
		RemovedDomains: []provisioner.DomainInfo{{Name: "gone.example.com", SSLEnabled: true}, {Name: "../outside"}},
	}

	_, err := p.Suspend(context.Background(), tenant)
	require.Error(t, err)
	assert.DirExists(t, filepath.Join(certDir, "gone.example.com"))

	tenant.RemovedDomains = tenant.RemovedDomains[:1]
	_, err = p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoDirExists(t, filepath.Join(certDir, "gone.example.com"))
	assert.FileExists(t, filepath.Join(certDir, "kept.example.com", "cert.pem"))
}

// TestDeprovisionDeletesBundleRecords pins the bbolt leak: without an
// explicit delete, a deprovisioned tenant's ACME bundle records lived
// until the background renewer happened to prune them — or forever
// when the renewer is disabled (ManagesOwnTLS).
func TestDeprovisionDeletesBundleRecords(t *testing.T) {
	certDir := t.TempDir()
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID: "b-1", TenantID: "t-1", Domains: []string{"example.com"},
		ChallengeType: "http-01", IssuedAt: time.Now(), ExpiresAt: time.Now().Add(24 * time.Hour),
	}))

	p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
	p.SetBundleStore(bs)

	tenant := &provisioner.TenantInfo{
		ID: "t-1", Username: "alice",
		Domains: []provisioner.DomainInfo{{Name: "example.com", SSLEnabled: true}},
	}

	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed, "deleting bundle metadata must count as a change")

	left, err := bs.ListByTenant("t-1")
	require.NoError(t, err)
	assert.Empty(t, left, "bundle records must be deleted on deprovision")
}

func TestDeprovisionRejectsUnsafeCertPaths(t *testing.T) {
	tests := []struct {
		name   string
		tenant func(valid string) *provisioner.TenantInfo
	}{
		{
			name: "domain traversal",
			tenant: func(valid string) *provisioner.TenantInfo {
				return &provisioner.TenantInfo{Domains: []provisioner.DomainInfo{{Name: valid}, {Name: "../outside"}}}
			},
		},
		{
			name: "subdomain traversal",
			tenant: func(valid string) *provisioner.TenantInfo {
				return &provisioner.TenantInfo{
					Domains:    []provisioner.DomainInfo{{Name: valid}},
					Subdomains: []provisioner.SubdomainInfo{{Name: "../outside"}},
				}
			},
		},
		{
			name: "control character",
			tenant: func(valid string) *provisioner.TenantInfo {
				return &provisioner.TenantInfo{Domains: []provisioner.DomainInfo{{Name: valid}, {Name: "bad\nname"}}}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			certDir := filepath.Join(root, "certs")
			valid := "valid.example.com"
			validDir := filepath.Join(certDir, valid)
			outsideDir := filepath.Join(root, "outside")
			require.NoError(t, os.MkdirAll(validDir, 0755))
			require.NoError(t, os.MkdirAll(outsideDir, 0755))
			require.NoError(t, os.WriteFile(filepath.Join(outsideDir, "keep"), []byte("x"), 0600))

			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
			result, err := p.Deprovision(context.Background(), tt.tenant(valid))

			require.Error(t, err)
			assert.Nil(t, result)
			assert.DirExists(t, validDir, "all names must be validated before teardown starts")
			assert.FileExists(t, filepath.Join(outsideDir, "keep"), "teardown must stay inside cert_dir")
		})
	}
}

func TestDeprovisionReturnsPartialResultWhenBundleCleanupFails(t *testing.T) {
	certDir := t.TempDir()
	domain := "partial.example.com"
	domainDir := filepath.Join(certDir, domain)
	require.NoError(t, os.MkdirAll(domainDir, 0755))

	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	bs := acme.NewBundleStore(store)
	require.NoError(t, bs.Put(&acme.BundleRecord{BundleID: "b-1", TenantID: "t-1"}))
	require.NoError(t, store.Close())

	p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
	p.SetBundleStore(bs)
	result, err := p.Deprovision(context.Background(), &provisioner.TenantInfo{
		ID: "t-1", Domains: []provisioner.DomainInfo{{Name: domain}},
	})

	require.Error(t, err)
	require.NotNil(t, result)
	assert.Equal(t, 1, result.Changed)
	assert.NoDirExists(t, domainDir)
}

func TestDeprovisionContinuesAfterCertificateCleanupError(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "bundle metadata remains independently cleanable"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			certDir := filepath.Join(root, "certs")
			require.NoError(t, os.WriteFile(certDir, []byte("not a directory"), 0600))

			store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			bs := acme.NewBundleStore(store)
			require.NoError(t, bs.Put(&acme.BundleRecord{
				BundleID: "b-cleanup", TenantID: "t-cleanup", Domains: []string{"cleanup.example.com"},
			}))

			p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
			p.SetBundleStore(bs)
			result, err := p.Deprovision(context.Background(), &provisioner.TenantInfo{
				ID: "t-cleanup", Domains: []provisioner.DomainInfo{{Name: "cleanup.example.com"}},
			})

			require.Error(t, err)
			require.NotNil(t, result)
			assert.ErrorContains(t, err, "inspect certs")
			assert.Equal(t, 1, result.Changed, "successful metadata cleanup must be reported")
			record, getErr := bs.Get("b-cleanup")
			require.NoError(t, getErr)
			assert.Nil(t, record, "independent bundle cleanup must still run")
		})
	}
}

type blockingIssuer struct {
	started chan struct{}
	release chan struct{}
	cert    []byte
	key     []byte
}

func TestACMEIssuanceDoesNotHoldNginxMutationLock(t *testing.T) {
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)
	issuer := &blockingIssuer{
		started: make(chan struct{}), release: make(chan struct{}), cert: fakeCert, key: fakeKey,
	}
	certDir := t.TempDir()
	p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil).WithDomlogsDir(domlogsDir)
	p.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir: domlogsDir,
		Issuer:     issuer, BundleStore: bs, CertDir: certDir,
		ConfigDir: t.TempDir(), SocketDir: t.TempDir(),
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	}))
	tenant := &provisioner.TenantInfo{
		ID: "t-acme", Username: "alice", HomeDir: t.TempDir(),
		Domains: []provisioner.DomainInfo{{Name: "issue.example", SSLEnabled: true}},
	}
	done := make(chan error, 1)
	go func() {
		_, provisionErr := p.Provision(context.Background(), tenant)
		done <- provisionErr
	}()
	select {
	case <-issuer.started:
	case <-time.After(time.Second):
		t.Fatal("ACME issuance did not start")
	}

	lockAcquired := make(chan struct{})
	go func() {
		unlock := nginx.LockConfigMutation()
		close(lockAcquired)
		unlock()
	}()
	blocked := false
	select {
	case <-lockAcquired:
	case <-time.After(100 * time.Millisecond):
		blocked = true
	}
	close(issuer.release)
	require.NoError(t, <-done)
	if blocked {
		<-lockAcquired
	}
	assert.False(t, blocked, "slow ACME network I/O must not block unrelated nginx convergence")
}

func (i *blockingIssuer) Issue(_ context.Context, _ []string, _ string, _ challenge.Provider) ([]byte, []byte, error) {
	close(i.started)
	<-i.release
	return i.cert, i.key, nil
}

func TestDeprovisionWaitsForInFlightRenewal(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)
	domain := "race.example.com"
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID: "b-race", TenantID: "t-race", TenantUsername: "alice",
		Domains: []string{domain}, ChallengeType: "http-01",
		IssuedAt: time.Now().Add(-80 * 24 * time.Hour), ExpiresAt: time.Now().Add(time.Hour),
	}))

	desired, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-race", Username: "alice",
		Domains: []*agentv1.Domain{{Name: domain, SslEnabled: true, Ssl: &agentv1.SSLConfig{Acme: true}}},
	}}})
	require.NoError(t, err)
	require.NoError(t, store.Set("desired_state", "current", desired))

	certMu := &sync.Mutex{}
	issuer := &blockingIssuer{
		started: make(chan struct{}), release: make(chan struct{}), cert: fakeCert, key: fakeKey,
	}
	certDir := t.TempDir()
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer: issuer, BundleStore: bs, StateStore: store, CertDir: certDir,
		HomeBase: t.TempDir(), Window: 30 * 24 * time.Hour, CertMu: certMu,
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
	})

	renewDone := make(chan error, 1)
	go func() {
		_, renewErr := renewer.CheckAndRenew(context.Background())
		renewDone <- renewErr
	}()
	<-issuer.started

	p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil)
	p.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		BundleStore: bs, CertDir: certDir, CertMu: certMu,
	}))
	deprovisionDone := make(chan error, 1)
	go func() {
		_, deprovisionErr := p.Deprovision(context.Background(), &provisioner.TenantInfo{
			ID: "t-race", Domains: []provisioner.DomainInfo{{Name: domain}},
		})
		deprovisionDone <- deprovisionErr
	}()

	returnedBeforeRenewal := false
	select {
	case err := <-deprovisionDone:
		require.NoError(t, err)
		returnedBeforeRenewal = true
	case <-time.After(100 * time.Millisecond):
	}
	close(issuer.release)
	require.NoError(t, <-renewDone)
	if !returnedBeforeRenewal {
		require.NoError(t, <-deprovisionDone)
	}
	assert.False(t, returnedBeforeRenewal, "deprovision must serialize with renewal")

	record, err := bs.Get("b-race")
	require.NoError(t, err)
	assert.Nil(t, record, "renewal must not resurrect bundle metadata after teardown")
	assert.NoDirExists(t, filepath.Join(certDir, domain), "renewal must not recreate certs after teardown")
}

func TestCustomCertificateWinsRaceWithInFlightRenewal(t *testing.T) {
	customCert, customKey := testCertPEM(t, "custom-race.example.com")
	// The web provisioner prepares the tenant log dir earlier in each pass.
	domlogsDir := preparedDomlogsDir(t, "alice")
	store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()
	bs := acme.NewBundleStore(store)
	domain := "custom-race.example.com"
	require.NoError(t, bs.Put(&acme.BundleRecord{
		BundleID: "b-custom-race", TenantID: "t-race", TenantUsername: "alice",
		Domains: []string{domain}, ChallengeType: "http-01",
		IssuedAt: time.Now().Add(-80 * 24 * time.Hour), ExpiresAt: time.Now().Add(time.Hour),
	}))
	desired, err := proto.Marshal(&agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "t-race", Username: "alice",
		Domains: []*agentv1.Domain{{Name: domain, SslEnabled: true, Ssl: &agentv1.SSLConfig{Acme: true}}},
	}}})
	require.NoError(t, err)
	require.NoError(t, store.Set("desired_state", "current", desired))

	certMu := &sync.Mutex{}
	issuer := &blockingIssuer{
		started: make(chan struct{}), release: make(chan struct{}), cert: []byte("renewed-cert"), key: []byte("renewed-key"),
	}
	certDir := t.TempDir()
	renewer := acme.NewRenewer(acme.RenewerConfig{
		Issuer: issuer, BundleStore: bs, StateStore: store, CertDir: certDir,
		HomeBase: t.TempDir(), Window: 30 * 24 * time.Hour, CertMu: certMu,
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
	})

	renewDone := make(chan error, 1)
	go func() {
		_, renewErr := renewer.CheckAndRenew(context.Background())
		renewDone <- renewErr
	}()
	<-issuer.started

	p := ssl.NewProvisioner(certDir, t.TempDir(), t.TempDir(), nil).WithDomlogsDir(domlogsDir)
	p.SetBundleStore(bs)
	p.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
		DomlogsDir: domlogsDir,
		Issuer:     &acme.MockIssuer{}, BundleStore: bs, CertDir: certDir,
		ConfigDir: t.TempDir(), SocketDir: t.TempDir(), CertMu: certMu,
		SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider { return nil },
		ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
			return "http-01", ""
		},
	}))
	provisionDone := make(chan error, 1)
	go func() {
		_, provisionErr := p.Provision(context.Background(), &provisioner.TenantInfo{
			ID: "t-race", Username: "alice", HomeDir: t.TempDir(),
			Domains: []provisioner.DomainInfo{{
				Name: domain, SSLEnabled: true, CustomCert: customCert, CustomKey: customKey,
			}},
		})
		provisionDone <- provisionErr
	}()

	returnedBeforeRenewal := false
	select {
	case err := <-provisionDone:
		require.NoError(t, err)
		returnedBeforeRenewal = true
	case <-time.After(100 * time.Millisecond):
	}
	close(issuer.release)
	require.NoError(t, <-renewDone)
	if !returnedBeforeRenewal {
		require.NoError(t, <-provisionDone)
	}
	assert.False(t, returnedBeforeRenewal, "custom certificate install must wait for the in-flight renewal")

	cert, err := os.ReadFile(filepath.Join(certDir, domain, "cert.pem"))
	require.NoError(t, err)
	assert.Equal(t, customCert, cert, "the desired custom certificate must win")
	record, err := bs.Get("b-custom-race")
	require.NoError(t, err)
	assert.Nil(t, record, "custom certificate transition must remove ACME renewal metadata")
}

// testTenantGID returns a non-root group the test process may give a
// directory it owns: its own group, or a tenant-like gid when the suite runs
// as root (Linux containers), since a root group is never a tenant group.
func testTenantGID() int {
	if gid := os.Getgid(); gid != 0 {
		return gid
	}
	return 1001
}
