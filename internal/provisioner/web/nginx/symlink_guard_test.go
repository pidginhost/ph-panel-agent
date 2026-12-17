package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// The web server user belongs to every tenant group, so without a symlink
// guard a tenant can link to another tenant's group-readable files (or any
// file the web server can read) from its own docroot and fetch them as
// static content. Every server block that serves files must refuse a link
// whose owner differs from its target's, checking every component below the
// tenant home: the home sits in a root-owned directory, while the docroot
// entry itself belongs to the tenant and can be swapped for a link.

func symlinkGuard(from string) string {
	return "disable_symlinks if_not_owner from=" + from + ";"
}

// serverBlocks splits rendered nginx config into its top-level server
// blocks.
func serverBlocks(t *testing.T, conf string) []string {
	t.Helper()
	var blocks []string
	depth, start := 0, -1
	for i, r := range conf {
		switch r {
		case '{':
			if depth == 0 {
				require.True(t, strings.HasSuffix(strings.TrimSpace(conf[:i]), "server"),
					"top-level block at byte %d is not a server block", i)
				start = strings.LastIndex(conf[:i], "server")
			}
			depth++
		case '}':
			depth--
			require.GreaterOrEqual(t, depth, 0, "unbalanced braces")
			if depth == 0 {
				blocks = append(blocks, conf[start:i+1])
			}
		}
	}
	require.Zero(t, depth, "unbalanced braces")
	return blocks
}

// assertSymlinkGuard checks that every server block that serves files carries
// the guard exactly once, at server level so every location inherits it, and
// returns how many serving blocks it checked.
func assertSymlinkGuard(t *testing.T, conf, from string) int {
	t.Helper()
	assert.NotContains(t, conf, "from=$document_root",
		"a docroot the tenant swaps for a link must be checked too")
	serving := 0
	for _, block := range serverBlocks(t, conf) {
		if !strings.Contains(block, "\n    root ") {
			assert.NotContains(t, block, "disable_symlinks", "block serves no files")
			continue
		}
		serving++
		assert.Equal(t, 1, strings.Count(block, "disable_symlinks"), "block:\n%s", block)
		guard := strings.Index(block, "\n    "+symlinkGuard(from)+"\n")
		require.GreaterOrEqual(t, guard, 0, "server-level guard missing from block:\n%s", block)
		if loc := strings.Index(block, "location "); loc >= 0 {
			assert.Less(t, guard, loc, "guard must sit at server level, before the first location")
		}
	}
	return serving
}

func writeSymlinkGuardCert(t *testing.T, certDir, domain string) {
	t.Helper()
	dir := filepath.Join(certDir, domain)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cert.pem"), []byte("cert"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "key.pem"), []byte("key"), 0o600))
}

func TestRenderedTenantVHostsRefuseCrossOwnerSymlinks(t *testing.T) {
	certDir := t.TempDir()
	writeSymlinkGuardCert(t, certDir, "tls.example")
	writeSymlinkGuardCert(t, certDir, "shop.tls.example")

	tenantFor := func(runtime string) *provisioner.TenantInfo {
		return &provisioner.TenantInfo{
			Username: "alice",
			HomeDir:  "/home/alice",
			Runtime:  provisioner.RuntimeInfo{Runtime: runtime, Version: "8.4"},
			Domains:  []provisioner.DomainInfo{{Name: "tls.example", WAFMode: provisioner.WAFModeOn}},
		}
	}
	full := func(runtime string, domain provisioner.DomainInfo, protected []protectedDirectoryData, pages []errorPageData, pageDir string) func(*testing.T) string {
		return func(t *testing.T) string {
			conf, err := renderVHostFull(tenantFor(runtime), domain, VHostDirs{SocketDir: "/run/phpanel", CertDir: certDir, ModsecDir: DefaultModsecDir, DomlogsDir: "/var/log/phpanel/domlogs"}, protected, pages, pageDir)
			require.NoError(t, err)
			return conf
		}
	}
	subdomain := func(runtime string, sub provisioner.SubdomainInfo) func(*testing.T) string {
		return func(t *testing.T) string {
			conf, err := renderSubdomainVHost(tenantFor(runtime), sub, "/run/phpanel", certDir, DefaultModsecDir, "/var/log/phpanel/domlogs")
			require.NoError(t, err)
			return conf
		}
	}
	siteControls := provisioner.DomainInfo{
		Name:         "controls.example",
		DocumentRoot: "sites/controls",
		Redirects:    []provisioner.HTTPRedirectInfo{{SourcePath: "/old", TargetURL: "https://new.example", PreservePath: true}},
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled: true, ProtectedExtensions: []string{"jpg"},
		},
		IPAccessRules:       []provisioner.IPAccessRuleInfo{{CIDR: "192.0.2.0/24", Action: "deny"}},
		DirectoryIndexMode:  "enabled",
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{{Path: "/downloads", Mode: "enabled"}},
	}
	protected := []protectedDirectoryData{
		{LocationPath: "/", ExactPath: "/", PrefixPath: "/", Realm: "Site", UserFile: "/etc/nginx/phpanel/.auth/root"},
		{LocationPath: "/admin", ExactPath: "/admin", PrefixPath: "/admin/", Realm: "Admin", UserFile: "/etc/nginx/phpanel/.auth/admin"},
	}
	pages := []errorPageData{{StatusCode: 404, FileName: "404.html"}}

	tests := []struct {
		name        string
		render      func(*testing.T) string
		wantServing int
	}{
		{name: "static", render: full("static", provisioner.DomainInfo{Name: "static.example"}, nil, nil, ""), wantServing: 1},
		{name: "php", render: full("php", provisioner.DomainInfo{Name: "php.example", DocumentRoot: "public_html"}, nil, nil, ""), wantServing: 1},
		{name: "http backend", render: full("python", provisioner.DomainInfo{Name: "py.example", DocumentRoot: "/home/alice/app/public"}, nil, nil, ""), wantServing: 1},
		{name: "tls static", render: full("static", provisioner.DomainInfo{Name: "tls.example", SSLEnabled: true}, nil, nil, ""), wantServing: 1},
		{name: "tls php with waf", render: full("php", provisioner.DomainInfo{Name: "tls.example", SSLEnabled: true, WAFMode: provisioner.WAFModeOn}, nil, nil, ""), wantServing: 1},
		{name: "waf detect", render: full("php", provisioner.DomainInfo{Name: "detect.example", WAFMode: provisioner.WAFModeDetect}, nil, nil, ""), wantServing: 1},
		{name: "auth and error pages", render: full("php", provisioner.DomainInfo{Name: "auth.example"}, protected, pages, "/etc/nginx/phpanel/.errorpages/alice/auth"), wantServing: 1},
		{name: "site controls", render: full("static", siteControls, nil, nil, ""), wantServing: 1},
		{name: "subdomain", render: subdomain("php", provisioner.SubdomainInfo{Name: "blog.example", DocumentRoot: "blog"}), wantServing: 1},
		{name: "tls subdomain inheriting waf", render: subdomain("static", provisioner.SubdomainInfo{Name: "shop.tls.example", SSLEnabled: true}), wantServing: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conf := tt.render(t)
			assert.Equal(t, tt.wantServing, assertSymlinkGuard(t, conf, "/home/alice"))
		})
	}
}

// TestSymlinkGuardStartsAtCleanTenantHome pins the from= prefix to the
// cleaned home: nginx compares it byte for byte with each file path, so a
// trailing slash would stop the guard from skipping the trusted prefix.
func TestSymlinkGuardStartsAtCleanTenantHome(t *testing.T) {
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice/", Runtime: provisioner.RuntimeInfo{Runtime: "static"}}
	conf, err := RenderVHost(tenant, provisioner.DomainInfo{Name: "example.com"}, "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Equal(t, 1, assertSymlinkGuard(t, conf, "/home/alice"))
	assert.Contains(t, conf, "root /home/alice/public_html;")
}

func TestProvisionWritesSymlinkGuardIntoEveryTenantVHost(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{{
			Name:       "example.com",
			ErrorPages: []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<h1>gone</h1>"}},
		}},
		Subdomains: []provisioner.SubdomainInfo{{Name: "blog.example.com", DocumentRoot: "blog"}},
	}
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(t.TempDir())

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	for _, name := range []string{"example.com", "blog.example.com"} {
		data, err := os.ReadFile(filepath.Join(configDir, name+".conf"))
		require.NoError(t, err)
		assert.Equal(t, 1, assertSymlinkGuard(t, string(data), homeDir), name)
	}
}

func TestSuspendedVHostsCarrySymlinkGuard(t *testing.T) {
	for _, tlsReady := range []bool{false, true} {
		name := "http"
		if tlsReady {
			name = "tls"
		}
		t.Run(name, func(t *testing.T) {
			configDir := t.TempDir()
			certDir := t.TempDir()
			suspendedDir := t.TempDir()
			homeDir := t.TempDir()
			if tlsReady {
				writeSymlinkGuardCert(t, certDir, "example.com")
				writeSymlinkGuardCert(t, certDir, "blog.example.com")
			}
			tenant := &provisioner.TenantInfo{
				Username:   "alice",
				HomeDir:    homeDir,
				Domains:    []provisioner.DomainInfo{{Name: "example.com", SSLEnabled: true}},
				Subdomains: []provisioner.SubdomainInfo{{Name: "blog.example.com", SSLEnabled: true}},
			}
			p := NewProvisioner(configDir, "/run/phpanel", certDir, nil).
				WithSuspendedDir(suspendedDir).
				WithLogrotateDir(t.TempDir()).
				WithDomlogsDir(t.TempDir())

			_, err := p.Suspend(context.Background(), tenant)
			require.NoError(t, err)

			wantServing := 1
			if tlsReady {
				wantServing = 2
			}
			for _, domain := range []string{"example.com", "blog.example.com"} {
				data, err := os.ReadFile(filepath.Join(configDir, domain+".conf"))
				require.NoError(t, err)
				assert.Equal(t, wantServing, assertSymlinkGuard(t, string(data), suspendedDir), domain)
			}
		})
	}
}
