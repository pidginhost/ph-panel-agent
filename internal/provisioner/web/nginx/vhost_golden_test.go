package nginx

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/vhosts from the current renderer")

// goldenDomains are the domain shapes whose vhosts must not change when
// another kind of vhost is added: a bare domain, one with every site
// control, and one whose root is redirected and protected.
func goldenDomains() map[string]provisioner.DomainInfo {
	return map[string]provisioner.DomainInfo{
		"plain": {Name: "plain.example", DocumentRoot: "public_html", Aliases: []string{"www.plain.example"}},
		"controls": {
			Name:         "controls.example",
			DocumentRoot: "sites/controls",
			Redirects: []provisioner.HTTPRedirectInfo{
				{SourcePath: "/old", TargetURL: "https://example.org/new", StatusCode: 302},
				{SourcePath: "/legacy", TargetURL: "https://example.org/modern/", PreservePath: true},
			},
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{
				{Path: "/private", Realm: "Members", Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "ann", PasswordHash: "$apr1$x$y"}}},
				{Path: "/photos/team.jpg", Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "bob", PasswordHash: "$apr1$x$z"}}},
			},
			ErrorPages: []provisioner.ErrorPageInfo{
				{StatusCode: 404, Content: "<p>missing</p>"},
				{StatusCode: 403, Content: "<p>no</p>"},
			},
			HotlinkProtection: &provisioner.HotlinkProtectionInfo{
				Enabled: true, AllowedHosts: []string{"cdn.example.org"}, ProtectedExtensions: []string{"jpg", "png"},
				AllowEmptyReferer: true, RedirectURL: "https://example.org/nohotlink.png",
			},
			IPAccessRules: []provisioner.IPAccessRuleInfo{
				{CIDR: "192.0.2.0/24", Action: "deny"},
				{CIDR: "2001:db8::1", Action: "allow"},
			},
			DirectoryIndexMode: "enabled",
			DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
				{Path: "/downloads", Mode: "enabled"},
				{Path: "/internal", Mode: "disabled"},
			},
			WAFMode: "on",
		},
		"pagecache": {Name: "pagecache.example", DocumentRoot: "public_html", PageCache: true},
		"root": {
			Name:         "root.example",
			DocumentRoot: "public_html",
			Redirects:    []provisioner.HTTPRedirectInfo{{SourcePath: "/", TargetURL: "https://example.org", PreservePath: true}},
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{
				{Path: "/", Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "ann", PasswordHash: "$apr1$x$y"}}},
			},
		},
	}
}

func goldenTenant(runtime, version string, domains ...provisioner.DomainInfo) *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: runtime, Version: version},
		Limits:   provisioner.ResourceLimits{BandwidthKBps: 512, PageCacheMaxBytes: 64 << 20},
		Domains:  domains,
	}
}

// renderGolden renders every golden case: each runtime family, each domain
// shape and a subdomain, without and with a certificate. Temporary paths
// are replaced by a fixed marker so the files compare across runs.
func renderGolden(t *testing.T) map[string]string {
	t.Helper()
	root := t.TempDir()
	dirs := VHostDirs{
		ConfigDir:  filepath.Join(root, "conf"),
		SocketDir:  "/run/phpanel",
		CertDir:    filepath.Join(root, "certs"),
		ModsecDir:  "/etc/nginx/modsec/phpanel",
		DomlogsDir: "/var/log/phpanel/domlogs",
	}
	out := map[string]string{}
	for _, tls := range []bool{false, true} {
		suffix := "http"
		if tls {
			suffix = "tls"
		}
		for _, domain := range goldenDomains() {
			if tls {
				writeGoldenCert(t, dirs.CertDir, domain.Name)
			}
		}
		if tls {
			writeGoldenCert(t, dirs.CertDir, "blog.plain.example")
		}
		for _, runtime := range []struct{ name, version string }{{"php", "8.4"}, {"node", "22"}, {"static", ""}} {
			for name, domain := range goldenDomains() {
				domain.SSLEnabled = tls
				tenant := goldenTenant(runtime.name, runtime.version, domain)
				vhost, err := RenderVHostWithDirs(tenant, domain, dirs)
				require.NoError(t, err, "%s %s", runtime.name, name)
				out[runtime.name+"-"+name+"-"+suffix+".conf"] = strings.ReplaceAll(vhost, root, "/@tmp")
			}
			plain := goldenDomains()["plain"]
			tenant := goldenTenant(runtime.name, runtime.version, plain)
			sub := provisioner.SubdomainInfo{Name: "blog.plain.example", DocumentRoot: "sites/blog", SSLEnabled: tls}
			vhost, err := renderSubdomainVHost(tenant, sub, dirs.SocketDir, dirs.CertDir, dirs.ModsecDir, dirs.DomlogsDir)
			require.NoError(t, err, "%s subdomain", runtime.name)
			out[runtime.name+"-subdomain-"+suffix+".conf"] = strings.ReplaceAll(vhost, root, "/@tmp")
		}
	}
	return out
}

func writeGoldenCert(t *testing.T, certDir, domain string) {
	t.Helper()
	dir := filepath.Join(certDir, domain)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	for _, name := range []string{"cert.pem", "key.pem"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600))
	}
}

// TestNonStaticVHostsUnchanged pins the vhosts of PHP, Node and
// static-runtime domains byte for byte. The files were recorded before
// static sites existed; a static domain must not change any other vhost.
func TestNonStaticVHostsUnchanged(t *testing.T) {
	SetLegacyHTTP2(t, false)
	rendered := renderGolden(t)
	dir := filepath.Join("testdata", "vhosts")
	if *updateGolden {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		for name, vhost := range rendered {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(vhost), 0o644))
		}
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, len(rendered), "every golden file is rendered")
	for name, vhost := range rendered {
		want, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err, name)
		assert.Equal(t, string(want), vhost, name)
	}
}
