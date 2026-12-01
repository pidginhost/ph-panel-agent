package nginx_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func staticTenant() *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  "/home/bob",
		Runtime:  provisioner.RuntimeInfo{Runtime: "static"},
	}
}

// TestRenderVHostHotlinkProtection covers the referer gate. The
// protected media extensions get their own regex location with a
// valid_referers list (server_names covers the domain + aliases) and
// a 403 for invalid referers. Direct requests stay blocked unless
// allow_empty_referer is set.
func TestRenderVHostHotlinkProtection(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			AllowedHosts:        []string{"cdn.example.com"},
			ProtectedExtensions: []string{"jpg", "PNG", "gif"},
		},
	}

	output, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "location ~* \\.(gif|jpg|png)$ {",
		"protected extensions render as a sorted, lowercased regex alternation")
	assert.Contains(t, output, "valid_referers blocked server_names cdn.example.com;",
		"server_names covers the domain + aliases; blocked tolerates stripped referers; no 'none' without allow_empty_referer")
	assert.Contains(t, output, "if ($invalid_referer) {")
	assert.Contains(t, output, "return 403;")
	assert.NotContains(t, output, "valid_referers none",
		"direct (empty-referer) requests stay blocked unless allow_empty_referer is set")
}

// TestRenderVHostHotlinkAllowEmptyReferer adds 'none' so bookmarked /
// directly-typed asset URLs are served.
func TestRenderVHostHotlinkAllowEmptyReferer(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			ProtectedExtensions: []string{"jpg"},
			AllowEmptyReferer:   true,
		},
	}

	output, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, output, "valid_referers none blocked server_names;")
}

// TestRenderVHostHotlinkRedirect sends blocked hotlinks to a placeholder
// image instead of returning 403.
func TestRenderVHostHotlinkRedirect(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			ProtectedExtensions: []string{"jpg"},
			RedirectURL:         "https://static.example.com/nope.png",
		},
	}

	output, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, output, "return 302 https://static.example.com/nope.png;")
	assert.NotContains(t, output, "return 403;")
}

func TestRenderVHostRejectsUnsafeHotlinkRedirect(t *testing.T) {
	cases := []struct {
		name        string
		redirectURL string
	}{
		{name: "fragment starts nginx comment", redirectURL: "https://static.example.com/nope.png#frag"},
		{name: "double quote breaks raw directive", redirectURL: `https://static.example.com/"nope.png`},
		{name: "single quote breaks raw directive", redirectURL: "https://static.example.com/'nope.png"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			domain := provisioner.DomainInfo{
				Name: "static.example.com",
				HotlinkProtection: &provisioner.HotlinkProtectionInfo{
					Enabled:             true,
					ProtectedExtensions: []string{"jpg"},
					RedirectURL:         tc.redirectURL,
				},
			}

			_, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
			require.Error(t, err)
		})
	}
}

func TestRenderVHostValidatesHotlinkAllowedHosts(t *testing.T) {
	cases := []struct {
		name      string
		host      string
		want      string
		wantError bool
	}{
		{
			name: "exact host lowercased",
			host: "CDN.Example.COM",
			want: "valid_referers blocked server_names cdn.example.com;",
		},
		{
			name: "leading wildcard",
			host: "*.example.com",
			want: "valid_referers blocked server_names *.example.com;",
		},
		{
			name: "trailing wildcard",
			host: "assets.example.*",
			want: "valid_referers blocked server_names assets.example.*;",
		},
		{name: "bare wildcard", host: "*", wantError: true},
		{name: "middle wildcard", host: "www.*.example.com", wantError: true},
		{name: "empty label", host: "example..com", wantError: true},
		{name: "leading hyphen", host: "-example.com", wantError: true},
		{name: "trailing hyphen", host: "example-.com", wantError: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			domain := provisioner.DomainInfo{
				Name: "static.example.com",
				HotlinkProtection: &provisioner.HotlinkProtectionInfo{
					Enabled:             true,
					AllowedHosts:        []string{tc.host},
					ProtectedExtensions: []string{"jpg"},
				},
			}

			output, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
			if tc.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, output, tc.want)
		})
	}
}

// TestRenderVHostHotlinkDisabledOrEmpty renders no gate when disabled
// or when there is nothing to protect.
func TestRenderVHostHotlinkDisabledOrEmpty(t *testing.T) {
	for _, hp := range []*provisioner.HotlinkProtectionInfo{
		{Enabled: false, ProtectedExtensions: []string{"jpg"}},
		{Enabled: true, ProtectedExtensions: nil},
	} {
		domain := provisioner.DomainInfo{
			Name:              "static.example.com",
			DocumentRoot:      "/home/bob/public_html",
			HotlinkProtection: hp,
		}
		output, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
		require.NoError(t, err)
		assert.NotContains(t, output, "valid_referers")
	}
}

// TestRenderVHostRejectsExecutableHotlinkExtension refuses to gate
// executable extensions — a hotlink regex location for .php would
// shadow the FastCGI handler and serve source as text.
func TestRenderVHostRejectsExecutableHotlinkExtension(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name: "static.example.com",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			ProtectedExtensions: []string{"php"},
		},
	}
	_, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "executable")
}

func TestRenderVHostHotlinkPHPKeepsDotfileDenyBeforeHotlink(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php"},
	}
	domain := provisioner.DomainInfo{
		Name:         "app.example.com",
		DocumentRoot: "/home/alice/public_html",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			ProtectedExtensions: []string{"env", "jpg"},
			AllowEmptyReferer:   true,
		},
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	dotfileIdx := strings.Index(output, "location ~ /\\. {")
	hotlinkIdx := strings.Index(output, "location ~* \\.(env|jpg)$ {")
	require.GreaterOrEqual(t, dotfileIdx, 0, "PHP vhosts must deny dotfiles")
	require.GreaterOrEqual(t, hotlinkIdx, 0, "hotlink location must render")
	assert.Less(t, dotfileIdx, hotlinkIdx,
		"dotfile deny must be the first matching regex for paths like /.env")
}

func TestRenderVHostHotlinkPHPPreservesFrontControllerFallback(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php"},
	}
	domain := provisioner.DomainInfo{
		Name:         "app.example.com",
		DocumentRoot: "/home/alice/public_html",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			ProtectedExtensions: []string{"jpg"},
		},
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, output, `location ~* \.(jpg)$ {
        valid_referers blocked server_names;
        if ($invalid_referer) {
            return 403;
        }
        try_files $uri $uri/ /index.php?$args;
    }`)
}

// TestRenderVHostRejectsBadHotlinkExtension refuses non [a-z0-9]
// extensions (regex-injection guard).
func TestRenderVHostRejectsBadHotlinkExtension(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name: "static.example.com",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			ProtectedExtensions: []string{"jp.*g"},
		},
	}
	_, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.Error(t, err)
}

// TestRenderVHostRejectsBadHotlinkRedirect refuses a non-http(s)
// redirect URL, reusing the redirect-target safety rules.
func TestRenderVHostRejectsBadHotlinkRedirect(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name: "static.example.com",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			ProtectedExtensions: []string{"jpg"},
			RedirectURL:         "javascript:alert(1)",
		},
	}
	_, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.Error(t, err)
}

// TestRenderVHostIPAccessRules renders allow/deny in order at the
// server level and keeps the ACME challenge reachable so renewals are
// never blocked by a tenant deny.
func TestRenderVHostIPAccessRules(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		IPAccessRules: []provisioner.IPAccessRuleInfo{
			{Action: "deny", CIDR: "203.0.113.7"},
			{Action: "allow", CIDR: "198.51.100.0/24"},
			{Action: "deny", CIDR: "2001:db8::/32"},
		},
	}

	output, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "deny 203.0.113.7;")
	assert.Contains(t, output, "allow 198.51.100.0/24;")
	assert.Contains(t, output, "deny 2001:db8::/32;")
	// Order preserved (first match wins in nginx).
	assert.Less(t, strings.Index(output, "deny 203.0.113.7;"), strings.Index(output, "allow 198.51.100.0/24;"))
	// ACME stays reachable.
	acmeIdx := strings.Index(output, "location ^~ /.well-known/acme-challenge/")
	require.GreaterOrEqual(t, acmeIdx, 0)
	assert.Contains(t, output[acmeIdx:], "allow all;",
		"ACME challenge location must override tenant deny so cert renewal is never blocked")
}

func TestRenderVHostRejectsInvalidIPRule(t *testing.T) {
	for _, rule := range []provisioner.IPAccessRuleInfo{
		{Action: "deny", CIDR: "not-an-ip"},
		{Action: "drop", CIDR: "203.0.113.7"},
		{Action: "deny", CIDR: "203.0.113.7; rm -rf /"},
	} {
		domain := provisioner.DomainInfo{
			Name:          "static.example.com",
			IPAccessRules: []provisioner.IPAccessRuleInfo{rule},
		}
		_, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
		require.Error(t, err, "rule %+v must be rejected", rule)
	}
}

// TestRenderVHostDirectoryIndex covers the whole-site autoindex toggle.
func TestRenderVHostDirectoryIndex(t *testing.T) {
	cases := []struct {
		mode    string
		want    string
		notWant string
	}{
		{"enabled", "autoindex on;", "autoindex off;"},
		{"disabled", "autoindex off;", "autoindex on;"},
		{"default", "", "autoindex"},
		{"", "", "autoindex"},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			domain := provisioner.DomainInfo{
				Name:               "static.example.com",
				DocumentRoot:       "/home/bob/public_html",
				DirectoryIndexMode: tc.mode,
			}
			output, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
			require.NoError(t, err)
			if tc.want != "" {
				assert.Contains(t, output, tc.want)
			}
			if tc.want == "" {
				assert.NotContains(t, output, "autoindex")
			} else {
				assert.NotContains(t, output, tc.notWant)
			}
		})
	}
}

func TestRenderVHostRejectsInvalidDirectoryIndexMode(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:               "static.example.com",
		DirectoryIndexMode: "bogus",
	}
	_, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.Error(t, err)
}
