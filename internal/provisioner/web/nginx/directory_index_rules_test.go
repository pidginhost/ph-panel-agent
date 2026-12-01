package nginx_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func phpTenant() *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  "/home/bob",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php"},
	}
}

// blockAfter returns the substring of out starting at marker up to the
// next sibling location at 4-space indentation (or end of file). It lets a
// test assert that a directive lands inside a specific location block
// rather than anywhere in the rendered vhost.
func blockAfter(t *testing.T, out, marker string) string {
	t.Helper()
	start := strings.Index(out, marker)
	require.GreaterOrEqualf(t, start, 0, "marker %q not found in:\n%s", marker, out)
	rest := out[start+len(marker):]
	if next := strings.Index(rest, "\n    location "); next >= 0 {
		return out[start : start+len(marker)+next]
	}
	return out[start:]
}

// TestRenderVHostDirectoryIndexRuleStatic renders a per-directory rule as a
// plain-prefix location carrying its own autoindex directive. "enabled"
// shows the listing and suppresses the front-controller fallback so a
// directory with no index file is listed rather than 404'd. The location is
// a plain prefix (not ^~) so regex content handlers keep precedence.
func TestRenderVHostDirectoryIndexRuleStatic(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
			{Path: "/downloads", Mode: "enabled"},
		},
	}

	out, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, out, "location /downloads/ {")
	// Plain prefix, never ^~: regex locations must stay reachable.
	assert.NotContains(t, out, "location ^~ /downloads/")
	block := blockAfter(t, out, "location /downloads/ {")
	assert.Contains(t, block, "autoindex on;")
	assert.Contains(t, block, "try_files $uri $uri/ =404;")
	// The block only adds autoindex + try_files; it never re-nests handlers.
	assert.NotContains(t, block, "fastcgi_pass")
}

// TestRenderVHostDirectoryIndexRuleDisabledOverridesWholeSite proves a
// per-directory "disabled" rule hides the listing for one subtree even when
// the whole site has listing enabled.
func TestRenderVHostDirectoryIndexRuleDisabledOverridesWholeSite(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:               "static.example.com",
		DocumentRoot:       "/home/bob/public_html",
		DirectoryIndexMode: "enabled",
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
			{Path: "/private", Mode: "disabled"},
		},
	}

	out, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	// Whole-site listing stays on at the server level.
	assert.Contains(t, out, "autoindex on;")
	// The subtree overrides it off.
	block := blockAfter(t, out, "location /private/ {")
	assert.Contains(t, block, "autoindex off;")
}

// TestRenderVHostDirectoryIndexRulePHPNotShadowed is the safety test: on a
// PHP site the per-directory location must NOT use ^~, so the server-level
// `location ~ \.php$` FastCGI handler keeps precedence and .php files under
// the subtree execute instead of being served as source text. The index
// block itself carries no FastCGI handler — it relies on the same top-level
// handler the rest of the site uses.
func TestRenderVHostDirectoryIndexRulePHPNotShadowed(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "app.example.com",
		DocumentRoot: "/home/bob/public_html",
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
			{Path: "/files", Mode: "enabled"},
		},
	}

	out, err := nginx.RenderVHost(phpTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, out, "location /files/ {")
	// A ^~ prefix would skip regex locations and shadow FastCGI — forbidden.
	assert.NotContains(t, out, "location ^~ /files/")
	// The top-level FastCGI handler stays and keeps precedence for .php.
	assert.Contains(t, out, "location ~ \\.php(?:$|/) {")
	assert.Contains(t, out, "fastcgi_pass unix:")
	block := blockAfter(t, out, "location /files/ {")
	assert.Contains(t, block, "autoindex on;")
	assert.NotContains(t, block, "fastcgi_pass")
}

// TestRenderVHostDirectoryIndexRuleDotfileNotShadowed locks in that the PHP
// dotfile deny keeps protecting the override subtree. Because the index rule
// is a plain prefix, the server-level `location ~ /\.` deny still matches
// e.g. /files/.env, so secrets stay blocked without re-nesting the guard.
func TestRenderVHostDirectoryIndexRuleDotfileNotShadowed(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "app.example.com",
		DocumentRoot: "/home/bob/public_html",
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
			{Path: "/files", Mode: "enabled"},
		},
	}

	out, err := nginx.RenderVHost(phpTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.NotContains(t, out, "location ^~ /files/")
	dotfileIdx := strings.Index(out, "location ~ /\\. {")
	require.GreaterOrEqual(t, dotfileIdx, 0, "server-level dotfile deny must be present")
	assert.Contains(t, out[dotfileIdx:], "deny all;")
}

// TestRenderVHostDirectoryIndexRuleHotlinkNotShadowed locks in that hotlink
// protection keeps gating protected assets inside the override subtree. The
// plain-prefix rule does not skip the server-level hotlink regex location.
func TestRenderVHostDirectoryIndexRuleHotlinkNotShadowed(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		HotlinkProtection: &provisioner.HotlinkProtectionInfo{
			Enabled:             true,
			ProtectedExtensions: []string{"jpg"},
		},
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
			{Path: "/downloads", Mode: "enabled"},
		},
	}

	out, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.NotContains(t, out, "location ^~ /downloads/")
	// Server-level hotlink gate stays and keeps precedence for .jpg.
	assert.Contains(t, out, "location ~* \\.(jpg)$ {")
}

// TestRenderVHostDirectoryIndexRuleDisabledPHPKeepsFrontController proves a
// "disabled" rule on a PHP site keeps the app working: listing off and the
// front-controller fallback survives for non-file requests.
func TestRenderVHostDirectoryIndexRuleDisabledPHPKeepsFrontController(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:               "app.example.com",
		DocumentRoot:       "/home/bob/public_html",
		DirectoryIndexMode: "enabled",
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
			{Path: "/api", Mode: "disabled"},
		},
	}

	out, err := nginx.RenderVHost(phpTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	block := blockAfter(t, out, "location /api/ {")
	assert.Contains(t, block, "autoindex off;")
	assert.Contains(t, block, "try_files $uri $uri/ /index.php?$args;")
}

func TestRenderVHostDirectoryIndexRuleRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		rule provisioner.DirectoryIndexRuleInfo
	}{
		{"path escape", provisioner.DirectoryIndexRuleInfo{Path: "/../etc", Mode: "enabled"}},
		{"nested path escape", provisioner.DirectoryIndexRuleInfo{Path: "/safe/../../etc", Mode: "enabled"}},
		{"document root", provisioner.DirectoryIndexRuleInfo{Path: "/", Mode: "enabled"}},
		{"acme challenge", provisioner.DirectoryIndexRuleInfo{Path: "/.well-known/acme-challenge/x", Mode: "disabled"}},
		{"acme challenge normalized", provisioner.DirectoryIndexRuleInfo{Path: "/.well-known/acme-challenge", Mode: "disabled"}},
		{"reserved error pages", provisioner.DirectoryIndexRuleInfo{Path: "/__phpanel_errors", Mode: "enabled"}},
		{"unsafe nginx character", provisioner.DirectoryIndexRuleInfo{Path: "/safe;deny-all", Mode: "enabled"}},
		{"invalid mode", provisioner.DirectoryIndexRuleInfo{Path: "/ok", Mode: "bogus"}},
		{"default mode", provisioner.DirectoryIndexRuleInfo{Path: "/ok", Mode: "default"}},
		{"empty path", provisioner.DirectoryIndexRuleInfo{Path: "", Mode: "enabled"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			domain := provisioner.DomainInfo{
				Name:                "static.example.com",
				DocumentRoot:        "/home/bob/public_html",
				DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{tc.rule},
			}
			_, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
			require.Error(t, err)
		})
	}
}

// TestRenderVHostDirectoryIndexRuleACMEReachable guards the renewal
// invariant: even a rule on /.well-known never shadows the longer-prefix
// ACME challenge location, which nginx matches first by longest prefix.
func TestRenderVHostDirectoryIndexRuleACMEReachable(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
			{Path: "/downloads", Mode: "enabled"},
			{Path: "/.well-known", Mode: "enabled"},
		},
	}

	out, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	// The ACME location keeps its ^~ longest-prefix guarantee.
	assert.Contains(t, out, "location ^~ /.well-known/acme-challenge/")
	// The tenant rule renders as a plain prefix that cannot pre-empt it.
	assert.Contains(t, out, "location /.well-known/ {")
}

// TestRenderVHostDirectoryIndexRuleOverlapsRenderBoth shows overlapping
// rules each render once; nginx longest-prefix matching resolves precedence.
func TestRenderVHostDirectoryIndexRuleOverlapsRenderBoth(t *testing.T) {
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{
			{Path: "/a/b", Mode: "disabled"},
			{Path: "/a", Mode: "enabled"},
		},
	}

	out, err := nginx.RenderVHost(staticTenant(), domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	parent := blockAfter(t, out, "location /a/ {")
	child := blockAfter(t, out, "location /a/b/ {")
	assert.Contains(t, parent, "autoindex on;")
	assert.Contains(t, child, "autoindex off;")
	assert.Equal(t, 1, strings.Count(out, "location /a/ {"))
	assert.Equal(t, 1, strings.Count(out, "location /a/b/ {"))
}
