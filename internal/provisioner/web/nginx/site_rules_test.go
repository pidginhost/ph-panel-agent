package nginx

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func siteRulesDomain() provisioner.DomainInfo {
	return provisioner.DomainInfo{Name: "rules.example", DocumentRoot: "public_html"}
}

func renderWithSiteRules(t *testing.T, runtime string, d provisioner.DomainInfo) (string, error) {
	t.Helper()
	return RenderVHostWithDirs(goldenTenant(runtime, "8.4", d), d, staticDirs(t))
}

func TestSiteRedirectsWithWildcardsAndPaths(t *testing.T) {
	d := siteRulesDomain()
	d.Redirects = []provisioner.HTTPRedirectInfo{
		{SourcePath: "/docs/*", TargetURL: "/manual/:splat", StatusCode: 308},
		{SourcePath: "/old", TargetURL: "/new"},
		{SourcePath: "/exact", TargetURL: "https://example.org/x"},
	}
	vhost, err := renderWithSiteRules(t, "php", d)
	require.NoError(t, err)
	assert.Contains(t, vhost, `    if ($ph_ru ~ "^(?!/\.well-known/acme-challenge/|\z)/docs(?:[/\x5c]+(?<ph_s>[^?]*))?(?:\?|$)") {
        return 308 "/manual/${ph_s}$is_args$args";
    }`)
	assert.Contains(t, vhost, `    if ($ph_ru ~ "^(?!/\.well-known/acme-challenge/|\z)/old(?:\?|$)") {
        return 301 "/new$is_args$args";
    }`)
	assert.Contains(t, vhost, "location = /exact {\n        return 301 https://example.org/x;", "an exact redirect to a URL keeps its location")
	assert.NotContains(t, vhost, "location = /old")
	// Before the location blocks: nginx runs server-level ifs first.
	assert.Less(t, strings.Index(vhost, `"^(?!/\.well-known`), strings.Index(vhost, "location ^~ /.well-known/acme-challenge/"))

	static := staticDomain("static.example", "static.example")
	static.Redirects = d.Redirects[:1]
	vhost, err = RenderVHostWithDirs(goldenTenant("static", "", static), static, staticDirs(t))
	require.NoError(t, err)
	assert.Contains(t, vhost, `return 308 "/manual/${ph_s}$is_args$args";`, "a static site keeps the domain's redirects")
}

func TestSiteRedirectsRefused(t *testing.T) {
	for _, r := range []provisioner.HTTPRedirectInfo{
		{SourcePath: "/docs/*", TargetURL: "/manual/:splat", PreservePath: true},
		{SourcePath: "/a", TargetURL: "/b/:splat"},
		{SourcePath: "/a/*", TargetURL: "/a/b"},
		{SourcePath: "/a", TargetURL: "//evil.example/"},
		{SourcePath: "/a", TargetURL: "javascript:alert(1)"},
		{SourcePath: "/.well-known/acme-challenge/*", TargetURL: "/x"},
		{SourcePath: "/__phpanel_errors/*", TargetURL: "/x"},
		{SourcePath: "/a*", TargetURL: "/x"},
		{SourcePath: "/a", TargetURL: "/b", StatusCode: 303},
	} {
		d := siteRulesDomain()
		d.Redirects = []provisioner.HTTPRedirectInfo{r}
		_, err := renderWithSiteRules(t, "php", d)
		assert.Error(t, err, "%+v", r)
	}
}

func TestSiteHeadersDenyAndAssetCache(t *testing.T) {
	d := siteRulesDomain()
	d.SiteRules = provisioner.SiteRulesInfo{
		Headers: []provisioner.SiteHeaderRuleInfo{
			{Path: "/*", Values: []provisioner.SiteHeaderInfo{{Name: "X-Frame-Options", Value: "SAMEORIGIN"}}},
			{Path: "/downloads/*", Values: []provisioner.SiteHeaderInfo{{Name: "Cache-Control", Value: "no-store"}, {Name: "X-Robots-Tag", Value: `noindex "$x"`}}},
		},
		DenyPaths:  []string{"/private/*", "/backup.zip"},
		AssetCache: true,
	}
	assert.Contains(t, staticSitesHTTPConfig, `"~*^(?:200|206|304):::/.*\.(?:`+staticAssetExtensions+`)\z" "public, max-age=2592000";`)
	d.Redirects = []provisioner.HTTPRedirectInfo{{SourcePath: "/private/*", TargetURL: "/"}}
	for _, runtime := range []string{"php", "node", "static"} {
		vhost, err := renderWithSiteRules(t, runtime, d)
		require.NoError(t, err, runtime)
		want := []string{
			"    if ($ph_uri = \"\") {\n        set $ph_uri $uri;\n    }",
			"    set $ph_h1 \"\";\n    set $ph_h2 \"\";",
			"    if ($ph_uri ~ \"^/\\.well-known/acme-challenge/\") {\n        set $ph_site_cc \"\";\n        break;\n    }",
			"    if ($ph_uri ~ \"^(?:/|\\z)\") {\n        set $ph_h1 \"SAMEORIGIN\";\n    }",
			"    if ($ph_uri ~ \"^/downloads(?:/|\\z)\") {\n        set $ph_site_cc \"no-store\";\n        set $ph_h2 \"noindex \\\"${ph_dollar}x\\\"\";\n    }",
			"    add_header X-Frame-Options $ph_h1 always;\n    add_header X-Robots-Tag $ph_h2 always;\n    add_header Cache-Control $ph_site_cc;",
			"    if ($uri ~ \"^(?!/\\.well-known/acme-challenge/|/__phpanel_errors/)/private(?:/|\\z)\") {\n        return 403;\n    }",
			"    if ($uri ~ \"^(?!/\\.well-known/acme-challenge/|/__phpanel_errors/)/backup\\.zip\\z\") {\n        return 403;\n    }",
		}
		last := -1
		for _, w := range want {
			i := strings.Index(vhost, w)
			require.GreaterOrEqual(t, i, 0, "%s: missing\n%s\nin\n%s", runtime, w, vhost)
			assert.Greater(t, i, last, "%s: out of order: %s", runtime, w)
			last = i
		}
		// Denied paths answer 403 before any redirect of the domain.
		assert.Less(t, strings.Index(vhost, "return 403;"), strings.Index(vhost, `return 301 "/$is_args$args";`), runtime)
	}

	static := staticDomain("static.example", "static.example")
	static.SiteRules = d.SiteRules
	vhost, err := RenderVHostWithDirs(goldenTenant("php", "8.4", static), static, staticDirs(t))
	require.NoError(t, err)
	assert.NotContains(t, vhost, "ph_site_cc", "a static site takes its rules from its own file")
	assert.NotContains(t, vhost, "return 403;")
}

func TestSiteAssetCacheExcludesRestrictedResponses(t *testing.T) {
	// Authenticated requests and IP-restricted sites must never opt in
	// to shared caches just because an address ends in an asset extension.
	assert.Contains(t, staticSitesHTTPConfig, `map "$status:$upstream_addr:$remote_user:$uri" $ph_site_cc`)
	d := siteRulesDomain()
	d.SiteRules.AssetCache = true
	d.IPAccessRules = []provisioner.IPAccessRuleInfo{{Action: "deny", CIDR: "192.0.2.0/24"}}
	vhost, err := renderWithSiteRules(t, "php", d)
	require.NoError(t, err)
	assert.NotContains(t, vhost, "add_header Cache-Control")

	d.SiteRules.Headers = []provisioner.SiteHeaderRuleInfo{{
		Path: "/private/*", Values: []provisioner.SiteHeaderInfo{{Name: "Cache-Control", Value: "no-store"}},
	}}
	vhost, err = renderWithSiteRules(t, "php", d)
	require.NoError(t, err)
	assert.Contains(t, vhost, `set $ph_site_cc "";`)
	assert.Contains(t, vhost, `set $ph_site_cc "no-store";`)
	assert.Contains(t, vhost, "add_header Cache-Control $ph_site_cc;")
}

func TestSiteHeadersRefused(t *testing.T) {
	for _, rule := range []provisioner.SiteHeaderRuleInfo{
		{Path: "/*", Values: []provisioner.SiteHeaderInfo{{Name: "Set-Cookie", Value: "a=b"}}},
		{Path: "/*", Values: []provisioner.SiteHeaderInfo{{Name: "X-A", Value: "a\nb"}}},
		{Path: "/*", Values: []provisioner.SiteHeaderInfo{{Name: "X A", Value: "b"}}},
		{Path: "/*", Values: []provisioner.SiteHeaderInfo{{Name: strings.Repeat("X", maxStaticToken+1), Value: "b"}}},
		{Path: "/*"},
		{Path: "relative", Values: []provisioner.SiteHeaderInfo{{Name: "X-A", Value: "b"}}},
	} {
		d := siteRulesDomain()
		d.SiteRules.Headers = []provisioner.SiteHeaderRuleInfo{rule}
		_, err := renderWithSiteRules(t, "php", d)
		assert.Error(t, err, "%+v", rule)
	}
	for _, path := range []string{"", "private", "/a/../b", "/a*", "/.well-known/acme-challenge/*", "/*"} {
		d := siteRulesDomain()
		d.SiteRules.DenyPaths = []string{path}
		_, err := renderWithSiteRules(t, "php", d)
		assert.Error(t, err, "deny %q", path)
	}
}

func TestSiteFrontControllers(t *testing.T) {
	d := siteRulesDomain()
	d.SiteRules.FrontControllers = []provisioner.FrontControllerInfo{
		{Path: "/blog", Script: "/blog/index.php"},
		{Path: "/", Script: "/app.php"},
	}
	d.ProtectedDirs = []provisioner.ProtectedDirectoryInfo{{Path: "/blog/wp-admin", Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "ann", PasswordHash: "$apr1$x$y"}}}}
	d.DirectoryIndexRules = []provisioner.DirectoryIndexRuleInfo{{Path: "/files", Mode: "disabled"}}
	tenant := goldenTenant("php", "8.4", d)
	dirs := staticDirs(t)
	planned, err := planProtectedDirectories(dirs.ConfigDir, tenant, d)
	require.NoError(t, err)
	vhost, err := renderVHostFull(tenant, d, dirs, protectedDirectoryEntries(planned), nil, "")
	require.NoError(t, err)
	assert.Contains(t, vhost, "    location /blog/ {\n        try_files $uri $uri/ /blog/index.php?$args;\n    }")
	assert.Contains(t, vhost, "    location / {\n        try_files $uri $uri/ /app.php?$args;\n    }")
	assert.Contains(t, vhost, "    location /files/ {\n        autoindex off;\n        try_files $uri $uri/ /app.php?$args;")
	assert.Contains(t, vhost, "    location ^~ /blog/wp-admin/ {\n        auth_basic", "the protected folder keeps its own prefix")
	assert.Equal(t, 3, strings.Count(vhost, "try_files $uri $uri/ /blog/index.php?$args;"), "a protected folder inside a front controller uses its script")
	assert.NotContains(t, vhost, " /index.php?$args", "no handler falls back to the default script")

	for _, runtime := range []string{"node", "static"} {
		vhost, err := renderWithSiteRules(t, runtime, d)
		require.NoError(t, err)
		assert.NotContains(t, vhost, ".php?$args", "front controllers are for PHP sites only")
	}
}

func TestSiteFrontControllersRefused(t *testing.T) {
	protected := []provisioner.ProtectedDirectoryInfo{{Path: "/members", Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "ann", PasswordHash: "$apr1$x$y"}}}}
	tests := []struct {
		name      string
		fc        []provisioner.FrontControllerInfo
		protected []provisioner.ProtectedDirectoryInfo
		index     []provisioner.DirectoryIndexRuleInfo
	}{
		{"inside a protected folder", []provisioner.FrontControllerInfo{{Path: "/members/blog", Script: "/members/blog/index.php"}}, protected, nil},
		{"at a protected folder", []provisioner.FrontControllerInfo{{Path: "/members", Script: "/members/index.php"}}, protected, nil},
		{"same folder as an index rule", []provisioner.FrontControllerInfo{{Path: "/files", Script: "/files/index.php"}}, nil, []provisioner.DirectoryIndexRuleInfo{{Path: "/files", Mode: "enabled"}}},
		{"twice", []provisioner.FrontControllerInfo{{Path: "/blog", Script: "/a.php"}, {Path: "/blog/", Script: "/b.php"}}, nil, nil},
		{"root twice", []provisioner.FrontControllerInfo{{Path: "/", Script: "/a.php"}, {Path: "/", Script: "/b.php"}}, nil, nil},
		{"not php", []provisioner.FrontControllerInfo{{Path: "/blog", Script: "/blog/index.html"}}, nil, nil},
		{"relative script", []provisioner.FrontControllerInfo{{Path: "/blog", Script: "index.php"}}, nil, nil},
		{"dot segment", []provisioner.FrontControllerInfo{{Path: "/blog/../x", Script: "/index.php"}}, nil, nil},
		{"dot folder", []provisioner.FrontControllerInfo{{Path: "/.git", Script: "/index.php"}}, nil, nil},
		{"unsafe character", []provisioner.FrontControllerInfo{{Path: "/blog;", Script: "/index.php"}}, nil, nil},
		{"unsafe script", []provisioner.FrontControllerInfo{{Path: "/blog", Script: "/index.php?$x"}}, nil, nil},
		{"reserved", []provisioner.FrontControllerInfo{{Path: "/__phpanel_errors", Script: "/index.php"}}, nil, nil},
		{"wildcard", []provisioner.FrontControllerInfo{{Path: "/blog/*", Script: "/index.php"}}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := siteRulesDomain()
			d.SiteRules.FrontControllers = tt.fc
			d.ProtectedDirs = tt.protected
			d.DirectoryIndexRules = tt.index
			tenant := goldenTenant("php", "8.4", d)
			dirs := staticDirs(t)
			planned, err := planProtectedDirectories(dirs.ConfigDir, tenant, d)
			require.NoError(t, err)
			_, err = renderVHostFull(tenant, d, dirs, protectedDirectoryEntries(planned), nil, "")
			assert.Error(t, err)
		})
	}
}

func TestCanonicalNameOfAnySite(t *testing.T) {
	dirs := staticDirs(t)
	d := siteRulesDomain()
	d.Aliases = []string{"www.rules.example"}
	d.CanonicalName = "www.rules.example"
	d.SSLEnabled = true
	writeGoldenCert(t, dirs.CertDir, d.Name)
	vhost, err := RenderVHostWithDirs(goldenTenant("php", "8.4", d), d, dirs)
	require.NoError(t, err)
	assert.Contains(t, vhost, "server_name rules.example;")
	assert.Contains(t, vhost, "server_name www.rules.example;")
	assert.Equal(t, 2, strings.Count(vhost, "return 301 https://www.rules.example$request_uri;"))
	// The redirecting names serve certificate challenges from the tenant's
	// document root, with the same symlink guard as the site.
	assert.Equal(t, 2, strings.Count(vhost, "        root /home/alice/public_html;\n        disable_symlinks if_not_owner from=/home/alice;"), vhost)

	d.CanonicalName = "other.example"
	_, err = RenderVHostWithDirs(goldenTenant("php", "8.4", d), d, dirs)
	assert.ErrorContains(t, err, "canonical")
}

func TestSiteRulesPassLiveNginx(t *testing.T) {
	d := siteRulesDomain()
	d.Redirects = []provisioner.HTTPRedirectInfo{
		{SourcePath: "/docs/*", TargetURL: "https://example.org/manual/:splat#top", StatusCode: 308},
		{SourcePath: "/old", TargetURL: "/new?x=1"},
		{SourcePath: "/exact", TargetURL: "https://example.org/x"},
	}
	d.SiteRules = provisioner.SiteRulesInfo{
		Headers:          []provisioner.SiteHeaderRuleInfo{{Path: "/*", Values: []provisioner.SiteHeaderInfo{{Name: "Content-Security-Policy", Value: `default-src 'self'; script-src "x" $y \z`}, {Name: "Cache-Control", Value: "no-cache"}}}},
		DenyPaths:        []string{"/private/*", "/café.txt"},
		FrontControllers: []provisioner.FrontControllerInfo{{Path: "/blog", Script: "/blog/index.php"}, {Path: "/", Script: "/app.php"}},
		AssetCache:       true,
	}
	d.Aliases = []string{"www.rules.example"}
	d.CanonicalName = "rules.example"
	for _, runtime := range []string{"php", "node"} {
		t.Run(runtime, func(t *testing.T) {
			tenant, domlogsDir := liveTenant(t, "alice")
			tenant.Runtime = provisioner.RuntimeInfo{Runtime: runtime, Version: "8.4"}
			tenant.Domains = []provisioner.DomainInfo{d}
			vhost, err := renderVHostFull(tenant, d, VHostDirs{SocketDir: "/run/phpanel", CertDir: t.TempDir(), ModsecDir: DefaultModsecDir, DomlogsDir: domlogsDir}, nil, nil, "")
			require.NoError(t, err)
			require.NoError(t, liveNginxCheck(t, []*provisioner.TenantInfo{tenant}, staticSitesHTTPConfig, vhost))
		})
	}
}

// Panel redirects have no order of their own: an exact path wins over a
// folder, and a deeper folder over the one it sits in.
func TestSiteRedirectsMostSpecificFirst(t *testing.T) {
	d := siteRulesDomain()
	d.Redirects = []provisioner.HTTPRedirectInfo{
		{SourcePath: "/docs/*", TargetURL: "/manual/:splat"},
		{SourcePath: "/docs/api/*", TargetURL: "/api/:splat"},
		{SourcePath: "/docs/old", TargetURL: "/new"},
	}
	vhost, err := renderWithSiteRules(t, "php", d)
	require.NoError(t, err)
	exact := strings.Index(vhost, `/docs/old(?:\?|$)`)
	deeper := strings.Index(vhost, `/docs/api(?:[/`)
	folder := strings.Index(vhost, `/docs(?:[/`)
	require.True(t, exact > 0 && deeper > 0 && folder > 0, vhost)
	assert.Less(t, exact, deeper)
	assert.Less(t, deeper, folder)
}

func TestSiteRedirectsRejectAmbiguousSources(t *testing.T) {
	for _, tc := range []struct{ source, otherTarget string }{
		{"/old", "/another"},
		{"/old", "https://other.example/"},
		{"/old/*", "https://other.example/:splat"},
	} {
		d := siteRulesDomain()
		d.Redirects = []provisioner.HTTPRedirectInfo{
			{SourcePath: tc.source, TargetURL: "/new"},
			{SourcePath: " " + tc.source + " ", TargetURL: tc.otherTarget},
		}
		_, err := renderWithSiteRules(t, "php", d)
		assert.ErrorContains(t, err, "duplicate redirect", tc)
	}
}

func TestSiteRedirectLocationPrecedence(t *testing.T) {
	d := siteRulesDomain()
	d.Redirects = []provisioner.HTTPRedirectInfo{
		{SourcePath: "/*", TargetURL: "https://default.example/:splat"},
		{SourcePath: "/docs", TargetURL: "https://docs.example"},
		{SourcePath: "/docs/v1/", TargetURL: "https://archive.example", PreservePath: true},
		{SourcePath: "/docs/*", TargetURL: "/manual/:splat"},
		{SourcePath: "/docs/v1/api/*", TargetURL: "/api/:splat"},
	}
	vhost, err := renderWithSiteRules(t, "php", d)
	require.NoError(t, err)
	last := -1
	for _, part := range []string{
		`if ($uri ~ "^/docs\z") {` + "\n" + `        set $ph_ru "";`,
		`/docs/v1/api(?:[/`,
		`if ($uri ~ "^/docs/v1/") {` + "\n" + `        set $ph_ru "";`,
		`/docs(?:[/`,
		`return 301 "https://default.example/`,
		"location = /docs {",
		"location ^~ /docs/v1/ {",
	} {
		i := strings.Index(vhost, part)
		require.Greater(t, i, last, "missing or out of order: %s", part)
		last = i
	}

	d.Redirects[2].SourcePath = "/docs/" + strings.Repeat("+", maxStaticToken/4)
	_, err = renderWithSiteRules(t, "php", d)
	assert.ErrorContains(t, err, "too long")
}

// PHP runs /a.php for /a.php/x too, so a denied script stays denied there.
func TestDeniedScriptStaysDeniedWithPathInfo(t *testing.T) {
	var b strings.Builder
	require.NoError(t, writeSiteDeny(&b, []string{"/xmlrpc.php", "/backup.zip"}))
	patterns := regexp.MustCompile(`"(.+)"`).FindAllStringSubmatch(b.String(), -1)
	require.Len(t, patterns, 2)
	matches := func(i int, uri string) bool {
		// The guard is a lookahead, which RE2 lacks; it does not apply here.
		return regexp.MustCompile(strings.Replace(patterns[i][1], denyGuard, "", 1)).MatchString(uri)
	}
	for _, uri := range []string{"/xmlrpc.php", "/xmlrpc.php/", "/xmlrpc.php/x"} {
		assert.True(t, matches(0, uri), uri)
	}
	assert.False(t, matches(0, "/xmlrpc.phps"))
	assert.True(t, matches(1, "/backup.zip"))
	assert.False(t, matches(1, "/backup.zip/x"), "an exact path that is no script stays exact")
}
