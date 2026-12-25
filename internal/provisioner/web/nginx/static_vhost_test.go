package nginx

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func staticDomain(name, site string) provisioner.DomainInfo {
	return provisioner.DomainInfo{
		Name:         name,
		DocumentRoot: provisioner.StaticDocumentRoot(site),
		StaticSite:   &provisioner.StaticSiteInfo{SPAMode: "auto", ReleaseID: "3f0c6a7e-7c4b-4b8e-9a41-2f1d5c0e8b11", Site: site},
	}
}

func staticDirs(t *testing.T) VHostDirs {
	t.Helper()
	root := t.TempDir()
	return VHostDirs{
		ConfigDir:  filepath.Join(root, "conf"),
		SocketDir:  "/run/phpanel",
		CertDir:    filepath.Join(root, "certs"),
		ModsecDir:  "/etc/nginx/modsec/phpanel",
		DomlogsDir: "/var/log/phpanel/domlogs",
	}
}

func TestStaticVHost(t *testing.T) {
	dirs := staticDirs(t)
	static := staticDomain("static.example", "static.example")
	php := provisioner.DomainInfo{Name: "php.example", DocumentRoot: "public_html"}
	tenant := goldenTenant("php", "8.4", static, php)

	vhost, err := RenderVHostWithDirs(tenant, static, dirs)
	require.NoError(t, err)
	assert.Contains(t, vhost, "root /home/alice/sites/static.example/current;\n")
	assert.NotContains(t, vhost, "fastcgi_pass")
	assert.NotContains(t, vhost, "index.php")
	assert.NotContains(t, vhost, "proxy_pass")
	assert.Contains(t, vhost, "    include /etc/phpanel/static/static.example.conf;\n",
		"the rules file is included from the default directory")
	assert.Contains(t, vhost, "location ^~ /.well-known/acme-challenge/ {\n        auth_basic off;\n        root /var/lib/phpanel/static-acme/static.example;\n    }",
		"challenges are served from the agent-owned directory, not through current")
	assert.Contains(t, vhost, "location @ph_previous {")
	assert.Contains(t, vhost, "root /home/alice/sites/static.example/previous;")
	assert.NotContains(t, vhost, "location @ph_fallback", "the rules file defines the fallback")
	// $ph_uri and $ph_hashed are set before the include: its ACME break
	// would skip anything after it.
	include := strings.Index(vhost, "include /etc/phpanel/static/")
	for _, before := range []string{"set $ph_uri $uri;", "set $ph_hashed 1;", "set $ph_hashed 2;", "set $ph_html $uri.html;", "add_header Cache-Control $ph_cc always;", "gzip_vary on;"} {
		at := strings.Index(vhost, before)
		require.NotEqual(t, -1, at, before)
		assert.Less(t, at, include, before)
	}

	// An address ending in / has no name to add .html to: its .html would
	// be a dot file.
	assert.Contains(t, vhost, "    set $ph_html $uri.html;\n    if ($uri ~ \"/$\") {\n        set $ph_html $uri;\n    }\n")
	// Broad first, strict second: a strict name is broad as well.
	assert.Less(t, strings.Index(vhost, "set $ph_hashed 2;"), strings.Index(vhost, "set $ph_hashed 1;"))
	// The folder slash leaves dot paths other than .well-known alone, so
	// they reach the dot location's 404.
	assert.Contains(t, vhost, `rewrite "^(?!.*/\.(?!well-known(?:/|$)))(.*[^/])$" $1/ permanent;`)

	dirs.StaticDir = "/srv/static-rules"
	vhost, err = RenderVHostWithDirs(tenant, static, dirs)
	require.NoError(t, err)
	assert.Contains(t, vhost, "    include /srv/static-rules/static.example.conf;\n")

	alone := goldenTenant("php", "8.4", php)
	want, err := RenderVHostWithDirs(alone, php, dirs)
	require.NoError(t, err)
	got, err := RenderVHostWithDirs(tenant, php, dirs)
	require.NoError(t, err)
	assert.Equal(t, want, got, "a static domain changes nothing for its neighbour")
	assert.Contains(t, got, "fastcgi_pass")
}

// TestStaticVHostGolden records the static vhost in full, in HTTP and TLS
// form, with every site control.
func TestStaticVHostGolden(t *testing.T) {
	SetLegacyHTTP2(t, false)
	dirs := staticDirs(t)
	root := filepath.Dir(dirs.ConfigDir)
	domain := goldenDomains()["controls"]
	domain.Name = "static.example"
	domain.DocumentRoot = provisioner.StaticDocumentRoot("static.example")
	domain.StaticSite = &provisioner.StaticSiteInfo{SPAMode: "on", Site: "static.example"}
	writeGoldenCert(t, dirs.CertDir, domain.Name)
	rendered := map[string]string{}
	for _, tls := range []bool{false, true} {
		domain.SSLEnabled = tls
		vhost, err := RenderVHostWithDirs(goldenTenant("php", "8.4", domain), domain, dirs)
		require.NoError(t, err)
		name := "controls-http.conf"
		if tls {
			name = "controls-tls.conf"
		}
		rendered[name] = strings.ReplaceAll(vhost, root, "/@tmp")
	}
	dir := filepath.Join("testdata", "static-vhosts")
	if *updateGolden {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		for name, vhost := range rendered {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(vhost), 0o644))
		}
	}
	for name, vhost := range rendered {
		want, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err, name)
		assert.Equal(t, string(want), vhost, name)
	}
}

// staticHandlerProblems lists what would bypass the static handlers: a
// try_files that does not end in one of them, PHP, or a location that
// stops inheriting the server's add_header or error_page lines. Only a
// location that looks for an asset has error_page lines: 404 to
// @ph_previous, and those of the server for the other codes.
func staticHandlerProblems(vhost string) []string {
	var problems []string
	wantPages := []string{"error_page 404 = @ph_previous;"}
	for line := range strings.Lines(vhost) {
		page, ok := strings.CutPrefix(line, "    error_page ")
		if ok && !strings.HasPrefix(page, "404 ") {
			wantPages = append(wantPages, "error_page "+strings.TrimSpace(page))
		}
	}
	var pages []string
	asset := false
	var blocks []string
	scanner := bufio.NewScanner(strings.NewReader(vhost))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		inLocation := ""
		for _, b := range blocks {
			if strings.HasPrefix(b, "location ") {
				inLocation = b
			}
		}
		switch {
		case strings.HasSuffix(line, "{"):
			blocks = append(blocks, line)
		case line == "}":
			if len(blocks) > 0 {
				if strings.HasPrefix(blocks[len(blocks)-1], "location ") {
					if asset && !slices.Equal(pages, wantPages) || !asset && len(pages) > 0 {
						problems = append(problems, fmt.Sprintf("%s error pages %q", inLocation, pages))
					}
					pages, asset = nil, false
				}
				blocks = blocks[:len(blocks)-1]
			}
		case strings.Contains(line, "index.php"), strings.Contains(line, "fastcgi"), strings.Contains(line, "proxy_pass"):
			problems = append(problems, "backend: "+line)
		case strings.HasPrefix(line, "try_files "):
			if strings.Contains(line, "$uri.html") {
				problems = append(problems, "dot html: "+inLocation+" "+line)
			}
			if inLocation == "location @ph_previous {" {
				if line != "try_files $uri =404;" {
					problems = append(problems, "previous: "+line)
				}
				continue
			}
			asset = line == staticFileTry
			if !strings.HasSuffix(line, " @ph_fallback;") && !strings.HasSuffix(line, " @ph_previous;") {
				problems = append(problems, inLocation+" "+line)
			}
		case strings.HasPrefix(line, "error_page "):
			if inLocation != "" {
				pages = append(pages, line)
			}
		case strings.HasPrefix(line, "add_header "):
			if inLocation != "" {
				problems = append(problems, inLocation+" "+line)
			}
		}
	}
	return problems
}

func TestStaticVHostWithEverySiteControl(t *testing.T) {
	controls := goldenDomains()["controls"]
	root := goldenDomains()["root"]
	cases := map[string]func(*provisioner.DomainInfo){
		"protected directory": func(d *provisioner.DomainInfo) { d.ProtectedDirs = controls.ProtectedDirs },
		"root protection":     func(d *provisioner.DomainInfo) { d.ProtectedDirs = root.ProtectedDirs },
		"ip rule":             func(d *provisioner.DomainInfo) { d.IPAccessRules = controls.IPAccessRules },
		"hotlink":             func(d *provisioner.DomainInfo) { d.HotlinkProtection = controls.HotlinkProtection },
		"panel redirect":      func(d *provisioner.DomainInfo) { d.Redirects = controls.Redirects },
		"root redirect":       func(d *provisioner.DomainInfo) { d.Redirects = root.Redirects },
		"listing":             func(d *provisioner.DomainInfo) { d.DirectoryIndexMode = "enabled" },
		"listing rule": func(d *provisioner.DomainInfo) {
			d.DirectoryIndexRules = controls.DirectoryIndexRules
		},
		"error page": func(d *provisioner.DomainInfo) { d.ErrorPages = controls.ErrorPages },
		"waf":        func(d *provisioner.DomainInfo) { d.WAFMode = "on" },
		"all": func(d *provisioner.DomainInfo) {
			name, docRoot, static := d.Name, d.DocumentRoot, d.StaticSite
			*d = controls
			d.Name, d.DocumentRoot, d.StaticSite = name, docRoot, static
		},
	}
	for name, apply := range cases {
		for _, tls := range []bool{false, true} {
			t.Run(name+map[bool]string{false: " http", true: " tls"}[tls], func(t *testing.T) {
				dirs := staticDirs(t)
				domain := staticDomain("static.example", "static.example")
				apply(&domain)
				domain.SSLEnabled = tls
				if tls {
					writeGoldenCert(t, dirs.CertDir, domain.Name)
				}
				for _, runtime := range []string{"php", "node", "static"} {
					vhost, err := RenderVHostWithDirs(goldenTenant(runtime, "8.4", domain), domain, dirs)
					require.NoError(t, err)
					assert.Empty(t, staticHandlerProblems(vhost), "%s:\n%s", runtime, vhost)
					assert.Equal(t, 1, strings.Count(vhost, "include /etc/phpanel/static/static.example.conf;"))
					assert.Equal(t, tls, strings.Contains(vhost, "listen 443"))
				}
			})
		}
	}
}

// TestStaticExactHandler: nginx matches an exact location before the regex
// ones, so it must answer as they would.
func TestStaticExactHandler(t *testing.T) {
	const (
		page = "try_files $uri $ph_html $uri/index.html @ph_fallback;"
		file = "try_files $uri @ph_previous;"
	)
	for path, want := range map[string]string{
		"/private":                          page,
		"/manual.pdf":                       page,
		"/assets":                           page,
		"/assets/manual.pdf":                page,
		"/_astro":                           page,
		"/_astro/":                          page,
		"/_next/data/abc/x.txt":             page,
		"/app.js":                           file,
		"/_astro/model.Aa1Bb2Cc.glb":        file,
		"/_next/static/abc/x.txt":           file,
		"/_nuxt/LICENSES":                   file,
		"/_app/immutable/x.bin":             file,
		"/assets/doc-Aa1Bb2Cc.pdf":          file,
		"/assets/docs/site-settings.pdf":    file,
		"/_astro/.env":                      "return 404;",
		"/_astro/x.php":                     "return 404;",
		"/.well-known/assets/x-Aa1Bb2Cc.md": page,
	} {
		assert.Equal(t, want, staticExactHandler(path, nil, "$uri/index.html"), path)
	}
}

func TestStaticVHostListing(t *testing.T) {
	dirs := staticDirs(t)
	domain := staticDomain("static.example", "static.example")
	domain.DirectoryIndexRules = []provisioner.DirectoryIndexRuleInfo{{Path: "/files", Mode: "enabled"}, {Path: "/quiet", Mode: "disabled"}}
	vhost, err := RenderVHostWithDirs(goldenTenant("php", "8.4", domain), domain, dirs)
	require.NoError(t, err)
	assert.Contains(t, vhost, "location /files/ {\n        autoindex on;\n        try_files $uri $ph_html $uri/ @ph_fallback;\n    }")
	assert.Contains(t, vhost, "location /quiet/ {\n        autoindex off;\n        try_files $uri $ph_html $uri/index.html @ph_fallback;\n    }")
	assert.Contains(t, vhost, "location / {\n        try_files $uri $ph_html $uri/index.html @ph_fallback;\n    }")

	domain.DirectoryIndexMode = "enabled"
	vhost, err = RenderVHostWithDirs(goldenTenant("php", "8.4", domain), domain, dirs)
	require.NoError(t, err)
	assert.Contains(t, vhost, "location / {\n        try_files $uri $ph_html $uri/ @ph_fallback;\n    }")
}

// TestStaticVHostErrorPageOrder: nginx uses the first error_page of a
// status, so not_found comes first. An explicit panel page replaces the
// default route that would otherwise try the version's 404.html.
func TestStaticVHostErrorPageOrder(t *testing.T) {
	dirs := staticDirs(t)
	domain := staticDomain("static.example", "static.example")
	domain.ErrorPages = []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<p>missing</p>"}}
	vhost, err := RenderVHostWithDirs(goldenTenant("php", "8.4", domain), domain, dirs)
	require.NoError(t, err)
	include := strings.Index(vhost, "include /etc/phpanel/static/static.example.conf;")
	panel := strings.Index(vhost, "error_page 404 /__phpanel_errors/404.html;")
	require.True(t, include >= 0 && panel >= 0, vhost)
	assert.Less(t, include, panel)
	assert.NotContains(t, vhost, "static-404.html")
	domain.ErrorPages = nil
	vhost, err = RenderVHostWithDirs(goldenTenant("php", "8.4", domain), domain, dirs)
	require.NoError(t, err)
	assert.Contains(t, vhost, "error_page 404 /__phpanel_errors/static-404.html;")
	assert.Contains(t, vhost, "rewrite ^ /404.html last;")
}

func TestStaticVHostRefusesOtherDocumentRoot(t *testing.T) {
	dirs := staticDirs(t)
	for name, domain := range map[string]provisioner.DomainInfo{
		"default root":    {Name: "static.example", StaticSite: &provisioner.StaticSiteInfo{Site: "static.example"}},
		"public_html":     {Name: "static.example", DocumentRoot: "public_html", StaticSite: &provisioner.StaticSiteInfo{Site: "static.example"}},
		"other site":      {Name: "static.example", DocumentRoot: "sites/other.example/current", StaticSite: &provisioner.StaticSiteInfo{Site: "static.example"}},
		"version folder":  {Name: "static.example", DocumentRoot: "sites/static.example/releases/x", StaticSite: &provisioner.StaticSiteInfo{Site: "static.example"}},
		"empty site":      {Name: "static.example", DocumentRoot: "sites//current", StaticSite: &provisioner.StaticSiteInfo{}},
		"traversal":       {Name: "static.example", DocumentRoot: "sites/../current", StaticSite: &provisioner.StaticSiteInfo{Site: ".."}},
		"nested site":     {Name: "static.example", DocumentRoot: "sites/a/b/current", StaticSite: &provisioner.StaticSiteInfo{Site: "a/b"}},
		"trailing dot":    {Name: "static.example", DocumentRoot: "sites/static.example./current", StaticSite: &provisioner.StaticSiteInfo{Site: "static.example."}},
		"dotted name":     {Name: "static.example.", DocumentRoot: "sites/static.example/current", StaticSite: &provisioner.StaticSiteInfo{Site: "static.example"}},
		"underscore":      {Name: "static.example", DocumentRoot: "sites/a_b/current", StaticSite: &provisioner.StaticSiteInfo{Site: "a_b"}},
		"nginx syntax":    {Name: "static.example", DocumentRoot: "sites/a;b/current", StaticSite: &provisioner.StaticSiteInfo{Site: "a;b"}},
		"too long a name": {Name: "static.example", DocumentRoot: "sites/" + strings.Repeat("a.", 125) + "ab/current", StaticSite: &provisioner.StaticSiteInfo{Site: strings.Repeat("a.", 125) + "ab"}},
	} {
		t.Run(name, func(t *testing.T) {
			tenant := goldenTenant("php", "8.4", domain)
			_, err := RenderVHostWithDirs(tenant, domain, dirs)
			require.Error(t, err)
			require.Error(t, ValidateVHostInputs(tenant, domain), "SSL preflight refuses it too")
		})
	}

	absolute := staticDomain("static.example", "static.example")
	absolute.DocumentRoot = "/home/alice/sites/static.example/current"
	_, err := RenderVHostWithDirs(goldenTenant("php", "8.4", absolute), absolute, dirs)
	require.NoError(t, err, "the same directory written as an absolute path")
}

func TestParkedDomainSharesRules(t *testing.T) {
	dirs := staticDirs(t)
	target := staticDomain("static.example", "static.example")
	parked := staticDomain("parked.example", "static.example")
	tenant := goldenTenant("php", "8.4", target, parked)

	vhost, err := RenderVHostWithDirs(tenant, parked, dirs)
	require.NoError(t, err)
	assert.Contains(t, vhost, "server_name parked.example;")
	assert.Contains(t, vhost, "root /home/alice/sites/static.example/current;\n")
	assert.Contains(t, vhost, "include /etc/phpanel/static/static.example.conf;")
	assert.NotContains(t, vhost, "parked.example.conf")
	assert.Contains(t, vhost, "root /home/alice/sites/static.example/previous;")
	assert.Contains(t, vhost, "root /var/lib/phpanel/static-acme/parked.example;")
	assert.NotContains(t, vhost, "static-acme/static.example")
}

func TestStaticPlaceholder(t *testing.T) {
	dirs := staticDirs(t)
	d := staticDomain("x.ro", "x.ro")
	d.StaticSite.Placeholder = true
	tenant := goldenTenant("static", "", d)
	_, err := RenderVHostWithDirs(tenant, d, dirs)
	require.ErrorContains(t, err, "release")
	d.StaticSite.ReleaseID = ""
	for _, tls := range []bool{false, true} {
		if tls {
			writeGoldenCert(t, dirs.CertDir, d.Name)
		}
		d.SSLEnabled = tls
		conf, err := RenderVHostWithDirs(tenant, d, dirs)
		require.NoError(t, err)
		assert.NotContains(t, conf, "/home/")
		assert.NotContains(t, conf, "/etc/phpanel/static/")
		for _, line := range []string{"return 404", "Cache-Control", "no-store", "error_page 404 /__phpanel_errors/unpublished.html;", "root /var/lib/phpanel/static-acme/x.ro;"} {
			assert.Contains(t, conf, line)
		}
		_, pages, err := planErrorPages(dirs.ConfigDir, tenant, d)
		require.NoError(t, err)
		require.Len(t, pages, 2)
		assert.Equal(t, "unpublished.html", pages[0].FileName)
		assert.Contains(t, string(pages[0].body), "Nothing has been published")
		assert.NotContains(t, string(pages[0].body), "Nu a fost publicat")
		assert.Equal(t, "ro-unpublished.html", pages[1].FileName)
		assert.Contains(t, string(pages[1].body), "Nu a fost publicat")
		assert.NotContains(t, string(pages[1].body), "Nothing has been published")
		assert.Equal(t, tls, strings.Contains(conf, "listen 443"))
	}
}

func TestStaticCanonicalName(t *testing.T) {
	dirs := staticDirs(t)
	d := staticDomain("x.ro", "x.ro")
	d.Aliases = []string{"www.x.ro", "x.com"}
	d.SSLEnabled = true
	writeGoldenCert(t, dirs.CertDir, d.Name)
	tenant := goldenTenant("static", "", d)
	for _, bad := range []string{"outside.test", "www.x.ro;", "$host"} {
		d.CanonicalName = bad
		_, err := RenderVHostWithDirs(tenant, d, dirs)
		require.ErrorContains(t, err, "canonical")
	}
	for canonical, others := range map[string]string{"www.x.ro": "x.ro x.com", "x.ro": "www.x.ro x.com"} {
		d.CanonicalName = canonical
		conf, err := RenderVHostWithDirs(tenant, d, dirs)
		require.NoError(t, err)
		assert.NotContains(t, conf, "$host$request_uri")
		assert.Contains(t, conf, "server_name "+others+";")
		assert.Contains(t, conf, "server_name "+canonical+";")
		assert.Equal(t, 2, strings.Count(conf, "listen 80;"))
		assert.Equal(t, 2, strings.Count(conf, "listen 443"))
		assert.Equal(t, 2, strings.Count(conf, "return 301 https://"+canonical+"$request_uri;"))
		assert.Equal(t, 3, strings.Count(conf, "root /var/lib/phpanel/static-acme/x.ro;"))
		assert.Equal(t, 1, strings.Count(conf, "include /etc/phpanel/static/x.ro.conf;"))
	}
}

func TestStaticCanonicalWithoutCertificate(t *testing.T) {
	d := staticDomain("x.ro", "x.ro")
	d.SSLEnabled = true
	d.Aliases = []string{"www.x.ro"}
	d.CanonicalName = "www.x.ro"
	conf, err := RenderVHostWithDirs(goldenTenant("static", "", d), d, staticDirs(t))
	require.NoError(t, err)
	assert.NotContains(t, conf, "listen 443")
	assert.NotContains(t, conf, "listen [::]:443")
	assert.NotContains(t, conf, "ssl_certificate")
	assert.Contains(t, conf, "return 301 http://www.x.ro$request_uri;")
	assert.Equal(t, 2, strings.Count(conf, "listen 80;"))
	assert.Equal(t, 2, strings.Count(conf, "root /var/lib/phpanel/static-acme/x.ro;"))
}
