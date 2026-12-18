package nginx

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// staticTestServer is the part of a static site's server block the rules
// file relies on, ahead of the real vhost: $ph_uri and $ph_hashed set before
// the include, the shared Cache-Control, and a handler that ends in
// @ph_fallback.
const staticTestServer = `
    server {
        listen %[1]s;
        server_name %[2]s;
        root %[3]s;
        absolute_redirect off;
        if ($ph_uri = "") {
            set $ph_uri $uri;
        }
        if ($ph_uri ~ "^/assets/.+-[A-Za-z0-9_-]{8}\.[a-z0-9]+\z") {
            set $ph_hashed 1;
        }
        add_header Cache-Control $ph_cc always;
        include %[4]s;
        location / {
            try_files $uri $uri.html $uri/index.html @ph_fallback;
        }
    }
`

// TestStaticRulesWithLiveNginx checks rendered rules against real
// responses: what a client may put in an address must not add a header, lead
// a redirect to another host or avoid a header rule.
func TestStaticRulesWithLiveNginx(t *testing.T) {
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary to test serving as Linux root")
	}
	require.Zero(t, os.Geteuid(), "root is needed to drop the worker's privileges")
	const worker = 65534

	root := t.TempDir()
	require.NoError(t, os.Chmod(filepath.Dir(root), 0o755))
	require.NoError(t, os.Chmod(root, 0o755))
	files := func(dir string, content map[string]string) string {
		t.Helper()
		docroot := filepath.Join(root, dir)
		for name, body := range content {
			path := filepath.Join(docroot, name)
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
			require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
		}
		return docroot
	}
	rulesFile := func(name string, rules siteconfig.Effective) string {
		t.Helper()
		data, err := renderStaticRules(rules)
		require.NoError(t, err)
		path := filepath.Join(root, name+".conf")
		require.NoError(t, os.WriteFile(path, data, 0o644))
		return path
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	common := map[string]string{
		"index.html":                   "index page",
		"404.html":                     "not found page",
		".well-known/acme-challenge/t": "token",
	}
	var servers strings.Builder
	addServer := func(name string, content map[string]string, rules siteconfig.Effective) {
		all := map[string]string{}
		for k, v := range common {
			all[k] = v
		}
		for k, v := range content {
			all[k] = v
		}
		fmt.Fprintf(&servers, staticTestServer, address, name, files(name, all), rulesFile(name, rules))
	}

	addServer("rules.test", map[string]string{
		"admin/x":                "admin x",
		"assets/app-AAAAAAAA.js": "hashed",
		"cc/file.txt":            "cc",
		"ünï/a.txt":              "uni",
		"articles/a":             "article",
	}, parsedRules(t, `not_found = "404.html"

[[redirects]]
from = "/blog/*"
to = "/articles/:splat"
status = 308

[[redirects]]
from = "/go/*"
to = "/:splat"

[[redirects]]
from = "/pre/*"
to = "/new-:splat"

[[redirects]]
from = "/abs/*"
to = "https://example.com/:splat"

[[redirects]]
from = "/q/*"
to = "/target?x=1"

[[redirects]]
from = "/frag"
to = "/page#top"

[[redirects]]
from = "/café/*"
to = "/cafe/:splat"

[[redirects]]
from = "/it's(1)"
to = "/paren"

[[headers]]
for = "/*"
values = { X-Test = 'DE"N\Y $uri' }

[[headers]]
for = "/admin/*"
values = { X-Admin = "1" }

[[headers]]
for = "/cc/*"
values = { Cache-Control = "max-age=60" }

[[headers]]
for = "/ünï/*"
values = { X-Uni = "1" }
`))
	addServer("all.test", nil, parsedRules(t, `not_found = "404.html"
[[redirects]]
from = "/*"
to = "https://example.com/:splat"
`))
	addServer("spa.test", nil, parsedRules(t, `spa = true
[[headers]]
for = "/clients/*"
values = { X-Route = "1" }
`))
	bigRules, bigTarget, bigLocation := maximalStaticRules()
	addServer("big.test", nil, bigRules)

	logDir := filepath.Join(root, "nginx")
	require.NoError(t, os.Mkdir(logDir, 0o755))
	require.NoError(t, os.Chown(logDir, worker, worker))
	conf := fmt.Sprintf(`daemon off;
master_process off;
pid %[1]s/nginx.pid;
error_log stderr;
events {}
http {
    access_log off;
    client_body_temp_path %[1]s/client;
    proxy_temp_path %[1]s/proxy;
    fastcgi_temp_path %[1]s/fastcgi;
    uwsgi_temp_path %[1]s/uwsgi;
    scgi_temp_path %[1]s/scgi;
%[2]s
%[3]s
}
`, logDir, staticSitesHTTPConfig, servers.String())
	confPath := filepath.Join(root, "nginx.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o644))

	t.Run("the shared file loads without static sites", func(t *testing.T) {
		alone := filepath.Join(root, "alone.conf")
		require.NoError(t, os.WriteFile(alone, []byte(fmt.Sprintf(`error_log stderr;
events {}
http {
%s
    server {
        listen %s;
        location / {
            return 204;
        }
    }
}
`, staticSitesHTTPConfig, address)), 0o644))
		out, err := exec.CommandContext(t.Context(), nginxBin, "-t", "-q", "-e", "stderr", "-p", logDir+"/", "-c", alone).CombinedOutput()
		require.NoError(t, err, "%s", out)
	})

	output, err := os.Create(filepath.Join(root, "nginx-output.log"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, output.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, nginxBin, "-e", "stderr", "-p", logDir+"/", "-c", confPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: worker, Gid: worker}}
	cmd.Stdout, cmd.Stderr = output, output
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		err := cmd.Wait()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			assert.NoError(t, err)
		}
		if t.Failed() {
			data, readErr := os.ReadFile(output.Name())
			assert.NoError(t, readErr)
			t.Logf("nginx output: %s", data)
		}
	})
	require.Eventually(t, func() bool {
		conn, dialErr := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if dialErr != nil {
			return false
		}
		return conn.Close() == nil
	}, 30*time.Second, 20*time.Millisecond, "nginx must start with the rendered rules")

	client := &rawHTTPClient{address: address}
	t.Cleanup(client.close)

	type want struct {
		status   int
		location string
		body     string
		headers  map[string]string // "" means absent
	}
	check := func(t *testing.T, host, target string, w want) {
		t.Helper()
		resp, body := client.get(t, host, target)
		assert.Equal(t, w.status, resp.StatusCode, "%s%s: %s", host, target, body)
		if w.location != "" || w.status/100 == 3 {
			assert.Equal(t, []string{w.location}, resp.Header.Values("Location"), "%s%s", host, target)
		}
		if w.body != "" {
			assert.Equal(t, w.body, body, "%s%s", host, target)
		}
		for name, value := range w.headers {
			if value == "" {
				assert.Empty(t, resp.Header.Values(name), "%s%s: %s", host, target, name)
			} else {
				assert.Equal(t, []string{value}, resp.Header.Values(name), "%s%s: %s", host, target, name)
			}
		}
	}

	for _, tc := range []struct {
		host, target string
		want         want
	}{
		// An encoded line break stays encoded and adds no header.
		{"rules.test", "/blog/a%0d%0aSet-Cookie:x?q=1", want{status: 308, location: "/articles/a%0d%0aSet-Cookie:x?q=1", headers: map[string]string{"Set-Cookie": ""}}},
		{"rules.test", "/blog", want{status: 308, location: "/articles/"}},
		{"rules.test", "/blogger", want{status: 404, body: "not found page"}},
		// Leading slashes and backslashes of the splat never make
		// "/:splat" protocol-relative; encoded ones are no separator.
		{"rules.test", "/go//evil.com", want{status: 301, location: "/evil.com"}},
		{"rules.test", `/go/\evil.com`, want{status: 301, location: "/evil.com"}},
		{"rules.test", `/go/\/\/evil.com`, want{status: 301, location: "/evil.com"}},
		{"rules.test", "/go/%2F%2Fevil.com", want{status: 301, location: "/%2F%2Fevil.com"}},
		{"rules.test", "/go/%5Cevil.com", want{status: 301, location: "/%5Cevil.com"}},
		{"rules.test", "/go/%5C%5Cevil.com?a=b", want{status: 301, location: "/%5C%5Cevil.com?a=b"}},
		{"rules.test", "/go/a//b", want{status: 301, location: "/a//b"}},
		{"rules.test", "/go", want{status: 301, location: "/"}},
		{"rules.test", "/go?x=1", want{status: 301, location: "/?x=1"}},
		{"rules.test", "/pre//evil.com", want{status: 301, location: "/new-evil.com"}},
		{"rules.test", `/abs/\\evil.com/p?q`, want{status: 301, location: "https://example.com/evil.com/p?q"}},
		{"rules.test", "/q/a?b=2", want{status: 301, location: "/target?x=1"}},
		{"rules.test", "/frag?b=2", want{status: 301, location: "/page?b=2#top"}},
		// Non-ASCII and punctuation match raw or encoded, in either case.
		{"rules.test", "/caf%C3%A9/x", want{status: 301, location: "/cafe/x"}},
		{"rules.test", "/caf%c3%a9/x", want{status: 301, location: "/cafe/x"}},
		{"rules.test", "/caf%C3%a9", want{status: 301, location: "/cafe/"}},
		{"rules.test", "/caf\xc3\xa9/x", want{status: 301, location: "/cafe/x"}},
		{"rules.test", "/it's(1)", want{status: 301, location: "/paren"}},
		{"rules.test", "/it%27s%281%29", want{status: 301, location: "/paren"}},
		{"rules.test", "/it%27s(1)?k", want{status: 301, location: "/paren?k"}},
		// Header values arrive as written, on every status.
		{"rules.test", "/index.html", want{status: 200, body: "index page", headers: map[string]string{"X-Test": `DE"N\Y $uri`, "X-Admin": "", "Cache-Control": "no-cache"}}},
		{"rules.test", "/blog/x", want{status: 308, location: "/articles/x", headers: map[string]string{"X-Test": `DE"N\Y $uri`}}},
		// Headers match the decoded path, also on the 404 page.
		{"rules.test", "/%61dmin/x", want{status: 200, body: "admin x", headers: map[string]string{"X-Admin": "1"}}},
		{"rules.test", "/admin/none", want{status: 404, body: "not found page", headers: map[string]string{"X-Admin": "1", "X-Test": `DE"N\Y $uri`}}},
		{"rules.test", "/admin/a%0Ab", want{status: 404, headers: map[string]string{"X-Admin": "1"}}},
		{"rules.test", "/administrator", want{status: 404, headers: map[string]string{"X-Admin": ""}}},
		{"rules.test", "/%C3%BCn%C3%AF/a.txt", want{status: 200, body: "uni", headers: map[string]string{"X-Uni": "1"}}},
		{"rules.test", "/\xc3\xbcn\xc3\xaf/a.txt", want{status: 200, body: "uni", headers: map[string]string{"X-Uni": "1"}}},
		// Cache-Control: a year only for a hashed name that was found;
		// the file's value wins on every status.
		{"rules.test", "/assets/app-AAAAAAAA.js", want{status: 200, headers: map[string]string{"Cache-Control": "public, max-age=31536000, immutable"}}},
		{"rules.test", "/assets/app-CCCCCCCC.js", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"rules.test", "/cc/file.txt", want{status: 200, headers: map[string]string{"Cache-Control": "max-age=60"}}},
		{"rules.test", "/cc/none", want{status: 404, headers: map[string]string{"Cache-Control": "max-age=60"}}},
		// Certificate challenges are never redirected, found or not.
		{"all.test", "/.well-known/acme-challenge/t", want{status: 200, body: "token"}},
		{"all.test", "/.well-known/acme-challenge/none", want{status: 404, body: "not found page"}},
		{"all.test", "/x/y?z=1", want{status: 301, location: "https://example.com/x/y?z=1"}},
		{"all.test", "/", want{status: 301, location: "https://example.com/"}},
		// Client-side routing answers what is left with index.html.
		{"spa.test", "/clients/12", want{status: 200, body: "index page", headers: map[string]string{"X-Route": "1", "Cache-Control": "no-cache"}}},
		{"rules.test", "/clients/12", want{status: 404, body: "not found page"}},
	} {
		t.Run(tc.host+tc.target, func(t *testing.T) { check(t, tc.host, tc.target, tc.want) })
	}

	t.Run("longest values at the maximum count", func(t *testing.T) {
		resp, _ := client.get(t, "big.test", bigTarget)
		require.Equal(t, 301, resp.StatusCode)
		require.Equal(t, bigLocation, resp.Header.Get("Location"))
		for i := range 50 {
			name := fmt.Sprintf("X-Header-%02d", i)
			require.Equal(t, []string{strings.Repeat(`abcdefgh"\`, 200)}, resp.Header.Values(name), name)
		}
		start := time.Now()
		for range 1000 {
			resp, _ := client.get(t, "big.test", bigTarget)
			require.Equal(t, 301, resp.StatusCode)
		}
		elapsed := time.Since(start)
		t.Logf("1,000 requests to the last rule took %s", elapsed)
		assert.Less(t, elapsed, 5*time.Second)
	})
}

// maximalStaticRules returns rules at every limit of pidgin.toml: 500
// redirects, then 100 header rules of 20 headers over 50 names, with from,
// for, to and values at their longest. Every header rule and only the last
// redirect match the returned target, and every redirect's pattern agrees
// with it until its end, so a request runs through all of them.
func maximalStaticRules() (siteconfig.Effective, string, string) {
	// "ș" is two bytes, six characters once encoded: 480 of 512, and the
	// longest pattern a path of that length makes.
	head := "/" + strings.Repeat("ș", 80) + strings.Repeat("a", 25)
	var e siteconfig.Effective
	for i := range 500 {
		e.Redirects = append(e.Redirects, siteconfig.Redirect{
			From: fmt.Sprintf("%s/%03d/*", head, i), To: "/" + strings.Repeat("x", 1993) + ":splat", Status: 301, Line: i + 1,
		})
	}
	value := strings.Repeat(`abcdefgh"\`, 200)
	for j := range 100 {
		rule := siteconfig.HeaderRule{For: head + "/499/*", Line: 1000 + j}
		for k := range 20 {
			rule.Values = append(rule.Values, siteconfig.Header{Name: fmt.Sprintf("X-Header-%02d", (j*20+k)%50), Value: value})
		}
		e.Headers = append(e.Headers, rule)
	}
	target := "/" + strings.Repeat("%C8%99", 80) + strings.Repeat("a", 25) + "/499/z"
	return e, target, "/" + strings.Repeat("x", 1993) + "z"
}

// rawHTTPClient sends request targets byte for byte, which net/http would
// re-encode, over one kept-alive connection.
type rawHTTPClient struct {
	address string
	conn    net.Conn
	reader  *bufio.Reader
}

// rawResponse is what a response says apart from its body, which is read and
// closed by then.
type rawResponse struct {
	StatusCode int
	Header     http.Header
}

func (c *rawHTTPClient) get(t *testing.T, host, target string) (rawResponse, string) {
	t.Helper()
	return c.getWith(t, host, target, "")
}

// getWith sends extra, header lines each ending in CRLF, with the request.
func (c *rawHTTPClient) getWith(t *testing.T, host, target, extra string) (rawResponse, string) {
	t.Helper()
	if c.conn == nil {
		conn, err := net.DialTimeout("tcp", c.address, 2*time.Second)
		require.NoError(t, err)
		c.conn, c.reader = conn, bufio.NewReader(conn)
	}
	require.NoError(t, c.conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := fmt.Fprintf(c.conn, "GET %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", target, host, extra)
	require.NoError(t, err)
	resp, err := http.ReadResponse(c.reader, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	if resp.Close {
		c.close()
	}
	return rawResponse{StatusCode: resp.StatusCode, Header: resp.Header}, string(body)
}

func (c *rawHTTPClient) close() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
}

// TestStaticSiteWithLiveNginx serves the rendered static vhost: versions
// owned by the tenant behind the current and previous links, nginx running
// as another user in the tenant's group, as in production.
func TestStaticSiteWithLiveNginx(t *testing.T) {
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary to test serving as Linux root")
	}
	require.Zero(t, os.Geteuid(), "root is needed to prepare tenant owners and drop worker privileges")
	const alice, worker = 1001, 65534

	root := t.TempDir()
	require.NoError(t, os.Chmod(filepath.Dir(root), 0o755))
	require.NoError(t, os.Chmod(root, 0o755))
	home := filepath.Join(root, "home", "alice")
	require.NoError(t, os.MkdirAll(filepath.Dir(home), 0o755))
	require.NoError(t, os.Mkdir(home, 0o750))
	require.NoError(t, os.Chown(home, alice, alice))

	// Everything below the home is the tenant's, as the file worker writes it.
	put := func(path, body string) {
		t.Helper()
		rel, err := filepath.Rel(home, filepath.Dir(path))
		require.NoError(t, err)
		dir := home
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			dir = filepath.Join(dir, part)
			if err := os.Mkdir(dir, 0o755); err == nil {
				require.NoError(t, os.Chown(dir, alice, alice))
			} else {
				require.ErrorIs(t, err, os.ErrExist)
			}
		}
		require.NoError(t, os.WriteFile(path, []byte(body), 0o644))
		require.NoError(t, os.Chown(path, alice, alice))
	}
	link := func(site, name, release string) {
		t.Helper()
		path := filepath.Join(home, "sites", site, name)
		require.NoError(t, os.Symlink("releases/"+release, path))
		require.NoError(t, os.Lchown(path, alice, alice))
	}
	pages := func(prefix string) map[string]string {
		return map[string]string{
			prefix + "about.html":      "about page",
			prefix + "docs/index.html": "docs index",
			prefix + "blog/a.png":      "png",
			prefix + "x.php":           "<?php echo 'source';",
			prefix + ".env":            "SECRET=1",
			// A file named .html is a dot file: never a folder's page.
			prefix + ".html":            "dot " + prefix,
			prefix + "plain/index.html": "plain index",
			prefix + "plain/.html":      "dot plain",
			prefix + "bare/.html":       "dot bare",
			prefix + ".git/index.html":  "git index",
		}
	}
	css := strings.Repeat("body { color: red; }\n", 100)
	site := func(name string, extra map[string]string) {
		t.Helper()
		files := pages("")
		for k, v := range pages("private/") {
			files[k] = v
		}
		files["index.html"] = "index new"
		files["assets/app-Bb2Cc3Dd.js"] = "new app"
		files["assets/style.css"] = css
		files[".well-known/security.txt"] = "contact"
		files[".well-known/acme-challenge/tok"] = "from the version"
		files[".well-known/info/index.html"] = "well-known index"
		files["assets/index-BxK3f9aQ.js"] = "new strict"
		files["assets/doc-Bb2Cc3Dd.pdf"] = "new document"
		files["assets/key-Bb2Cc3Dd.bin"] = "new key"
		for k, v := range extra {
			if v == "" {
				delete(files, k)
			} else {
				files[k] = v
			}
		}
		for rel, body := range files {
			put(filepath.Join(home, "sites", name, "releases", "new", rel), body)
		}
		// Only in the version before: found there through current's misses.
		for rel, body := range map[string]string{
			"index.html":               "index old",
			"assets/app-Aa1Bb2Cc.js":   "old app",
			"assets/site-settings.js":  "old site-settings",
			"assets/user-Settings.js":  "old user-Settings",
			"assets/page-ABCDEFGH.js":  "old page-ABCDEFGH",
			"_astro/page.js":           "old astro",
			"assets/style-ab12cd34.js": "old lower",
			// No extension of a script, style, image or font.
			"_astro/model.Aa1Bb2Cc.glb": "old model",
			"_next/static/abc/x.txt":    "old text",
			"assets/doc-Aa1Bb2Cc.pdf":   "old document",
			"assets/key-Aa1Bb2Cc.bin":   "old key",
		} {
			put(filepath.Join(home, "sites", name, "releases", "old", rel), body)
		}
		link(name, "current", "new")
		link(name, "previous", "old")
	}
	site("off.test", map[string]string{"404.html": "version 404", "403.html": "version 403", "500.html": "version 500", "503.html": "version 503"})
	site("on.test", nil)
	site("auth.test", nil)
	site("pages.test", map[string]string{"nf.html": "rules 404", "404.html": "version 404"})
	site("panel.test", map[string]string{"404.html": "version 404"})
	site("bare.test", map[string]string{"index.html": ""})
	site("barespa.test", map[string]string{"index.html": ""})
	site("list.test", map[string]string{"index.html": "", "_astro/list/a.js": "listed"})
	site("hot.test", map[string]string{"assets/pic-Bb2Cc3Dd.jpg": "new picture", "blog/a.jpg": "picture"})
	// Two versions that follow: neither has an asset of the ones above.
	names := []string{"off.test", "on.test", "auth.test", "pages.test", "panel.test", "bare.test", "barespa.test", "list.test", "hot.test"}
	for _, name := range names {
		for _, release := range []string{"next", "last"} {
			for rel, body := range map[string]string{"index.html": "index " + release, "404.html": release + " 404", "nf.html": release + " rules 404"} {
				put(filepath.Join(home, "sites", name, "releases", release, rel), body)
			}
		}
	}

	staticDir := filepath.Join(root, "static")
	require.NoError(t, os.Mkdir(staticDir, 0o755))
	rules := map[string]string{
		"off.test": `
[[redirects]]
from = "/go/*"
to = "/about"

[[headers]]
for = "/*"
values = { X-Site = "off" }

[[headers]]
for = "/docs/*"
values = { X-Docs = "1" }
`,
		"on.test":      "spa = true\n",
		"auth.test":    "spa = true\n",
		"pages.test":   "not_found = \"nf.html\"\n",
		"panel.test":   "",
		"bare.test":    "",
		"barespa.test": "spa = true\n",
		"list.test":    "",
		"hot.test":     "",
	}
	for name, toml := range rules {
		data, err := renderStaticRules(parsedRules(t, toml))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(staticDir, name+".conf"), data, 0o644))
	}

	// Challenges are written by root into the agent's directory.
	acmeBase := filepath.Join(root, "acme")
	for domain, token := range map[string]string{"off.test": "tok", "parked.test": "ptok"} {
		dir := filepath.Join(acmeBase, domain, ".well-known", "acme-challenge")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, token), []byte("agent "+domain), 0o644))
	}

	users := []provisioner.ProtectedDirectoryUserInfo{{Username: "ann", PasswordHash: "{PLAIN}secret"}}
	panel404 := []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "panel 404"}}
	static := func(name, site string) provisioner.DomainInfo {
		return provisioner.DomainInfo{
			Name: name, DocumentRoot: provisioner.StaticDocumentRoot(site),
			StaticSite: &provisioner.StaticSiteInfo{Site: site},
		}
	}
	domains := []provisioner.DomainInfo{
		static("off.test", "off.test"),
		static("on.test", "on.test"),
		static("auth.test", "auth.test"),
		static("pages.test", "pages.test"),
		static("panel.test", "panel.test"),
		static("parked.test", "off.test"),
		static("bare.test", "bare.test"),
		static("barespa.test", "barespa.test"),
		static("list.test", "list.test"),
		static("hot.test", "hot.test"),
	}
	domains[6].DirectoryIndexRules = []provisioner.DirectoryIndexRuleInfo{{Path: "/bare", Mode: "enabled"}}
	domains[8].DirectoryIndexMode = "enabled"
	domains[0].ProtectedDirs = []provisioner.ProtectedDirectoryInfo{{Path: "/private", Users: users}}
	domains[1].ProtectedDirs = []provisioner.ProtectedDirectoryInfo{{Path: "/assets/key-Aa1Bb2Cc.bin", Users: users}, {Path: "/assets/key-Zz1Bb2Cc.bin", Users: users}, {Path: "/assets/key-Bb2Cc3Dd.bin", Users: users}}
	domains[2].ProtectedDirs = []provisioner.ProtectedDirectoryInfo{{Path: "/private", Users: users}, {Path: "/assets", Users: users}}
	domains[3].ErrorPages = panel404
	domains[4].ErrorPages = panel404
	domains[9].ErrorPages = append([]provisioner.ErrorPageInfo{{StatusCode: 403, Content: "panel 403"}}, panel404...)
	domains[9].HotlinkProtection = &provisioner.HotlinkProtectionInfo{Enabled: true, AllowEmptyReferer: true, ProtectedExtensions: []string{"jpg"}}
	tenant := &provisioner.TenantInfo{
		Username: "alice", HomeDir: home, Domains: domains,
		Branding: &provisioner.TenantBranding{BrandName: "North & West"},
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	switchListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	switchAddress := switchListener.Addr().String()
	require.NoError(t, listener.Close())
	require.NoError(t, switchListener.Close())
	logDir := filepath.Join(root, "domlogs", "alice")
	require.NoError(t, os.MkdirAll(logDir, 0o755))
	require.NoError(t, os.Chown(logDir, worker, worker))
	dirs := VHostDirs{
		ConfigDir: filepath.Join(root, "conf"), SocketDir: filepath.Join(root, "run"), CertDir: filepath.Join(root, "certs"),
		ModsecDir: DefaultModsecDir, DomlogsDir: filepath.Dir(logDir), StaticDir: staticDir,
	}
	var vhosts strings.Builder
	for _, domain := range domains {
		protected, err := planProtectedDirectories(dirs.ConfigDir, tenant, domain)
		require.NoError(t, err)
		for _, file := range protected {
			require.NoError(t, os.MkdirAll(filepath.Dir(file.UserFile), 0o755))
			require.NoError(t, os.WriteFile(file.UserFile, file.body, 0o644))
		}
		pageDir, planned, err := planErrorPages(dirs.ConfigDir, tenant, domain)
		require.NoError(t, err)
		for _, page := range planned {
			require.NoError(t, os.MkdirAll(pageDir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(pageDir, page.FileName), page.body, 0o644))
		}
		vhost, err := RenderVHostWithDirs(tenant, domain, dirs)
		require.NoError(t, err)
		vhost = strings.ReplaceAll(vhost, "listen 80;", "listen "+address+";")
		vhost = strings.ReplaceAll(vhost, solver.StaticWebrootBase, acmeBase)
		// The vhost logs errors only; the uninitialized variable warning
		// would not be written at that level.
		vhost = strings.ReplaceAll(vhost, "-error.log;", "-error.log info;")
		// Trigger real error handling without breaking the worker or rate limiting other cases.
		vhost = strings.Replace(vhost, "    location / {", `    location = /trigger403 { return 403; }
    location = /trigger500 { return 500; }
    location = /trigger503 { return 503; }
    location / {`, 1)
		vhosts.WriteString(vhost)
		// The same vhost once more, for requests a switch overtakes. mirror
		// reads the body of a request after try_files chose the file and
		// before nginx opens it, so a request stops there until its body
		// comes.
		vhosts.WriteString(strings.ReplaceAll(vhost, "listen "+address+";", "listen "+switchAddress+`;
    mirror /__mirror;
    location = /__mirror { internal; return 204; }`))
	}
	// A control server proves the level writes the warning this test looks
	// for: $ph_h1 is declared by a rules file and never set here.
	controlLog := filepath.Join(logDir, "control-error.log")
	fmt.Fprintf(&vhosts, `
server {
    listen %s;
    server_name control.test;
    error_log %s info;
    location / {
        return 200 "x${ph_h1}x";
    }
}
`, address, controlLog)

	conf := fmt.Sprintf(`daemon off;
master_process off;
pid %[1]s/nginx.pid;
error_log stderr;
events {}
http {
    include /etc/nginx/mime.types;
    access_log off;
    log_format phpanel_usage '$bytes_sent';
    limit_req_zone $binary_remote_addr zone=tenant_alice:1m rate=100000r/s;
    limit_conn_zone $binary_remote_addr zone=addr:1m;
    client_body_temp_path %[1]s/client;
    proxy_temp_path %[1]s/proxy;
    fastcgi_temp_path %[1]s/fastcgi;
    uwsgi_temp_path %[1]s/uwsgi;
    scgi_temp_path %[1]s/scgi;
%[2]s
%[3]s
}
`, logDir, staticSitesHTTPConfig, vhosts.String())
	confPath := filepath.Join(root, "nginx.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o644))
	credential := &syscall.Credential{Uid: worker, Gid: worker, Groups: []uint32{alice}}

	// As the worker, so the log files it opens stay writable for it.
	test := exec.CommandContext(t.Context(), nginxBin, "-t", "-e", "stderr", "-p", logDir+"/", "-c", confPath)
	test.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	out, err := test.CombinedOutput()
	require.NoError(t, err, "%s", out)
	assert.NotContains(t, string(out), "[warn]", "the configuration loads without warnings")
	version, err := exec.CommandContext(t.Context(), nginxBin, "-v").CombinedOutput()
	require.NoError(t, err)
	t.Logf("%s", strings.TrimSpace(string(version)))

	output, err := os.Create(filepath.Join(root, "nginx-output.log"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, output.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, nginxBin, "-e", "stderr", "-p", logDir+"/", "-c", confPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	cmd.Stdout, cmd.Stderr = output, output
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		err := cmd.Wait()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			assert.NoError(t, err)
		}
		if t.Failed() {
			data, readErr := os.ReadFile(output.Name())
			assert.NoError(t, readErr)
			t.Logf("nginx output: %s", data)
		}
	})
	require.Eventually(t, func() bool {
		conn, dialErr := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if dialErr != nil {
			return false
		}
		return conn.Close() == nil
	}, 30*time.Second, 20*time.Millisecond, "nginx must start with the rendered vhosts")

	client := &rawHTTPClient{address: address}
	t.Cleanup(client.close)
	auth := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("ann:secret")) + "\r\n"
	const immutable = "public, max-age=31536000, immutable"
	type want struct {
		status   int
		location string // the path the redirect names
		body     string
		notBody  string
		contains string
		headers  map[string]string // "" means absent
	}
	check := func(t *testing.T, host, target, extra string, w want) {
		t.Helper()
		resp, body := client.getWith(t, host, target, extra)
		assert.Equal(t, w.status, resp.StatusCode, "%s%s: %s", host, target, body)
		if w.location != "" {
			location, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			assert.Equal(t, w.location, location.RequestURI(), "%s%s", host, target)
		}
		if w.body != "" {
			assert.Equal(t, w.body, body, "%s%s", host, target)
		}
		if w.notBody != "" {
			assert.NotContains(t, body, w.notBody, "%s%s", host, target)
		}
		if w.contains != "" {
			assert.Contains(t, body, w.contains, "%s%s", host, target)
		}
		for name, value := range w.headers {
			if value == "" {
				assert.Empty(t, resp.Header.Values(name), "%s%s: %s", host, target, name)
			} else {
				assert.Equal(t, []string{value}, resp.Header.Values(name), "%s%s: %s", host, target, name)
			}
		}
	}

	for _, tc := range []struct{ accept, language, title, other string }{
		{"", "en", "Page not found", "Pagina nu a fost găsită"},
		{"ro-RO,ro;q=0.9,en-US;q=0.8", "ro", "Pagina nu a fost găsită", "Page not found"},
		{"en-GB,ro;q=0.5", "en", "Page not found", "Pagina nu a fost găsită"},
		{"de, RO-MD;q=0.8, en;q=0.6", "ro", "Pagina nu a fost găsită", "Page not found"},
		{"ro;q=0.000,en", "en", "Page not found", "Pagina nu a fost găsită"},
		{"en;q=0,ro", "ro", "Pagina nu a fost găsită", "Page not found"},
		{"rom,fr-RO,*", "en", "Page not found", "Pagina nu a fost găsită"},
	} {
		t.Run("language "+tc.accept, func(t *testing.T) {
			resp, body := client.getWith(t, "bare.test", "/missing", "Accept-Language: "+tc.accept+"\r\n")
			assert.Equal(t, http.StatusNotFound, resp.StatusCode)
			assert.Contains(t, body, tc.title)
			assert.NotContains(t, body, tc.other)
			assert.Equal(t, tc.language, resp.Header.Get("Content-Language"))
			assert.Contains(t, resp.Header.Values("Vary"), "Accept-Language")
			assert.Equal(t, "no-cache", resp.Header.Get("Cache-Control"))
		})
	}
	for host, body := range map[string]string{"off.test": "version 404", "panel.test": "panel 404", "pages.test": "rules 404"} {
		check(t, host, "/none", "Accept-Language: ro\r\n", want{status: 404, body: body, headers: map[string]string{"Content-Language": "", "Vary": ""}})
	}

	// The table of the design, without and with client-side routing, then
	// with routing inside protected directories, with credentials.
	type row struct {
		target   string
		off, on  want
		inside   string // the same request below a protected directory
		insideOK want
	}
	notFound := want{status: 404}
	for _, r := range []row{
		{"/about", want{status: 200, body: "about page"}, want{status: 200, body: "about page"}, "/private/about", want{status: 200, body: "about page"}},
		{"/docs", want{status: 301, location: "/docs/"}, want{status: 301, location: "/docs/"}, "/private/docs", want{status: 301, location: "/private/docs/"}},
		{"/docs/", want{status: 200, body: "docs index"}, want{status: 200, body: "docs index"}, "/private/docs/", want{status: 200, body: "docs index"}},
		{"/blog", want{status: 404, body: "version 404"}, want{status: 200, body: "index new"}, "/private/blog", want{status: 200, body: "index new"}},
		{"/clients/12", want{status: 404, body: "version 404"}, want{status: 200, body: "index new"}, "/private/clients/12", want{status: 200, body: "index new"}},
		{"/missing.js", notFound, notFound, "/private/missing.js", notFound},
		{"/assets/app-Aa1Bb2Cc.js", want{status: 200, body: "old app", headers: map[string]string{"Cache-Control": immutable}},
			want{status: 200, body: "old app", headers: map[string]string{"Cache-Control": immutable}},
			"/assets/app-Aa1Bb2Cc.js", want{status: 200, body: "old app", headers: map[string]string{"Cache-Control": immutable}}},
		{"/assets/app-Bb2Cc3Dd.js", want{status: 200, body: "new app", headers: map[string]string{"Cache-Control": immutable}},
			want{status: 200, body: "new app", headers: map[string]string{"Cache-Control": immutable}},
			"/assets/app-Bb2Cc3Dd.js", want{status: 200, body: "new app", headers: map[string]string{"Cache-Control": immutable}}},
		{"/assets/app-CCCCCCCC.js", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}},
			want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}},
			"/assets/app-CCCCCCCC.js", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"/x.php", notFound, notFound, "/private/x.php", notFound},
		{"/X.PHP", notFound, notFound, "/private/x.php/y", notFound},
		{"/.env", notFound, notFound, "/private/.env", notFound},
		// An address ending in / never serves the folder's .html: the
		// index next to it, or what the folder has without one.
		{"/", want{status: 200, body: "index new"}, want{status: 200, body: "index new"},
			"/private/", want{status: 200, body: "index new"}},
		{"/plain/", want{status: 200, body: "plain index"}, want{status: 200, body: "plain index"},
			"/private/plain/", want{status: 200, body: "plain index"}},
		{"/bare/", want{status: 404, body: "version 404"}, want{status: 200, body: "index new"},
			"/private/bare/", want{status: 200, body: "index new"}},
		{"/.html", notFound, notFound, "/private/.html", notFound},
		{"/plain/.html", notFound, notFound, "/private/plain/.html", notFound},
		{"/bare/.html", notFound, notFound, "/private/bare/.html", notFound},
		// A dot folder gets no final slash: it is a 404 like any dot path.
		{"/.git", want{status: 404, notBody: "git"}, want{status: 404, notBody: "git"}, "/private/.git", want{status: 404, notBody: "git"}},
		{"/.git/", notFound, notFound, "/private/.git/", notFound},
	} {
		t.Run("off.test"+r.target, func(t *testing.T) { check(t, "off.test", r.target, "", r.off) })
		t.Run("on.test"+r.target, func(t *testing.T) { check(t, "on.test", r.target, "", r.on) })
		t.Run("auth.test"+r.inside+" with credentials", func(t *testing.T) { check(t, "auth.test", r.inside, auth, r.insideOK) })
	}
	for _, target := range []string{"/private/", "/private/about", "/private/blog", "/private/clients/12", "/private/missing.js", "/assets/app-Aa1Bb2Cc.js", "/assets/app-CCCCCCCC.js", "/assets/style.css"} {
		t.Run("auth.test"+target+" without credentials", func(t *testing.T) {
			check(t, "auth.test", target, "", want{status: 401})
		})
	}
	// Refused names answer 404 before authentication, whether or not the
	// file exists, so the answer tells nothing.
	for _, target := range []string{"/private/x.php", "/private/none.php", "/private/.env", "/private/.none"} {
		t.Run("auth.test"+target+" without credentials", func(t *testing.T) {
			check(t, "auth.test", target, "", want{status: 404})
		})
	}

	for _, tc := range []struct {
		host, target, extra string
		want                want
	}{
		// The folder's final slash comes before authentication: rewrite
		// directives run before access checks in nginx.
		{"auth.test", "/private/docs", "", want{status: 301, location: "/private/docs/"}},
		{"off.test", "/docs?x=1", "", want{status: 301, location: "/docs/?x=1"}},
		{"off.test", "/about", "", want{status: 200, headers: map[string]string{"Cache-Control": "no-cache", "X-Site": "off", "X-Docs": ""}}},
		// $ph_uri keeps the original path on the 404 page: the geo default
		// does not stop the vhost's set.
		{"off.test", "/docs/none", "", want{status: 404, body: "version 404", headers: map[string]string{"X-Site": "off", "X-Docs": "1"}}},
		{"off.test", "/go/x", "", want{status: 301, location: "/about", headers: map[string]string{"X-Site": "off"}}},
		{"off.test", "/.well-known/security.txt", "", want{status: 200, body: "contact"}},
		{"off.test", "/.well-known/acme-challenge/tok", "", want{status: 200, body: "agent off.test"}},
		{"off.test", "/.well-known/acme-challenge/none", "", want{status: 404, body: "version 404"}},
		{"off.test", "/assets/style.css", "Accept-Encoding: gzip\r\n", want{status: 200, headers: map[string]string{"Content-Encoding": "gzip", "Vary": "Accept-Encoding"}}},
		// A parked domain serves its target with the target's rules, and
		// its own challenges.
		{"parked.test", "/about", "", want{status: 200, body: "about page", headers: map[string]string{"X-Site": "off"}}},
		{"parked.test", "/.well-known/acme-challenge/ptok", "", want{status: 200, body: "agent parked.test"}},
		{"parked.test", "/.well-known/acme-challenge/tok", "", want{status: 404}},
		{"off.test", "/trigger403", "", want{status: 403, body: "version 403"}},
		{"off.test", "/trigger500", "", want{status: 500, body: "version 500"}},
		{"off.test", "/trigger503", "", want{status: 503, body: "version 503"}},
		{"bare.test", "/missing", "", want{status: 404, contains: "North &amp; West"}},
		{"on.test", "/missing.js", "", want{status: 404, contains: "Page not found", notBody: "index new"}},
		{"bare.test", "/trigger403", "", want{status: 403, contains: "Access denied"}},
		{"bare.test", "/trigger500", "", want{status: 500, contains: "Server error"}},
		{"bare.test", "/trigger503", "", want{status: 503, contains: "Temporarily unavailable"}},
		// not_found wins over the panel's page, which wins over 404.html.
		{"pages.test", "/none", "", want{status: 404, body: "rules 404"}},
		// .well-known is the one dot folder that gets its final slash.
		{"off.test", "/.well-known/info", "", want{status: 301, location: "/.well-known/info/"}},
		{"off.test", "/.well-known/info/", "", want{status: 200, body: "well-known index"}},
		// A site without index.html: the root's .html is never its page.
		{"bare.test", "/", "", want{status: 404, notBody: "dot"}},
		{"barespa.test", "/", "", want{status: 404, notBody: "dot"}},
		{"barespa.test", "/plain/", "", want{status: 200, body: "plain index"}},
		// Listing still lists a folder without an index, and its .html is
		// neither the page nor in the list.
		{"list.test", "/", "", want{status: 200, contains: "Index of /", notBody: "dot"}},
		{"list.test", "/bare/", "", want{status: 200, contains: "Index of /bare/", notBody: "dot"}},
		{"list.test", "/plain/", "", want{status: 200, body: "plain index"}},
		{"bare.test", "/bare/", "", want{status: 200, contains: "Index of /bare/", notBody: "dot"}},
		{"bare.test", "/plain/", "", want{status: 200, body: "plain index"}},
		// A protected folder without client-side routing, with credentials.
		{"off.test", "/private/", auth, want{status: 404, body: "version 404"}},
		{"off.test", "/private/plain/", auth, want{status: 200, body: "plain index"}},
		{"off.test", "/private/bare/", auth, want{status: 404, body: "version 404"}},
		{"off.test", "/private/.html", auth, want{status: 404, body: "version 404"}},
		{"off.test", "/private/.git", auth, want{status: 404, body: "version 404"}},
		{"off.test", "/private/plain/", "", want{status: 401}},
		{"off.test", "/private/docs/", "", want{status: 401}},
		// Strict hashed names are cached for a year once found; a broad
		// one only is found in the previous version but never immutable.
		{"off.test", "/assets/index-BxK3f9aQ.js", "", want{status: 200, body: "new strict", headers: map[string]string{"Cache-Control": immutable}}},
		{"on.test", "/assets/index-BxK3f9aQ.js", "", want{status: 200, body: "new strict", headers: map[string]string{"Cache-Control": immutable}}},
		{"off.test", "/_astro/page.js", "", want{status: 200, body: "old astro", headers: map[string]string{"Cache-Control": immutable}}},
		{"off.test", "/assets/site-settings.js", "", want{status: 200, body: "old site-settings", headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"off.test", "/assets/user-Settings.js", "", want{status: 200, body: "old user-Settings", headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"off.test", "/assets/page-ABCDEFGH.js", "", want{status: 200, body: "old page-ABCDEFGH", headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"off.test", "/assets/style-ab12cd34.js", "", want{status: 200, body: "old lower", headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"on.test", "/assets/site-settings.js", "", want{status: 200, body: "old site-settings", headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"off.test", "/assets/index-ZzK3f9aQ.js", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"on.test", "/assets/index-ZzK3f9aQ.js", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"off.test", "/_astro/none.js", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"panel.test", "/none", "", want{status: 404, body: "panel 404"}},
		// A hashed name is a file whatever its extension: never the router's
		// page, which would be cached for a year in its place.
		{"off.test", "/_astro/model.Aa1Bb2Cc.glb", "", want{status: 200, body: "old model", headers: map[string]string{"Cache-Control": immutable}}},
		{"on.test", "/_astro/model.Aa1Bb2Cc.glb", "", want{status: 200, body: "old model", headers: map[string]string{"Cache-Control": immutable}}},
		{"off.test", "/_next/static/abc/x.txt", "", want{status: 200, body: "old text", headers: map[string]string{"Cache-Control": immutable}}},
		{"on.test", "/_next/static/abc/x.txt", "", want{status: 200, body: "old text", headers: map[string]string{"Cache-Control": immutable}}},
		{"off.test", "/assets/doc-Aa1Bb2Cc.pdf", "", want{status: 200, body: "old document", headers: map[string]string{"Cache-Control": immutable}}},
		{"on.test", "/assets/doc-Aa1Bb2Cc.pdf", "", want{status: 200, body: "old document", headers: map[string]string{"Cache-Control": immutable}}},
		{"auth.test", "/assets/doc-Aa1Bb2Cc.pdf", auth, want{status: 200, body: "old document", headers: map[string]string{"Cache-Control": immutable}}},
		{"auth.test", "/assets/doc-Aa1Bb2Cc.pdf", "", want{status: 401, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"off.test", "/_astro/model.Zz1Bb2Cc.glb", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"on.test", "/_astro/model.Zz1Bb2Cc.glb", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"off.test", "/_next/static/abc/z.txt", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"on.test", "/_next/static/abc/z.txt", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"off.test", "/assets/doc-Zz1Bb2Cc.pdf", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"on.test", "/assets/doc-Zz1Bb2Cc.pdf", "", want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"auth.test", "/assets/doc-Zz1Bb2Cc.pdf", auth, want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		// The same in an exact location, which a protected path makes.
		{"on.test", "/assets/key-Aa1Bb2Cc.bin", auth, want{status: 200, body: "old key", headers: map[string]string{"Cache-Control": immutable}}},
		{"on.test", "/assets/key-Zz1Bb2Cc.bin", auth, want{status: 404, headers: map[string]string{"Cache-Control": "no-cache"}}},
		// An address ending in / names no file: a folder of the build is
		// routed and listed like any other, and never kept for a year.
		{"on.test", "/_astro/none/", "", want{status: 200, body: "index new", headers: map[string]string{"Cache-Control": "no-cache"}}},
		{"list.test", "/_astro/list/", "", want{status: 200, contains: "Index of /_astro/list/", headers: map[string]string{"Cache-Control": "no-cache"}}},
	} {
		t.Run(tc.host+tc.target, func(t *testing.T) { check(t, tc.host, tc.target, tc.extra, tc.want) })
	}

	// relink points a link elsewhere as the file worker does, by renaming.
	relink := func(site, name, release string) {
		t.Helper()
		tmp := filepath.Join(home, "sites", site, ".tmp-link")
		require.NoError(t, os.Symlink("releases/"+release, tmp))
		require.NoError(t, os.Lchown(tmp, alice, alice))
		require.NoError(t, os.Rename(tmp, filepath.Join(home, "sites", site, name)))
	}
	goLive := func(site string, releases ...string) {
		t.Helper()
		for i, release := range releases[1:] {
			relink(site, "previous", releases[i])
			relink(site, "current", release)
		}
	}
	// ask sends a request and, when nginx has chosen the file and not opened
	// it yet, calls during. Without during it is an ordinary request.
	ask := func(t *testing.T, host, method, target, extra string, during func()) (rawResponse, string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", switchAddress, 2*time.Second)
		require.NoError(t, err)
		defer conn.Close() //nolint:errcheck // the answer is read by then
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		if during != nil {
			extra += "Content-Length: 1\r\nExpect: 100-continue\r\n"
		}
		_, err = fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", method, target, host, extra)
		require.NoError(t, err)
		reader := bufio.NewReader(conn)
		if during != nil {
			for _, line := range []string{"HTTP/1.1 100 Continue\r\n", "\r\n"} {
				got, err := reader.ReadString('\n')
				require.NoError(t, err)
				require.Equal(t, line, got, "nginx asks for the body")
			}
			during()
			_, err = io.WriteString(conn, "x")
			require.NoError(t, err)
		}
		resp, err := http.ReadResponse(reader, &http.Request{Method: method})
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		resp.Header.Del("Date")
		return rawResponse{StatusCode: resp.StatusCode, Header: resp.Header}, string(body)
	}
	app, _ := client.get(t, "off.test", "/assets/app-Bb2Cc3Dd.js")
	require.NotEmpty(t, app.Header.Get("ETag"))
	for _, tc := range []struct {
		host, method, target, extra string
		want                        want // after one switch
	}{
		{"off.test", "GET", "/assets/app-Bb2Cc3Dd.js", "",
			want{status: 200, body: "new app", headers: map[string]string{"Cache-Control": immutable, "X-Site": "off", "X-Docs": ""}}},
		{"off.test", "HEAD", "/assets/app-Bb2Cc3Dd.js", "",
			want{status: 200, headers: map[string]string{"Cache-Control": immutable, "X-Site": "off", "Content-Length": "7"}}},
		{"off.test", "GET", "/assets/app-Bb2Cc3Dd.js", "Range: bytes=4-\r\n",
			want{status: 206, body: "app", headers: map[string]string{"Cache-Control": immutable, "Content-Range": "bytes 4-6/7"}}},
		{"off.test", "GET", "/assets/app-Bb2Cc3Dd.js", "If-None-Match: " + app.Header.Get("ETag") + "\r\n",
			want{status: 304, headers: map[string]string{"Cache-Control": immutable}}},
		{"off.test", "GET", "/assets/style.css", "", want{status: 404}},
		{"on.test", "GET", "/assets/doc-Bb2Cc3Dd.pdf", "", want{status: 200, body: "new document"}},
		{"on.test", "GET", "/assets/key-Bb2Cc3Dd.bin", auth, want{status: 200, body: "new key"}},
		{"auth.test", "GET", "/assets/app-Bb2Cc3Dd.js", auth, want{status: 200, body: "new app"}},
		{"auth.test", "GET", "/assets/doc-Bb2Cc3Dd.pdf", auth, want{status: 200, body: "new document"}},
		{"pages.test", "GET", "/assets/app-Bb2Cc3Dd.js", "", want{status: 200, body: "new app"}},
		{"panel.test", "GET", "/assets/app-Bb2Cc3Dd.js", "", want{status: 200, body: "new app"}},
		{"list.test", "GET", "/_astro/list/a.js", "", want{status: 200, body: "listed"}},
		{"hot.test", "GET", "/assets/pic-Bb2Cc3Dd.jpg", "", want{status: 200, body: "new picture"}},
		{"hot.test", "GET", "/blog/a.jpg", "", want{status: 404}},
	} {
		for switches, releases := range map[int][]string{1: {"new", "next"}, 2: {"new", "next", "last"}} {
			w := tc.want
			if switches == 2 {
				// The file is in neither of the two versions any more.
				w = want{status: 404}
			}
			t.Run(fmt.Sprintf("%d switches overtake %s %s%s %s", switches, tc.method, tc.host, tc.target, tc.extra), func(t *testing.T) {
				defer goLive(tc.host, "old", "new")
				got, body := ask(t, tc.host, tc.method, tc.target, tc.extra, func() { goLive(tc.host, releases...) })
				assert.Equal(t, w.status, got.StatusCode, body)
				if w.body != "" {
					assert.Equal(t, w.body, body)
				}
				for name, value := range w.headers {
					assert.Equal(t, value, got.Header.Get(name), name)
				}
				after, afterBody := ask(t, tc.host, tc.method, tc.target, tc.extra, nil)
				if w.status == 404 {
					// nginx shows its own page, as an error page of the site
					// would be a second one for the same request.
					assert.Equal(t, "no-cache", got.Header.Get("Cache-Control"))
					assert.Equal(t, after.StatusCode, got.StatusCode)
					assert.Equal(t, after.Header.Values("X-Site"), got.Header.Values("X-Site"))
					return
				}
				// No visitor can tell it from a request after the switch.
				assert.Equal(t, after, got)
				assert.Equal(t, afterBody, body)
			})
		}
	}
	t.Run("the panel's other error pages stay in the asset locations", func(t *testing.T) {
		check(t, "hot.test", "/assets/pic-Bb2Cc3Dd.jpg", "Referer: http://elsewhere.test/\r\n", want{status: 403, body: "panel 403"})
		check(t, "hot.test", "/assets/pic-Bb2Cc3Dd.jpg", "", want{status: 200, body: "new picture"})
	})

	t.Run("no uninitialized variable warnings", func(t *testing.T) {
		resp, body := client.get(t, "control.test", "/")
		require.Equal(t, 200, resp.StatusCode)
		require.Equal(t, "xx", body)
		require.Eventually(t, func() bool {
			data, err := os.ReadFile(controlLog)
			return err == nil && strings.Contains(string(data), `using uninitialized "ph_h1" variable`)
		}, 5*time.Second, 20*time.Millisecond, "the control server logs the warning at this level")
		logs, err := filepath.Glob(filepath.Join(logDir, "*.test-error.log"))
		require.NoError(t, err)
		require.NotEmpty(t, logs)
		for _, path := range append(logs, output.Name()) {
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.NotContains(t, string(data), "uninitialized", path)
		}
	})
}
