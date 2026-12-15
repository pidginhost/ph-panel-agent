package nginx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

func (c *rawHTTPClient) get(t *testing.T, host, target string) (*http.Response, string) {
	t.Helper()
	if c.conn == nil {
		conn, err := net.DialTimeout("tcp", c.address, 2*time.Second)
		require.NoError(t, err)
		c.conn, c.reader = conn, bufio.NewReader(conn)
	}
	require.NoError(t, c.conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := fmt.Fprintf(c.conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, host)
	require.NoError(t, err)
	resp, err := http.ReadResponse(c.reader, nil)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	if resp.Close {
		c.close()
	}
	return resp, string(body)
}

func (c *rawHTTPClient) close() {
	if c.conn != nil {
		c.conn.Close()
		c.conn = nil
	}
}
