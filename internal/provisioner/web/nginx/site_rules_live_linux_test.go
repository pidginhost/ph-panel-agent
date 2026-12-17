package nginx

import (
	"bytes"
	"fmt"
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

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// TestSiteRulesServedByLiveNginx serves a domain's own rules with a real
// nginx as Linux root and checks what a browser gets.
func TestSiteRulesServedByLiveNginx(t *testing.T) {
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary to test serving as Linux root")
	}
	require.Zero(t, os.Geteuid(), "root is needed to listen on port 80")
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o755))
	home := filepath.Join(dir, "home")
	docRoot := filepath.Join(home, "public_html")
	for _, sub := range []string{"private", "docs", "pages"} {
		require.NoError(t, os.MkdirAll(filepath.Join(docRoot, sub), 0o755))
	}
	for name, body := range map[string]string{"index.html": "home", "style.css": "css", "private/x.txt": "secret", "pages/a.html": "page"} {
		require.NoError(t, os.WriteFile(filepath.Join(docRoot, name), []byte(body), 0o644))
	}
	pages := filepath.Join(dir, "errors")
	require.NoError(t, os.MkdirAll(pages, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pages, "403.html"), []byte("custom forbidden"), 0o644))
	domlogsDir := filepath.Join(dir, "domlogs")
	require.NoError(t, os.MkdirAll(filepath.Join(domlogsDir, "alice"), 0o755))

	d := provisioner.DomainInfo{
		Name: "rules.example", DocumentRoot: "public_html",
		Redirects: []provisioner.HTTPRedirectInfo{
			{SourcePath: "/docs/*", TargetURL: "https://example.org/manual/:splat", StatusCode: 308},
			{SourcePath: "/old", TargetURL: "/pages/a.html"},
			{SourcePath: "/private/*", TargetURL: "/"},
		},
		SiteRules: provisioner.SiteRulesInfo{
			Headers: []provisioner.SiteHeaderRuleInfo{
				{Path: "/*", Values: []provisioner.SiteHeaderInfo{{Name: "X-Frame-Options", Value: "SAMEORIGIN"}}},
				{Path: "/pages/*", Values: []provisioner.SiteHeaderInfo{{Name: "Cache-Control", Value: "no-store"}, {Name: "X-Note", Value: `a "$b"`}}},
			},
			DenyPaths:  []string{"/private/*"},
			AssetCache: true,
		},
	}
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: home, Runtime: provisioner.RuntimeInfo{Runtime: "static"}, Domains: []provisioner.DomainInfo{d}}
	vhost, err := renderVHostFull(tenant, d, VHostDirs{SocketDir: "/run/phpanel", CertDir: t.TempDir(), ModsecDir: DefaultModsecDir, DomlogsDir: domlogsDir},
		nil, []errorPageData{{StatusCode: 403, FileName: "403.html"}}, pages)
	require.NoError(t, err)

	var conf strings.Builder
	fmt.Fprintf(&conf, "user root;\npid %s;\nerror_log stderr;\nevents {}\nhttp {\nlog_format phpanel_usage '$msec|$bytes_sent';\n", filepath.Join(dir, "nginx.pid"))
	conf.WriteString(sharedTemplate + staticSitesHTTPConfig)
	require.NoError(t, tenantZoneTmpl.Execute(&conf, tenant))
	for _, name := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&conf, "%s_temp_path %s;\n", name, filepath.Join(dir, name))
	}
	conf.WriteString(vhost + "\n}\n")
	confPath := filepath.Join(dir, "nginx.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf.String()), 0o644))

	var out bytes.Buffer
	cmd := exec.CommandContext(t.Context(), nginxBin, "-e", "stderr", "-p", dir+"/", "-c", confPath, "-g", "daemon off;") // #nosec G204 -- test-only binary from the operator's environment
	cmd.Stdout, cmd.Stderr = &out, &out
	// The workers hold the output pipe; stop the master so it stops them.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	})
	started := assert.Eventually(t, func() bool {
		c, err := net.Dial("tcp", "127.0.0.1:80")
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}, 15*time.Second, 20*time.Millisecond)
	if !started {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		t.Fatalf("nginx did not start: %s", out.String())
	}

	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type answer struct {
		StatusCode int
		Header     http.Header
	}
	get := func(path string) (answer, string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1"+path, nil)
		require.NoError(t, err)
		req.Host = "rules.example"
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		return answer{resp.StatusCode, resp.Header}, body.String()
	}

	resp, body := get("/private/x.txt")
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "a denied path wins over its redirect")
	assert.Equal(t, "custom forbidden", body, "the domain's own 403 page is served")
	assert.Equal(t, "SAMEORIGIN", resp.Header.Get("X-Frame-Options"))

	resp, _ = get("/docs/a/b?q=1")
	assert.Equal(t, http.StatusPermanentRedirect, resp.StatusCode)
	assert.Equal(t, "https://example.org/manual/a/b?q=1", resp.Header.Get("Location"))
	resp, _ = get("/old?x=1")
	assert.Equal(t, http.StatusMovedPermanently, resp.StatusCode)
	assert.Equal(t, "http://rules.example/pages/a.html?x=1", resp.Header.Get("Location"))

	resp, _ = get("/style.css")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "public, max-age=2592000", resp.Header.Get("Cache-Control"))
	resp, _ = get("/missing.css")
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Empty(t, resp.Header.Get("Cache-Control"), "an error is not cached")

	resp, body = get("/pages/a.html")
	assert.Equal(t, "page", body)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	assert.Equal(t, `a "$b"`, resp.Header.Get("X-Note"))
	assert.Equal(t, "SAMEORIGIN", resp.Header.Get("X-Frame-Options"))

	resp, _ = get("/index.html")
	assert.Empty(t, resp.Header.Get("Cache-Control"))
	assert.Empty(t, resp.Header.Get("X-Note"))
}
