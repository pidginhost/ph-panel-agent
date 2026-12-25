package nginx

import (
	"bytes"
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

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// pageCacheFastCGIParams are the parameters Debian's fastcgi_params sets,
// which the rendered PHP location includes.
const pageCacheFastCGIParams = `fastcgi_param QUERY_STRING $query_string;
fastcgi_param REQUEST_METHOD $request_method;
fastcgi_param CONTENT_TYPE $content_type;
fastcgi_param CONTENT_LENGTH $content_length;
fastcgi_param SCRIPT_NAME $fastcgi_script_name;
fastcgi_param REQUEST_URI $request_uri;
fastcgi_param DOCUMENT_URI $document_uri;
fastcgi_param DOCUMENT_ROOT $document_root;
fastcgi_param SERVER_PROTOCOL $server_protocol;
fastcgi_param REQUEST_SCHEME $scheme;
fastcgi_param GATEWAY_INTERFACE CGI/1.1;
fastcgi_param REMOTE_ADDR $remote_addr;
fastcgi_param SERVER_NAME $server_name;
fastcgi_param REDIRECT_STATUS 200;
`

// pageCacheScripts answer with a fresh token on every run, so a cached
// answer is recognisable by its repeated body.
var pageCacheScripts = map[string]string{
	"vary.php":              `<?php header("Vary: Accept-Language"); echo "variant ", bin2hex(random_bytes(8));`,
	"blocked.php":           `<?php echo "blocked script ran";`,
	"index.php":             `<?php echo "page ", bin2hex(random_bytes(8));`,
	"setcookie.php":         `<?php setcookie("visited", "1"); echo "cookie ", bin2hex(random_bytes(8));`,
	"session.php":           `<?php session_start(); echo "session ", bin2hex(random_bytes(8));`,
	"private.php":           `<?php header("Cache-Control: private"); echo "private ", bin2hex(random_bytes(8));`,
	"wp-admin/index.php":    `<?php echo "admin ", bin2hex(random_bytes(8));`,
	"checkout/index.php":    `<?php echo "checkout ", bin2hex(random_bytes(8));`,
	"wp-login.php":          `<?php echo "login ", bin2hex(random_bytes(8));`,
	"blog/wp-cron.php":      `<?php echo "cron ", bin2hex(random_bytes(8));`,
	"shop/my-account.php":   `<?php echo "cached ", bin2hex(random_bytes(8));`,
	"shop/my-account/x.php": `<?php echo "account ", bin2hex(random_bytes(8));`,
}

// TestPageCacheWithLiveNginx serves a PHP vhost with the page cache through
// a real nginx and php-fpm: anonymous pages are cached, every bypass rule
// holds, responses that must stay private are never stored, and purges
// take effect. Run as Linux root with PHPANEL_TEST_NGINX and
// PHPANEL_TEST_PHP_FPM set; port 80 must be free.
func TestPageCacheWithLiveNginx(t *testing.T) {
	nginxBin, fpmBin := os.Getenv("PHPANEL_TEST_NGINX"), os.Getenv("PHPANEL_TEST_PHP_FPM")
	if nginxBin == "" || fpmBin == "" || os.Geteuid() != 0 {
		t.Skip("set PHPANEL_TEST_NGINX and PHPANEL_TEST_PHP_FPM and run as Linux root")
	}
	// nginx workers and the pool run as nobody: every directory they use
	// must be traversable.
	root, err := os.MkdirTemp("", "pagecache-live-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	require.NoError(t, os.Chmod(root, 0o755))
	home := filepath.Join(root, "home", "alice")
	docroot := filepath.Join(home, "public_html")
	for path, body := range pageCacheScripts {
		require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(docroot, path)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(docroot, path), []byte(body), 0o644))
	}
	socketDir := filepath.Join(root, "sockets")
	require.NoError(t, os.MkdirAll(filepath.Join(socketDir, "alice"), 0o755))
	domlogsDir := filepath.Join(root, "domlogs")
	require.NoError(t, os.MkdirAll(filepath.Join(domlogsDir, "alice"), 0o755))
	sessions := filepath.Join(root, "sessions")
	require.NoError(t, os.MkdirAll(sessions, 0o700))
	require.NoError(t, os.Chmod(sessions, os.ModeSticky|0o777))

	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  home,
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4", Settings: map[string]string{"post_max_size": "12M"}},
		Limits:   provisioner.ResourceLimits{PageCacheMaxBytes: 16 << 20},
		Domains: []provisioner.DomainInfo{{
			Name: "cached.example", DocumentRoot: "public_html", PageCache: true,
			SiteRules: provisioner.SiteRulesInfo{DenyPaths: []string{"/blocked.php"}},
		}},
	}
	vhost, err := renderVHostFull(tenant, tenant.Domains[0], VHostDirs{SocketDir: socketDir, CertDir: t.TempDir(), ModsecDir: DefaultModsecDir, DomlogsDir: domlogsDir}, nil, nil, "")
	require.NoError(t, err)

	confDir := filepath.Join(root, "nginx")
	cacheBase := filepath.Join(root, "cache")
	p := NewProvisioner(filepath.Join(confDir, "sites-enabled"), socketDir, t.TempDir(), nil).WithPageCacheDir(cacheBase)
	var write *ConfigChange // nil writes without recording
	_, err = EnsureSharedHTTPConfig(write, p.configDir, false)
	require.NoError(t, err)
	_, err = p.writeTenantPageCacheConfig(write, tenant)
	require.NoError(t, err)

	fpmConf := filepath.Join(root, "fpm.conf")
	socket, err := provisioner.TenantSocketPath(socketDir, tenant, "")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fpmConf, fmt.Appendf(nil, `[global]
error_log = %s
daemonize = no
[alice]
user = nobody
group = nogroup
listen = %s
listen.mode = 0666
pm = static
pm.max_children = 2
php_admin_value[session.save_path] = %s
`, filepath.Join(root, "fpm.log"), socket, sessions), 0o644))
	fpm := exec.CommandContext(t.Context(), fpmBin, "--nodaemonize", "--fpm-config", fpmConf) // #nosec G204 -- test-only binary from the operator's environment
	fpm.WaitDelay = 5 * time.Second
	require.NoError(t, fpm.Start())
	t.Cleanup(func() { _ = fpm.Process.Signal(syscall.SIGQUIT); _ = fpm.Wait() })

	require.NoError(t, os.WriteFile(filepath.Join(root, "fastcgi_params"), []byte(pageCacheFastCGIParams), 0o644))
	var httpConf strings.Builder
	for _, name := range []string{"phpanel-limit-conn.conf", pageCacheHTTPFile, "phpanel-pagecache-alice.conf"} {
		body, err := os.ReadFile(filepath.Join(confDPath(p.configDir), name))
		require.NoError(t, err)
		httpConf.Write(body)
	}
	require.NoError(t, tenantZoneTmpl.Execute(&httpConf, tenant))
	for _, name := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&httpConf, "%s_temp_path %s;\n", name, filepath.Join(root, name))
	}
	nginxConf := filepath.Join(root, "nginx.conf")
	require.NoError(t, os.WriteFile(nginxConf, fmt.Appendf(nil,
		"pid %s;\nerror_log stderr;\nevents {}\nhttp {\nlog_format phpanel_usage '$msec|$bytes_sent';\n%s\n%s\n}\n",
		filepath.Join(root, "nginx.pid"), httpConf.String(), vhost), 0o644))
	var nginxOut bytes.Buffer
	server := exec.CommandContext(t.Context(), nginxBin, "-p", root+"/", "-c", nginxConf, "-g", "daemon off;") // #nosec G204 -- test-only binary from the operator's environment
	server.Stdout, server.Stderr = &nginxOut, &nginxOut
	// The workers share the output pipe: stop the master so they exit too.
	server.WaitDelay = 5 * time.Second
	require.NoError(t, server.Start())
	t.Cleanup(func() {
		_ = server.Process.Signal(syscall.SIGTERM)
		_ = server.Wait()
		t.Logf("nginx: %s", &nginxOut)
	})

	require.Eventually(t, func() bool {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:80", 200*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		_, err = os.Stat(socket)
		return err == nil
	}, 10*time.Second, 100*time.Millisecond, "nginx: %s", &nginxOut)

	client := &http.Client{Timeout: 5 * time.Second}
	request := func(method, target string, header map[string]string) (string, string) {
		t.Helper()
		// Stay under the tenant's request rate limit.
		time.Sleep(60 * time.Millisecond)
		req, err := http.NewRequestWithContext(t.Context(), method, "http://127.0.0.1"+target, nil)
		require.NoError(t, err)
		req.Host = "cached.example"
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "%s %s: %s", method, target, body)
		return resp.Header.Get("X-Cache"), string(body)
	}

	status, first := request(http.MethodGet, "/", nil)
	assert.Equal(t, "MISS", status)
	status, second := request(http.MethodGet, "/", nil)
	assert.Equal(t, "HIT", status)
	assert.Equal(t, first, second, "a hit repeats the stored page")
	assert.True(t, strings.HasPrefix(first, "page "), first)

	// Requests that must never see or fill the shared page.
	for name, tt := range map[string]struct {
		target string
		header map[string]string
	}{
		"logged in":          {"/", map[string]string{"Cookie": "wordpress_logged_in_0123=admin"}},
		"session cookie":     {"/", map[string]string{"Cookie": "a=b; PHPSESSID=abc"}},
		"cart":               {"/", map[string]string{"Cookie": "woocommerce_items_in_cart=1"}},
		"password post":      {"/", map[string]string{"Cookie": "wp-postpass_1=x"}},
		"authorization":      {"/", map[string]string{"Authorization": "Basic YTpi"}},
		"authorization zero": {"/", map[string]string{"Authorization": "0"}},
		"empty query":        {"/?", nil},
		"REST root":          {"/wp-json", nil},
		"nested admin":       {"/blog/wp-admin", nil},
		"encoded checkout":   {"/%63heckout/", nil},
		"query string":       {"/?s=term", nil},
	} {
		for range 2 {
			status, body := request(http.MethodGet, tt.target, tt.header)
			assert.Equal(t, "BYPASS", status, name)
			assert.NotEqual(t, first, body, name)
		}
	}
	for _, target := range []string{"/wp-admin/", "/checkout/", "/wp-login.php", "/blog/wp-cron.php", "/shop/my-account/x.php"} {
		for range 2 {
			status, _ := request(http.MethodGet, target, nil)
			assert.Equal(t, "BYPASS", status, target)
		}
	}
	// A segment only matches whole: my-account.php is an ordinary page.
	request(http.MethodGet, "/shop/my-account.php", nil)
	status, _ = request(http.MethodGet, "/shop/my-account.php", nil)
	assert.Equal(t, "HIT", status)

	// Responses that set a cookie or are private are never stored.
	for _, target := range []string{"/setcookie.php", "/session.php", "/private.php"} {
		_, one := request(http.MethodGet, target, nil)
		status, two := request(http.MethodGet, target, nil)
		assert.Equal(t, "MISS", status, target)
		assert.NotEqual(t, one, two, target)
	}

	// A blocked script stays blocked with a path after its name, and a body
	// passes up to the account's own post_max_size.
	for _, tt := range []struct {
		target string
		bodyMB int
		want   int
	}{
		{"/blocked.php", 0, http.StatusForbidden},
		{"/blocked.php/", 0, http.StatusForbidden},
		{"/blocked.php/x", 0, http.StatusForbidden},
		{"/index.php/x", 0, http.StatusOK},
		{"/index.php", 11, http.StatusOK},
		{"/index.php", 13, http.StatusRequestEntityTooLarge},
	} {
		time.Sleep(60 * time.Millisecond)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1"+tt.target, bytes.NewReader(make([]byte, tt.bodyMB<<20)))
		require.NoError(t, err)
		req.Host = "cached.example"
		resp, err := client.Do(req)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, errors.Join(err, resp.Body.Close()))
		assert.Equal(t, tt.want, resp.StatusCode, "%s with %d MB", tt.target, tt.bodyMB)
		assert.NotContains(t, string(body), "blocked script ran")
	}

	// POST goes to PHP every time.
	_, posted := request(http.MethodPost, "/", nil)
	assert.NotEqual(t, first, posted)

	// A Vary response has a second file name for another header value.
	for _, lang := range []string{"en", "ro"} {
		headers := map[string]string{"Accept-Language": lang}
		status, _ := request(http.MethodGet, "/vary.php", headers)
		assert.Equal(t, "MISS", status)
		status, _ = request(http.MethodGet, "/vary.php", headers)
		assert.Equal(t, "HIT", status)
	}
	variants, err := p.PurgePageCache(t.Context(), "alice", nil, []string{"https://cached.example/vary.php"})
	require.NoError(t, err)
	assert.Equal(t, 2, variants)

	// Purges.
	removed, err := p.PurgePageCache(t.Context(), "alice", nil, []string{"http://cached.example/"})
	require.NoError(t, err)
	assert.Equal(t, 1, removed)
	status, refreshed := request(http.MethodGet, "/", nil)
	assert.Equal(t, "MISS", status)
	assert.NotEqual(t, first, refreshed)
	status, _ = request(http.MethodGet, "/", nil)
	assert.Equal(t, "HIT", status)

	removed, err = p.PurgePageCache(t.Context(), "alice", []string{"cached.example"}, nil)
	require.NoError(t, err)
	assert.Equal(t, 2, removed, "/ and /shop/my-account.php")
	status, _ = request(http.MethodGet, "/", nil)
	assert.Equal(t, "MISS", status)

	request(http.MethodGet, "/", nil)
	removed, err = p.PurgePageCache(t.Context(), "alice", nil, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, removed)
	status, _ = request(http.MethodGet, "/", nil)
	assert.Equal(t, "MISS", status)
}
