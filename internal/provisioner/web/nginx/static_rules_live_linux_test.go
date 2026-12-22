package nginx_test

import (
	"bytes"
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

	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// newLiveStaticNode is a staticNode whose files a real nginx can read. It
// skips the test when none is given.
func newLiveStaticNode(t *testing.T) *staticNode {
	t.Helper()
	if os.Getenv("PHPANEL_TEST_NGINX") == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary to test serving as Linux root")
	}
	require.Zero(t, os.Geteuid(), "root is needed to listen on port 80 and drop the worker's privileges")
	n := newStaticNode(t)
	require.NoError(t, os.Chmod(filepath.Dir(n.root), 0o755))
	require.NoError(t, os.Chmod(n.root, 0o755))
	return n
}

// takePort80 waits for the live tests of other packages, which go test runs
// beside this one: they listen on port 80 as well. The nginx binary, which
// they share, is the lock.
func takePort80(t *testing.T, nginxBin string) {
	t.Helper()
	f, err := os.Open(nginxBin)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, f.Close()) })
	require.NoError(t, syscall.Flock(int(f.Fd()), syscall.LOCK_EX))
}

// startLiveNginx starts a real nginx master over the node's config and
// makes every nginx -t and reload of the node go to it. run calls the
// binary on the same config.
func (n *staticNode) startLiveNginx() (run func(args ...string) (platform.CmdResult, error)) {
	t, nginxBin := n.t, os.Getenv("PHPANEL_TEST_NGINX")
	t.Helper()
	takePort80(t, nginxBin)
	prefix := filepath.Join(n.root, "nginx")
	conf := filepath.Join(prefix, "nginx.conf")
	require.NoError(t, os.WriteFile(conf, fmt.Appendf(nil, `user nobody nogroup;
pid %[1]s/nginx.pid;
error_log stderr;
events {}
http {
    access_log off;
    log_format phpanel_usage '$bytes_sent';
    client_body_temp_path %[1]s/client;
    proxy_temp_path %[1]s/proxy;
    fastcgi_temp_path %[1]s/fastcgi;
    uwsgi_temp_path %[1]s/uwsgi;
    scgi_temp_path %[1]s/scgi;
    include %[1]s/conf.d/*.conf;
    include %[2]s/*.conf;
}
`, prefix, n.configDir), 0o644))
	run = func(args ...string) (platform.CmdResult, error) {
		var out bytes.Buffer
		cmd := exec.CommandContext(context.Background(), nginxBin, append([]string{"-e", "stderr", "-p", prefix + "/", "-c", conf}, args...)...) // #nosec G204 -- test-only binary from the operator's environment
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return platform.CmdResult{ExitCode: exitErr.ExitCode(), Stderr: out.String()}, nil
		}
		return platform.CmdResult{Stderr: out.String()}, err
	}

	// The master starts with any existing vhosts and picks up changes on reload.
	output, err := os.Create(filepath.Join(n.root, "nginx-output.log"))
	require.NoError(t, err)
	master := exec.CommandContext(context.Background(), nginxBin, "-g", "daemon off;", "-e", "stderr", "-p", prefix+"/", "-c", conf) // #nosec G204 -- test-only binary from the operator's environment
	master.Stdout, master.Stderr = output, output
	require.NoError(t, master.Start())
	t.Cleanup(func() {
		// Not a kill: its workers would live on and keep the port.
		assert.NoError(t, master.Process.Signal(syscall.SIGTERM))
		assert.NoError(t, master.Wait())
		if t.Failed() {
			data, readErr := os.ReadFile(output.Name())
			assert.NoError(t, readErr)
			t.Logf("nginx output: %s", data)
		}
		assert.NoError(t, output.Close())
	})
	require.Eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(prefix, "nginx.pid"))
		return err == nil
	}, 30*time.Second, 20*time.Millisecond, "nginx must start")
	n.set(func() {
		n.test = func() (platform.CmdResult, error) { return run("-t", "-q") }
		n.reload = func() (platform.CmdResult, error) { return run("-s", "reload") }
	})
	return run
}

// TestStaticRulesLifecycleWithLiveNginx runs the provisioner against a real
// nginx master: every pass's nginx -t and reload go to it, so a vhost on disk
// without its rules file fails the pass, and the rules a pass writes are
// what the running nginx serves.
func TestStaticRulesLifecycleWithLiveNginx(t *testing.T) {
	n := newLiveStaticNode(t)
	docroot := filepath.Join(n.home, "sites", "site.example", "releases", releaseOne)
	require.NoError(t, os.MkdirAll(docroot, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "index.html"), []byte("index"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(docroot, "new.html"), []byte("new"), 0o644))
	require.NoError(t, os.Symlink(filepath.Join("releases", releaseOne), filepath.Join(n.home, "sites", "site.example", "current")))
	require.NoError(t, filepath.Walk(filepath.Join(n.home, "sites"), func(path string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(path, 1001, testTenantGID())
	}))

	prefix := filepath.Join(n.root, "nginx")
	run := n.startLiveNginx()

	client := &http.Client{
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DisableKeepAlives: true},
	}
	// serves reports what the running nginx answers for site.example/old:
	// the redirect from the rules, or 0 once nothing listens.
	serves := func() (int, string) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/old", nil)
		require.NoError(t, err)
		req.Host = "site.example"
		resp, err := client.Do(req)
		if err != nil {
			var opErr *net.OpError
			require.ErrorAs(t, err, &opErr)
			return 0, ""
		}
		require.NoError(t, resp.Body.Close())
		return resp.StatusCode, resp.Header.Get("Location")
	}

	n.releases.set("site.example", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig), HTMLFiles: 2}, nil)
	tenant := n.tenant(staticSite("site.example", "site.example", releaseOne, "auto"))
	n.provision(tenant)
	assert.True(t, n.status("site.example").Loaded)
	assert.Eventually(t, func() bool {
		status, location := serves()
		return status == http.StatusMovedPermanently && location == "http://site.example/new"
	}, 10*time.Second, 50*time.Millisecond, "the running nginx serves the live version's redirect")

	// Someone removed the rules file: nginx -t over the node fails until a
	// pass puts it back, and the next pass does.
	require.NoError(t, os.Remove(n.rulesPath("site.example")))
	result, err := run("-t", "-q")
	require.NoError(t, err)
	require.NotZero(t, result.ExitCode, "nginx -t fails for the whole node without the rules file")
	// Any check through the node guard, as renewal and host services run
	// it, puts the file back first.
	n.guard()
	unlock := nginx.LockConfigMutation()
	err = nginx.ValidateNode(t.Context(), n.plat)
	unlock()
	require.NoError(t, err)
	assert.FileExists(t, n.rulesPath("site.example"))
	require.NoError(t, os.Remove(n.rulesPath("site.example")))
	n.provision(tenant)
	assert.FileExists(t, n.rulesPath("site.example"))
	result, err = run("-t", "-q")
	require.NoError(t, err)
	assert.Zero(t, result.ExitCode, result.Stderr)

	// An agent was killed before it checked new rules, which nginx refuses,
	// while an operator's file breaks the node's config as well. Once that
	// file is gone, nothing the agent left stands in the way.
	written := n.rules("site.example")
	broken := "# Account: alice\nadd_header X-Broken\n"
	require.NoError(t, os.WriteFile(n.rulesPath("site.example"), []byte(broken), 0o644))
	operator := filepath.Join(prefix, "conf.d", "operator.conf")
	require.NoError(t, os.WriteFile(operator, []byte("no_such_directive;\n"), 0o644))
	n.restart()
	unlock = nginx.LockConfigMutation()
	err = nginx.ValidateNode(t.Context(), n.plat)
	unlock()
	require.ErrorContains(t, err, "no_such_directive")
	assert.Equal(t, written, n.rules("site.example"))
	require.NoError(t, os.Remove(operator))
	result, err = run("-t", "-q")
	require.NoError(t, err)
	require.Zero(t, result.ExitCode, result.Stderr)
	n.provision(tenant)
	assert.Equal(t, written, n.rules("site.example"))
	assert.Empty(t, n.status("site.example").Warning)

	// The domain leaves: its vhost and then its rules go, and nginx -t
	// passes all along.
	gone := n.tenant()
	gone.RemovedDomains = []provisioner.DomainInfo{{Name: "site.example"}}
	n.provision(gone)
	assert.NoFileExists(t, n.vhostPath("site.example"))
	assert.NoFileExists(t, n.rulesPath("site.example"))
	assert.Equal(t, nginx.StaticStatus{}, n.status("site.example"))
	assert.Eventually(t, func() bool {
		status, _ := serves()
		return status != http.StatusMovedPermanently
	}, 10*time.Second, 50*time.Millisecond, "the running nginx no longer serves the site")
}

func TestStaticCanonicalWithLiveNginx(t *testing.T) {
	n := newLiveStaticNode(t)
	nginx.SetLegacyHTTP2(t, true)
	run := n.startLiveNginx()
	d := staticSite("x.ro", "x.ro", "", "auto")
	d.StaticSite.Placeholder = true
	d.CanonicalName = "www.x.ro"
	d.Aliases = []string{"www.x.ro", "x.com"}
	d.SSLEnabled = true
	n.provision(n.tenant(d))
	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{DisableKeepAlives: true}}
	language := "en"
	request := func(host, path string, status int, location, content string) {
		t.Helper()
		require.Eventually(t, func() bool {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1"+path, nil)
			if err != nil {
				return false
			}
			req.Host = host
			req.Header.Set("Accept-Language", language)
			resp, err := client.Do(req)
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			data, err := io.ReadAll(resp.Body)
			if status == http.StatusNotFound && (resp.Header.Get("Cache-Control") != "no-store" ||
				resp.Header.Get("Content-Language") != language || resp.Header.Get("Vary") != "Accept-Language") {
				return false
			}
			return err == nil && resp.StatusCode == status && resp.Header.Get("Location") == location && strings.Contains(string(data), content)
		}, 5*time.Second, 30*time.Millisecond, "%s%s should answer %d %s", host, path, status, location)
	}
	request("www.x.ro", "/a.js", 404, "", "Nothing has been published")
	language = "ro"
	request("www.x.ro", "/", 404, "", "Site nepublicat")
	request("x.ro", "/a?b=1", 301, "http://www.x.ro/a?b=1", "")
	cert, key := selfSignedPEM(t, "x.ro")
	_, err := provisioner.InstallCertPair(filepath.Join(n.root, "certs", "x.ro"), cert, key)
	require.NoError(t, err)
	d.StaticSite.Placeholder = false
	d.StaticSite.ReleaseID = releaseOne
	n.releases.set("x.ro", &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, redirectConfig)}, nil)
	n.provision(n.tenant(d))
	request("x.ro", "/a?b=1", 301, "https://www.x.ro/a?b=1", "")
	request("x.com", "/old", 301, "https://www.x.ro/old", "")
	// Keep the challenge entirely in this test's temporary tree.
	dir := filepath.Join(n.acmeDir, "x.ro", ".well-known", "acme-challenge")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "check"), []byte("token"), 0o644))
	conf := strings.ReplaceAll(n.vhost("x.ro"), solver.StaticWebrootBase, n.acmeDir)
	require.NoError(t, os.WriteFile(n.vhostPath("x.ro"), []byte(conf), 0o644))
	res, err := run("-s", "reload")
	require.NoError(t, err)
	require.Zero(t, res.ExitCode, res.Stderr)
	for _, name := range []string{"x.ro", "x.com", "www.x.ro"} {
		request(name, "/.well-known/acme-challenge/check", 200, "", "token")
	}
}

func TestStaticRequestZoneWithLiveNginx(t *testing.T) {
	n := newLiveStaticNode(t)
	n.p.WithSharedRequestZone(true)
	for _, user := range []string{"alice", "bob"} {
		name := user + ".example"
		tenant := n.tenant(staticSite(name, name, releaseOne, "auto"))
		tenant.Username, tenant.ID = user, user
		tenant.HomeDir = filepath.Join(n.root, "home", user)
		dir := filepath.Join(tenant.HomeDir, "sites", name, "current")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "page.txt"), []byte(user), 0o644))
		n.releases.set(name, &nginx.LiveRelease{ID: releaseOne, Config: parseConfig(t, "")}, nil)
		n.provision(tenant)
	}
	// Start with both vhosts. During a graceful reload an old worker
	// serving only Alice would also take requests for Bob's hostname.
	// Only the second loopback address stands in for a trusted proxy.
	require.NoError(t, os.WriteFile(filepath.Join(n.root, "nginx", "conf.d", "proxy.conf"), []byte("set_real_ip_from 127.0.0.2/32; real_ip_header CF-Connecting-IP; real_ip_recursive off;"), 0644))
	n.startLiveNginx()
	client := func(last byte) *http.Client {
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, last)}}
		c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DialContext: dialer.DialContext}}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	direct, proxy := client(1), client(2)
	get := func(c *http.Client, user, ip string) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1/page.txt", nil)
		require.NoError(t, err)
		req.Host = user + ".example"
		req.Header.Set("CF-Connecting-IP", ip)
		resp, err := c.Do(req)
		require.NoError(t, err)
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err)
		if resp.StatusCode == 200 {
			require.Equal(t, user, string(body))
		}
		return resp.StatusCode
	}
	require.Eventually(t, func() bool { return get(direct, "bob", "192.0.2.1") == 200 }, 5*time.Second, 30*time.Millisecond)
	for i := range 60 {
		require.Equal(t, 200, get(direct, "alice", fmt.Sprintf("192.0.2.%d", i+1)))
	}
	limited := false
	for i := range 190 {
		code := get(direct, "alice", fmt.Sprintf("198.51.100.%d", i+1))
		if code == http.StatusTooManyRequests {
			limited = true
			break
		}
		require.Equal(t, 200, code)
	}
	require.True(t, limited, "direct clients cannot change their budget with a header")
	require.Equal(t, 200, get(direct, "bob", "198.51.100.1"))
	for i := range 150 {
		require.Equal(t, 200, get(proxy, "alice", fmt.Sprintf("203.0.113.%d", i+1)))
	}
	limited = false
	for range 240 {
		code := get(proxy, "alice", "2001:db8::2")
		if code == http.StatusTooManyRequests {
			limited = true
			break
		}
		require.Equal(t, 200, code)
	}
	require.True(t, limited, "one proxied visitor still has a limit")
	require.Equal(t, 200, get(proxy, "alice", "2001:db8::3"))
	require.Equal(t, 200, get(proxy, "bob", "2001:db8::2"))

}

func TestSuspendedStaticSiteWithLiveNginx(t *testing.T) {
	n := newLiveStaticNode(t)
	n.p.WithSuspendedDir(filepath.Join(n.root, "suspended"))
	d := staticSite("site.example", "site.example", releaseOne, "auto")
	d.Aliases = []string{"www.site.example"}
	dir := filepath.Join(n.acmeDir, d.Name, ".well-known", "acme-challenge")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "check"), []byte("token"), 0644))
	_, err := n.p.Suspend(t.Context(), n.tenant(d))
	require.NoError(t, err)
	n.startLiveNginx()
	client := &http.Client{Timeout: 2 * time.Second}
	for _, tc := range []struct {
		path, accept, language, body string
		status                       int
	}{
		{"/", "ro-RO,en;q=0.8", "ro", "Acest site nu este disponibil momentan", 503},
		{"/index.html", "ro;q=0,en", "en", "This website is currently unavailable", 503},
		{"/ro-index.html", "fr", "en", "sign in to your hosting account", 503},
		{"/503.html", "ro", "ro", "autentificați-vă", 503},
		{"/deep/link", "", "en", "sign in to your hosting account", 503},
		{"/.well-known/acme-challenge/check", "ro", "", "token", 200},
		{"/.well-known/acme-challenge/missing", "en", "", "", 404},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1"+tc.path, nil)
			require.NoError(t, err)
			req.Host = d.Aliases[0]
			req.Header.Set("Accept-Language", tc.accept)
			res, err := client.Do(req)
			require.NoError(t, err)
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)
			assert.Equal(t, tc.status, res.StatusCode)
			assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
			assert.Equal(t, tc.language, res.Header.Get("Content-Language"))
			if tc.language != "" {
				assert.Equal(t, "Accept-Language", res.Header.Get("Vary"))
				assert.Contains(t, string(body), tc.body)
				assert.Contains(t, string(body), d.Name)
				assert.NotContains(t, string(body), "Powered by")
			} else if tc.status == 200 {
				assert.Equal(t, "token", string(body))
			}
		})
	}
}

func TestTrafficPausedStaticACMEWithLiveNginx(t *testing.T) {
	n := newLiveStaticNode(t)
	n.p.WithSuspendedDir(filepath.Join(n.root, "suspended"))
	d := staticSite("site.example", "site.example", releaseOne, "auto")
	d.Aliases = []string{"www.site.example"}
	tenant := n.tenant(d)
	tenant.TrafficPaused = true
	dir := filepath.Join(n.acmeDir, d.Name, ".well-known", "acme-challenge")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "check"), []byte("token"), 0644))
	_, err := n.p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	n.startLiveNginx()
	client := &http.Client{Timeout: 2 * time.Second}
	for _, host := range []string{d.Name, d.Aliases[0]} {
		t.Run(host, func(t *testing.T) {
			for _, tc := range []struct {
				path, body string
				status     int
			}{
				{"/", "Acest site ia o pauză", 503},
				{"/.well-known/acme-challenge/check", "token", 200},
				{"/.well-known/acme-challenge/missing", "", 404},
			} {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1"+tc.path, nil)
				require.NoError(t, err)
				req.Host = host
				req.Header.Set("Accept-Language", "ro")
				res, err := client.Do(req)
				require.NoError(t, err)
				body, err := io.ReadAll(res.Body)
				require.NoError(t, res.Body.Close())
				require.NoError(t, err)
				assert.Equal(t, tc.status, res.StatusCode)
				assert.Equal(t, "no-store", res.Header.Get("Cache-Control"))
				if tc.status == 200 {
					assert.Equal(t, tc.body, string(body))
				} else if tc.status == 503 {
					assert.Contains(t, string(body), tc.body)
				}
			}
		})
	}
}
