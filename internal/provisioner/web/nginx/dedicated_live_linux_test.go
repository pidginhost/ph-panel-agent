package nginx

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// TestDedicatedAddressWithLiveNginx serves two accounts, one with a
// dedicated address, from one nginx. 127.0.0.2 stands in for the dedicated
// address (any 127/8 address reaches loopback on Linux); 203.0.113.77 is a
// dedicated address the host does not have, which must not stop nginx.
// Run as Linux root or any user able to bind a high port:
// PHPANEL_TEST_NGINX=/usr/sbin/nginx go test ./internal/provisioner/web/nginx -run TestDedicatedAddressWithLiveNginx
func TestDedicatedAddressWithLiveNginx(t *testing.T) {
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary")
	}
	root := t.TempDir()
	require.NoError(t, os.Chmod(filepath.Dir(root), 0o755))
	require.NoError(t, os.Chmod(root, 0o755))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	require.NoError(t, listener.Close())

	var vhosts []string
	account := func(user, domain string, addrs ...string) {
		home := filepath.Join(root, user)
		require.NoError(t, os.MkdirAll(filepath.Join(home, "public_html"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(home, "public_html", "index.html"), []byte(user), 0o644))
		tenant := &provisioner.TenantInfo{Username: user, HomeDir: home, Runtime: provisioner.RuntimeInfo{Runtime: "static"}}
		if len(addrs) > 0 {
			tenant.Addresses = &provisioner.TenantAddresses{DefaultDomain: domain}
			for _, a := range addrs {
				tenant.Addresses.IPs = append(tenant.Addresses.IPs, netip.MustParseAddr(a))
			}
		}
		for _, name := range []string{domain, "other." + domain} {
			vhost, err := renderVHostFull(tenant, provisioner.DomainInfo{Name: name, DocumentRoot: "public_html"},
				VHostDirs{SocketDir: root, CertDir: root, ModsecDir: DefaultModsecDir, DomlogsDir: root}, nil, nil, "")
			require.NoError(t, err)
			vhosts = append(vhosts, strings.ReplaceAll(vhost, ":80", ":"+port))
		}
	}
	account("shared", "shared.example")
	account("dedicated", "dedicated.example", "127.0.0.2")
	account("absent", "absent.example", "203.0.113.77")
	conf := strings.ReplaceAll(fmt.Sprintf(`daemon off;
master_process off;
pid %[1]s/nginx.pid;
error_log stderr;
events {}
http {
    log_format phpanel_usage '$bytes_sent';
    limit_req_zone $binary_remote_addr zone=tenant_shared:1m rate=1000r/s;
    limit_req_zone $binary_remote_addr zone=tenant_dedicated:1m rate=1000r/s;
    limit_req_zone $binary_remote_addr zone=tenant_absent:1m rate=1000r/s;
    limit_conn_zone $binary_remote_addr zone=addr:1m;
    client_body_temp_path %[1]s/client;
    proxy_temp_path %[1]s/proxy;
    fastcgi_temp_path %[1]s/fastcgi;
    uwsgi_temp_path %[1]s/uwsgi;
    scgi_temp_path %[1]s/scgi;
    %[2]s
}
`, root, strings.Join(vhosts, "\n")), "listen 80;", "listen "+port+";")
	confPath := filepath.Join(root, "nginx.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o644))

	out, err := exec.CommandContext(t.Context(), nginxBin, "-t", "-e", "stderr", "-p", root+"/", "-c", confPath).CombinedOutput()
	require.NoError(t, err, "nginx -t: %s", out)

	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, nginxBin, "-e", "stderr", "-p", root+"/", "-c", confPath)
	var logs strings.Builder
	cmd.Stdout, cmd.Stderr = &logs, &logs
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("nginx output: %s", logs.String())
		}
	})
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	t.Cleanup(client.CloseIdleConnections)
	get := func(addr, host string) string {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+":"+port+"/", nil)
		require.NoError(t, err)
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
		require.NoError(t, err)
		return string(body)
	}
	require.Eventually(t, func() bool { return get("127.0.0.1", "shared.example") == "shared" }, 5*time.Second, 20*time.Millisecond)

	assert.Equal(t, "dedicated", get("127.0.0.2", "unknown.example"), "the bare dedicated address serves the account's main domain")
	assert.Equal(t, "dedicated", get("127.0.0.2", "other.dedicated.example"))
	assert.Equal(t, "dedicated", get("127.0.0.2", "shared.example"), "another account is not served on a dedicated address")
	assert.Equal(t, "dedicated", get("127.0.0.1", "dedicated.example"), "the account stays reachable on the shared address")
	assert.Equal(t, "shared", get("127.0.0.1", "shared.example"))
	assert.Equal(t, "absent", get("127.0.0.1", "absent.example"))
}
