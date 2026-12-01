package ssl_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"golang.org/x/crypto/bcrypt"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestTLSProtectedDirectoriesWithLiveNginx(t *testing.T) {
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to run the HTTPS serving regression test")
	}
	require.Zero(t, os.Geteuid(), "this isolated nginx fixture runs as Linux root")
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		r := newTLSReconcile(t, viaACME)
		const realm = `Members "only" \ area` + "\u00a0" + `end\`
		const challenge = `Basic realm="Members \"only\" \\ area` + "\u00a0" + `end\\"`
		hash, err := bcrypt.GenerateFromPassword([]byte("test-password"), bcrypt.MinCost)
		require.NoError(t, err)
		domain := &r.tenant.Domains[0]
		domain.ProtectedDirs = nil
		for _, path := range []string{"/admin", "/admin/inner", "/secure.php", "/.private", "/photo.jpg"} {
			domain.ProtectedDirs = append(domain.ProtectedDirs, provisioner.ProtectedDirectoryInfo{
				Path: path, Realm: realm,
				Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "editor", PasswordHash: string(hash)}},
			})
		}
		domain.HotlinkProtection = &provisioner.HotlinkProtectionInfo{
			Enabled: true, ProtectedExtensions: []string{"jpg"},
		}
		docroot := filepath.Join(r.tenant.HomeDir, "public_html")
		for path, body := range map[string]string{
			"admin/info.php":                   "<?php /* private PHP source */ ?>",
			"admin/inner/info.php":             "<?php /* private PHP source */ ?>",
			"secure.php":                       "<?php /* private PHP source */ ?>",
			"admin/.env":                       "PRIVATE_ENV=secret",
			"admin/.hidden/info.php":           "<?php /* private PHP source */ ?>",
			".private":                         "PRIVATE_ENV=secret",
			"admin/okay.txt":                   "private text",
			"admin/image.jpg":                  "private image",
			"photo.jpg":                        "private image",
			".well-known/acme-challenge/token": "challenge",
		} {
			file := filepath.Join(docroot, path)
			require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
			require.NoError(t, os.WriteFile(file, []byte(body), 0o644))
		}
		r.pass(t)
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		address := listener.Addr().String()
		require.NoError(t, listener.Close())
		// Only run the rendered HTTPS server; the port-80 redirect is irrelevant
		// to these requests and must not bind a host service's port.
		vhost := r.conf(t)
		tlsStart := strings.Index(vhost, "server {\n    listen 443 ssl;")
		require.GreaterOrEqual(t, tlsStart, 0)
		vhost = strings.Replace(vhost[tlsStart:], "listen 443 ssl;", "listen "+address+" ssl;", 1)
		require.NoError(t, os.WriteFile(filepath.Join(r.root, "fastcgi_params"), []byte("fastcgi_param REQUEST_METHOD $request_method;\n"), 0o644))
		conf := fmt.Sprintf(`daemon off;
master_process off;
pid %s/nginx.pid;
error_log stderr;
events {}
http {
    log_format phpanel_usage '$bytes_sent';
    limit_req_zone $binary_remote_addr zone=tenant_alice:1m rate=1000r/s;
    limit_conn_zone $binary_remote_addr zone=addr:1m;
    client_body_temp_path %s/client;
    proxy_temp_path %s/proxy;
    fastcgi_temp_path %s/fastcgi;
    uwsgi_temp_path %s/uwsgi;
    scgi_temp_path %s/scgi;
    %s
}
`, r.root, r.root, r.root, r.root, r.root, r.root, vhost)
		confPath := filepath.Join(r.root, "nginx.conf")
		require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o644))
		output, err := os.Create(filepath.Join(r.root, "nginx-output.log"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, output.Close()) })
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, nginxBin, "-e", "stderr", "-p", r.root+"/", "-c", confPath)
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
		}, 5*time.Second, 20*time.Millisecond)

		cert, err := os.ReadFile(filepath.Join(r.root, "certs", domain.Name, "cert.pem"))
		require.NoError(t, err)
		roots := x509.NewCertPool()
		require.True(t, roots.AppendCertsFromPEM(cert))
		client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: domain.Name, MinVersion: tls.VersionTLS12},
		}}
		t.Cleanup(client.CloseIdleConnections)
		for _, tc := range []struct {
			path, password, referer string
			status                  int
		}{
			{"/admin/okay.txt", "", "", http.StatusUnauthorized},
			{"/admin/okay.txt", "wrong", "", http.StatusUnauthorized},
			{"/admin/okay.txt", "test-password", "", http.StatusOK},
			{"/admin/info.php", "", "", http.StatusUnauthorized},
			{"/admin/info.php", "test-password", "", http.StatusBadGateway},
			{"/admin/info.php/path", "test-password", "", http.StatusBadGateway},
			{"/admin/inner/info.php", "", "", http.StatusUnauthorized},
			{"/admin/inner/info.php", "test-password", "", http.StatusBadGateway},
			{"/secure.php", "", "", http.StatusUnauthorized},
			{"/secure.php", "test-password", "", http.StatusBadGateway},
			{"/admin/.env", "test-password", "", http.StatusForbidden},
			{"/admin/.hidden/info.php", "test-password", "", http.StatusForbidden},
			{"/.private", "test-password", "", http.StatusForbidden},
			{"/admin/image.jpg", "test-password", "https://foreign.example/", http.StatusForbidden},
			{"/admin/image.jpg", "", "https://site.example/", http.StatusUnauthorized},
			{"/admin/image.jpg", "test-password", "https://site.example/", http.StatusOK},
			{"/photo.jpg", "test-password", "https://foreign.example/", http.StatusForbidden},
			{"/photo.jpg", "", "https://site.example/", http.StatusUnauthorized},
			{"/photo.jpg", "test-password", "https://site.example/", http.StatusOK},
			{"/.well-known/acme-challenge/token", "", "", http.StatusOK},
		} {
			t.Run(fmt.Sprintf("%s/%s/%s", tc.path, tc.password, tc.referer), func(t *testing.T) {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+address+tc.path, nil)
				require.NoError(t, err)
				req.Host = domain.Name
				if tc.password != "" {
					req.SetBasicAuth("editor", tc.password)
				}
				req.Header.Set("Referer", tc.referer)
				resp, err := client.Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				require.NoError(t, err)
				// No PHP-FPM socket exists in this fixture. A 502 proves nginx
				// dispatched to FastCGI rather than returning PHP as a static file.
				assert.Equal(t, tc.status, resp.StatusCode, "%s", body)
				if tc.status == http.StatusUnauthorized {
					assert.Equal(t, []string{challenge}, resp.Header.Values("WWW-Authenticate"))
				}
				assert.NotContains(t, string(body), "private PHP source")
				assert.NotContains(t, string(body), "PRIVATE_ENV")
			})
		}
	})
}
