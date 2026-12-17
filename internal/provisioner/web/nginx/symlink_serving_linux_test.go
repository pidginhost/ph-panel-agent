package nginx

import (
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

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// TestSymlinkGuardWithLiveNginx tests the rendered policy at the file-serving
// boundary. It starts its own unprivileged nginx, with access to both tenant
// groups, so Unix permissions alone cannot hide a missing symlink guard.
func TestSymlinkGuardWithLiveNginx(t *testing.T) {
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	if nginxBin == "" {
		t.Skip("set PHPANEL_TEST_NGINX to an nginx binary to test serving as Linux root")
	}
	require.Zero(t, os.Geteuid(), "root is needed to prepare distinct tenant owners and drop worker privileges")

	const alice, bob, worker = 1001, 1002, 65534
	root := t.TempDir()
	// t.TempDir's test parent is private too; only this test's fixture tree
	// must be traversable by the unprivileged worker.
	require.NoError(t, os.Chmod(filepath.Dir(root), 0o755))
	require.NoError(t, os.Chmod(root, 0o755))
	mkdir := func(path string, owner int) {
		t.Helper()
		require.NoError(t, os.MkdirAll(path, 0o755))
		require.NoError(t, os.Chown(path, owner, owner))
		require.NoError(t, os.Chmod(path, 0o750))
	}
	write := func(path, body string, owner int) {
		t.Helper()
		require.NoError(t, os.WriteFile(path, []byte(body), 0o640))
		require.NoError(t, os.Chown(path, owner, owner))
	}
	link := func(target, path string) {
		t.Helper()
		require.NoError(t, os.Symlink(target, path))
		require.NoError(t, os.Lchown(path, alice, alice))
	}
	home := filepath.Join(root, "home", "alice")
	sites := filepath.Join(home, "sites")
	docroot := filepath.Join(sites, "public")
	foreign := filepath.Join(root, "home", "bob")
	for _, dir := range []string{home, sites, docroot, filepath.Join(home, "assets"), filepath.Join(docroot, ".well-known", "acme-challenge")} {
		mkdir(dir, alice)
	}
	mkdir(foreign, bob)
	write(filepath.Join(docroot, "regular.txt"), "alice content", alice)
	write(filepath.Join(home, "assets", "regular.txt"), "alice content", alice)
	write(filepath.Join(foreign, "private.txt"), "bob private content", bob)
	write(filepath.Join(root, "host.txt"), "host content", 0)
	// A host file readable by nginx must still be refused through a tenant's
	// link, just like a foreign tenant's group-readable file.
	require.NoError(t, os.Chmod(filepath.Join(root, "host.txt"), 0o644))
	link("regular.txt", filepath.Join(docroot, "own.txt"))
	link(filepath.Join(home, "assets"), filepath.Join(docroot, "own-dir"))
	link(filepath.Join(foreign, "private.txt"), filepath.Join(docroot, "foreign.txt"))
	link(foreign, filepath.Join(docroot, "foreign-dir"))
	link(filepath.Join(root, "host.txt"), filepath.Join(docroot, "host.txt"))
	link(filepath.Join(docroot, "regular.txt"), filepath.Join(docroot, ".well-known", "acme-challenge", "own"))
	link(filepath.Join(foreign, "private.txt"), filepath.Join(docroot, ".well-known", "acme-challenge", "foreign"))

	logDir := filepath.Join(root, "domlogs", "alice")
	mkdir(logDir, worker)
	// The master normally opens these files before dropping privileges.
	// This isolated nginx starts unprivileged, so give it its own log dir.
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: home, Runtime: provisioner.RuntimeInfo{Runtime: "static"}}
	vhost, err := renderVHostFull(tenant, provisioner.DomainInfo{Name: "guard.example", DocumentRoot: "sites/public"},
		VHostDirs{SocketDir: root, CertDir: root, ModsecDir: DefaultModsecDir, DomlogsDir: filepath.Dir(logDir)}, nil, nil, "")
	require.NoError(t, err)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	vhost = strings.ReplaceAll(vhost, "listen 80;", "listen "+address+";")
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
`, logDir, logDir, logDir, logDir, logDir, logDir, vhost)
	confPath := filepath.Join(root, "nginx.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o644))
	output, err := os.Create(filepath.Join(root, "nginx-output.log"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, output.Close()) })
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, nginxBin, "-e", "stderr", "-p", logDir+"/", "-c", confPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
		Uid: worker, Gid: worker, Groups: []uint32{alice, bob},
	}}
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
	}, 5*time.Second, 20*time.Millisecond, "nginx must start with the rendered vhost")

	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	t.Cleanup(client.CloseIdleConnections)
	request := func(t *testing.T, path string, status int, body string) {
		t.Helper()
		resp, err := client.Get("http://" + address + path)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		require.NoError(t, err)
		assert.Equal(t, status, resp.StatusCode, "%s: %s", path, data)
		if body != "" {
			assert.Equal(t, body, string(data))
		} else {
			assert.NotContains(t, string(data), "bob private content")
			assert.NotContains(t, string(data), "host content")
		}
	}
	for _, tc := range []struct {
		path   string
		status int
		body   string
	}{
		{"/regular.txt", http.StatusOK, "alice content"},
		{"/own.txt", http.StatusOK, "alice content"},
		{"/own-dir/regular.txt", http.StatusOK, "alice content"},
		{"/foreign.txt", http.StatusNotFound, ""},
		{"/foreign-dir/private.txt", http.StatusNotFound, ""},
		{"/host.txt", http.StatusNotFound, ""},
		{"/.well-known/acme-challenge/own", http.StatusOK, "alice content"},
		{"/.well-known/acme-challenge/foreign", http.StatusForbidden, ""},
	} {
		t.Run(tc.path, func(t *testing.T) { request(t, tc.path, tc.status, tc.body) })
	}
	for _, dir := range []string{docroot, sites} {
		// Swap after nginx starts; provisioning-time checks cannot protect
		// requests against a tenant replacing a docroot or its parent.
		t.Logf("swap %s for same-owner and foreign directory links", dir)
		require.NoError(t, os.Rename(dir, dir+".saved"))
		link(dir+".saved", dir)
		request(t, "/regular.txt", http.StatusOK, "alice content")
		require.NoError(t, os.Remove(dir))
		link(foreign, dir)
		if dir == sites {
			mkdir(filepath.Join(foreign, "public"), bob)
			write(filepath.Join(foreign, "public", "private.txt"), "bob private content", bob)
		}
		request(t, "/private.txt", http.StatusNotFound, "")
		require.NoError(t, os.Remove(dir))
		require.NoError(t, os.Rename(dir+".saved", dir))
	}
}
