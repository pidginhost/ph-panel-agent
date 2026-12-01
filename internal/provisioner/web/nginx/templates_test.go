package nginx_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

// TestRenderVHostPHP covers the FastCGI branch. PHP-FPM speaks
// FastCGI on its unix socket, not HTTP, so the vhost must use
// fastcgi_pass with the standard fastcgi_params + SCRIPT_FILENAME
// wiring. Without this branch nginx forwards HTTP to a FastCGI
// socket and the response is garbage — confirmed during the
// first live smoke test.
func TestRenderVHostPHP(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Limits:   provisioner.ResourceLimits{MemoryMaxBytes: 512 * 1024 * 1024},
	}
	domain := provisioner.DomainInfo{
		Name:         "example.com",
		DocumentRoot: "/home/alice/public_html",
		Aliases:      []string{"www.example.com"},
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "server_name example.com www.example.com;")
	assert.Contains(t, output, "root /home/alice/public_html;")
	assert.Contains(t, output, "index index.php",
		"PHP vhost must declare index.php so / hits the framework's front controller")
	assert.Contains(t, output, "location ~ \\.php(?:$|/)",
		"PHP vhost must have a location block for .php requests (PATH_INFO-aware)")
	assert.Contains(t, output, "try_files $fastcgi_script_name =404;",
		"PHP location must check the script file exists, not the full PATH_INFO URI")
	assert.Contains(t, output, "fastcgi_pass unix:/run/phpanel/alice/alice.sock;",
		"PHP-FPM speaks FastCGI on its unix socket, not HTTP")
	assert.Contains(t, output, "fastcgi_param SCRIPT_FILENAME",
		"SCRIPT_FILENAME is required for php-fpm to know what file to execute")
	assert.Contains(t, output, "try_files $uri $uri/ /index.php?$args;",
		"fall through to index.php so WP/Laravel pretty permalinks work")
	assert.NotContains(t, output, "proxy_pass http://unix",
		"PHP must not use proxy_pass — that was the pre-runtime-aware bug")
}

func TestRenderVHostResolvesRelativeDocumentRoot(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
	}
	domain := provisioner.DomainInfo{
		Name:         "alias.example.com",
		DocumentRoot: "sites/main",
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "root /home/alice/sites/main;")
}

// TestRenderVHostPython covers the HTTP-proxy branch. gunicorn
// speaks HTTP on its unix socket so proxy_pass is correct here.
func TestRenderVHostPython(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12"},
	}
	domain := provisioner.DomainInfo{
		Name:         "py.example.com",
		DocumentRoot: "/home/alice/public_html",
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "proxy_pass http://unix:/run/phpanel/alice/alice.sock;",
		"gunicorn speaks HTTP, so proxy_pass is correct for python")
	assert.NotContains(t, output, "fastcgi_pass",
		"python must not use fastcgi_pass — gunicorn does not speak FastCGI")
}

// TestRenderVHostNode covers the same HTTP-proxy branch as python.
func TestRenderVHostNode(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "node", Version: "22"},
	}
	domain := provisioner.DomainInfo{
		Name:         "node.example.com",
		DocumentRoot: "/home/alice/public_html",
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "proxy_pass http://unix:/run/phpanel/alice/alice.sock;")
	assert.NotContains(t, output, "fastcgi_pass")
}

func TestRenderVHostStatic(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  "/home/bob",
		Runtime:  provisioner.RuntimeInfo{Runtime: "static"},
	}
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "server_name static.example.com;")
	assert.Contains(t, output, "root /home/bob/public_html;")
	assert.Contains(t, output, "try_files $uri $uri/ =404;")
	assert.NotContains(t, output, "proxy_pass")
	assert.NotContains(t, output, "fastcgi_pass")
}

func TestRenderVHostRedirects(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  "/home/bob",
		Runtime:  provisioner.RuntimeInfo{Runtime: "static"},
	}
	domain := provisioner.DomainInfo{
		Name:         "static.example.com",
		DocumentRoot: "/home/bob/public_html",
		Redirects: []provisioner.HTTPRedirectInfo{
			{
				SourcePath:   "/",
				TargetURL:    "https://www.example.net/",
				StatusCode:   301,
				PreservePath: true,
			},
			{
				SourcePath: "/old",
				TargetURL:  "https://www.example.net/new",
				StatusCode: 302,
			},
		},
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "location ^~ / {\n        return 301 https://www.example.net$request_uri;")
	assert.Equal(t, 1, strings.Count(output, "location ^~ / {")+strings.Count(output, "location / {"),
		"a whole-site redirect replaces the root location; a second one fails nginx -t as a duplicate:\n%s", output)
	assert.Contains(t, output, "location = /old {\n        return 302 https://www.example.net/new;")
	assert.Contains(t, output, "location ^~ /.well-known/acme-challenge/",
		"ACME challenges stay explicitly routed even when a whole-domain redirect exists")
}

func TestRenderVHostRejectsUnsafeRedirect(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  "/home/bob",
		Runtime:  provisioner.RuntimeInfo{Runtime: "static"},
	}
	domain := provisioner.DomainInfo{
		Name: "static.example.com",
		Redirects: []provisioner.HTTPRedirectInfo{{
			SourcePath: "/old",
			TargetURL:  "javascript:alert(1)",
			StatusCode: 301,
		}},
	}

	_, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target_url must use http or https")
}

// TestRenderVHostNoRuntime treats empty runtime the same as static.
// This is the legacy default for tenants the panel hasn't tagged
// with a runtime yet — they get a no-PHP static vhost rather than
// a broken proxy attempt.
func TestRenderVHostNoRuntime(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "bob",
		HomeDir:  "/home/bob",
	}
	domain := provisioner.DomainInfo{
		Name:         "bare.example.com",
		DocumentRoot: "/home/bob/public_html",
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.NotContains(t, output, "proxy_pass")
	assert.NotContains(t, output, "fastcgi_pass")
	assert.Contains(t, output, "try_files $uri $uri/ =404;")
}

func TestRenderVHostSSL(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
	}
	domain := provisioner.DomainInfo{
		Name:       "secure.example.com",
		SSLEnabled: true,
	}

	// Create cert files so TLSReady becomes true
	certDir := t.TempDir()
	domainDir := filepath.Join(certDir, "secure.example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), []byte("cert"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), []byte("key"), 0640))

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", certDir)
	require.NoError(t, err)

	assert.Contains(t, output, "listen 443 ssl")
	assert.Contains(t, output, "ssl_certificate")
	assert.Contains(t, output, "return 301 https://")
	assert.Equal(t, 2, strings.Count(output, "server {"))
}

// TestRenderVHostSSLUsesModernHTTP2Directive guards against the
// deprecated `listen ... http2` parameter, which nginx 1.25.1+
// (shipped on Ubuntu 26.04 as 1.28) warns about on every reload. The
// HTTP/2 protocol must be enabled with a standalone `http2 on;`.
func TestRenderVHostSSLUsesModernHTTP2Directive(t *testing.T) {
	nginx.SetLegacyHTTP2(t, false)
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	domain := provisioner.DomainInfo{Name: "secure.example.com", SSLEnabled: true}

	certDir := t.TempDir()
	domainDir := filepath.Join(certDir, "secure.example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), []byte("cert"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), []byte("key"), 0640))

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", certDir)
	require.NoError(t, err)

	assert.NotContains(t, output, "listen 443 ssl http2", "deprecated inline http2 parameter must not be emitted")
	assert.Contains(t, output, "http2 on;", "HTTP/2 must be enabled via the standalone directive")
}

// TestRenderVHostSSLUsesListenHTTP2OnOldNginx covers nginx before 1.25.1
// (Ubuntu 24.04 ships 1.24.0). It rejects the standalone `http2` directive
// as unknown, so `nginx -t` fails for every vhost on the host. HTTP/2 must
// be enabled with the listen parameter there.
func TestRenderVHostSSLUsesListenHTTP2OnOldNginx(t *testing.T) {
	nginx.SetLegacyHTTP2(t, true)
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	domain := provisioner.DomainInfo{Name: "secure.example.com", SSLEnabled: true}

	certDir := t.TempDir()
	domainDir := filepath.Join(certDir, "secure.example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), []byte("cert"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), []byte("key"), 0640))

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", certDir)
	require.NoError(t, err)

	assert.Contains(t, output, "server {\n    listen 443 ssl http2;\n    server_name secure.example.com;\n")
	assert.NotContains(t, output, "http2 on;", "nginx before 1.25.1 has no standalone http2 directive")
	assert.Equal(t, 1, strings.Count(output, "http2"))
	assert.Contains(t, output, "server {\n    listen 80;\n", "the HTTP redirect block is unchanged")
}

func TestRenderVHostSSLNoCert(t *testing.T) {
	// SSL enabled but no cert files — should render HTTP-only
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
	}
	domain := provisioner.DomainInfo{
		Name:       "pending.example.com",
		SSLEnabled: true,
	}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "listen 80;")
	assert.NotContains(t, output, "listen 443")
	assert.NotContains(t, output, "ssl_certificate")
	// ACME challenge still available
	assert.Contains(t, output, "acme-challenge")
}

// TestRenderVHostPHPSSL combines the PHP and SSL branches. With
// SSL ready, the HTTPS server block must still wire fastcgi_pass
// — otherwise an https:// request to a PHP site would 404 every
// dynamic route while http:// worked fine, the most confusing
// failure mode possible.
func TestRenderVHostPHPSSL(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
	}
	domain := provisioner.DomainInfo{
		Name:       "wp.example.com",
		SSLEnabled: true,
	}
	certDir := t.TempDir()
	domainDir := filepath.Join(certDir, "wp.example.com")
	require.NoError(t, os.MkdirAll(domainDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "cert.pem"), []byte("cert"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(domainDir, "key.pem"), []byte("key"), 0640))

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", certDir)
	require.NoError(t, err)

	assert.Contains(t, output, "listen 443 ssl")
	assert.Contains(t, output, "fastcgi_pass unix:/run/phpanel/alice/alice.sock;")
	assert.Equal(t, 1, strings.Count(output, "fastcgi_pass"),
		"the http→https redirect block must not include fastcgi_pass; only the TLS server block does")
}

// TestRenderVHostWritesLogsToDomlogs pins the production log layout: the
// default renderers point every access_log/error_log at the root-owned
// per-tenant domlogs dir, never at a path inside the tenant home.
func TestRenderVHostWritesLogsToDomlogs(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
	}
	domain := provisioner.DomainInfo{Name: "example.com", DocumentRoot: "/home/alice/public_html"}

	output, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.NoError(t, err)

	assert.Contains(t, output, "access_log /var/log/phpanel/domlogs/alice/example.com-access.log;")
	assert.Contains(t, output, "access_log /var/log/phpanel/domlogs/alice/bandwidth.log phpanel_usage;")
	assert.Contains(t, output, "error_log  /var/log/phpanel/domlogs/alice/example.com-error.log;")
	assert.NotContains(t, output, "/home/alice/logs")
}

func TestRenderVHostWithDirsUsesDomlogsDir(t *testing.T) {
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	domain := provisioner.DomainInfo{Name: "example.com"}

	output, err := nginx.RenderVHostWithDirs(tenant, domain, nginx.VHostDirs{
		ConfigDir:  t.TempDir(),
		SocketDir:  "/run/phpanel",
		CertDir:    t.TempDir(),
		ModsecDir:  nginx.DefaultModsecDir,
		DomlogsDir: "/srv/domlogs",
	})
	require.NoError(t, err)
	assert.Contains(t, output, "access_log /srv/domlogs/alice/example.com-access.log;")
	assert.Contains(t, output, "error_log  /srv/domlogs/alice/example.com-error.log;")
}

func TestRenderVHostRejectsInvalidLogUsername(t *testing.T) {
	tenant := &provisioner.TenantInfo{Username: "../root", HomeDir: "/home/alice"}
	domain := provisioner.DomainInfo{Name: "example.com"}

	_, err := nginx.RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
	require.Error(t, err, "a username that is not a single path element must never reach a root-opened log path")
}

// TestRenderVHostRejectsDomainThatEscapesLogDir proves a domain name can
// never steer a root-opened log path out of the tenant's domlogs dir.
func TestRenderVHostRejectsDomainThatEscapesLogDir(t *testing.T) {
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	for _, name := range []string{"../../../../etc/cron.d/x", "a/b.example", "nul\x00.example"} {
		t.Run(name, func(t *testing.T) {
			_, err := nginx.RenderVHost(tenant, provisioner.DomainInfo{Name: name}, "/run/phpanel", t.TempDir())
			require.Error(t, err)
		})
	}
}
