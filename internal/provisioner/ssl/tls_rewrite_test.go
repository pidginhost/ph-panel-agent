package ssl_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/acme"
	"github.com/pidginhost/phpanel-server-agent/internal/acme/solver"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/ssl"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// tlsReconcile runs the web and SSL provisioners in orchestrator order for a
// tenant whose TLS domain has a protected directory and a custom error page,
// the two vhost parts that come from agent-written files rather than from
// the domain alone.
type tlsReconcile struct {
	web      *nginx.Provisioner
	tls      *ssl.Provisioner
	tenant   *provisioner.TenantInfo
	root     string
	nginxDir string
	confPath string
	reloads  *int
}

func newTLSReconcile(t *testing.T, viaACME bool) *tlsReconcile {
	t.Helper()
	root := t.TempDir()
	nginxDir := filepath.Join(root, "nginx", "sites-enabled")
	certDir := filepath.Join(root, "certs")
	domlogsDir := filepath.Join(root, "domlogs")
	homeDir := filepath.Join(root, "home", "alice")
	for _, dir := range []string{nginxDir, certDir, homeDir} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
	}

	reloads := 0
	exec := platform.NewMockExecutor()
	exec.Register("getent", platform.CmdResult{Stdout: fmt.Sprintf("alice:x:%d:", testTenantGID())}, nil)
	exec.Register("usermod", platform.CmdResult{}, nil)
	exec.Register("nginx", platform.CmdResult{}, nil)
	exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "reload" {
			reloads++
		}
		return platform.CmdResult{}, nil
	})
	plat := platform.NewDebianProvider("debian", "13", exec)

	const domain = "site.example"
	certPEM, keyPEM := testCertPEM(t, domain)
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: homeDir, UID: testTenantUID(), GID: testTenantGID(),
		Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{{
			Name:       domain,
			SSLEnabled: true,
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
				Path:  "/admin",
				Realm: "Members",
				Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "editor", PasswordHash: "$2y$10$abcdefghijklmnopqrstuv"}},
			}},
			ErrorPages: []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<h1>gone</h1>"}},
		}},
	}

	web := nginx.NewProvisioner(nginxDir, "/run/phpanel", certDir, plat).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(domlogsDir)
	tls := ssl.NewProvisioner(certDir, nginxDir, "/run/phpanel", plat).
		WithDomlogsDir(domlogsDir)
	if viaACME {
		store, err := state.Open(filepath.Join(t.TempDir(), "test.db"))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, store.Close()) })
		tls.SetACMEHelper(ssl.NewACMEHelper(ssl.ACMEHelperConfig{
			Issuer:      &acme.MockIssuer{CertPEM: certPEM, KeyPEM: keyPEM},
			BundleStore: acme.NewBundleStore(store),
			CertDir:     certDir,
			ConfigDir:   nginxDir,
			SocketDir:   "/run/phpanel",
			SolverFor: func(string, string, map[string]solver.Webroot) challenge.Provider {
				return nil
			},
			ClassifyDomain: func(provisioner.DomainInfo) (string, string) {
				return "http-01", ""
			},
		}))
	} else {
		tenant.Domains[0].CustomCert = certPEM
		tenant.Domains[0].CustomKey = keyPEM
	}
	return &tlsReconcile{
		web: web, tls: tls, tenant: tenant, root: root, nginxDir: nginxDir,
		confPath: filepath.Join(nginxDir, domain+".conf"), reloads: &reloads,
	}
}

// pass runs one reconcile and returns how many changes each provisioner
// reported.
func (r *tlsReconcile) pass(t *testing.T) (webChanged, tlsChanged int) {
	t.Helper()
	webResult, err := r.web.Provision(context.Background(), r.tenant)
	require.NoError(t, err)
	tlsResult, err := r.tls.Provision(context.Background(), r.tenant)
	require.NoError(t, err)
	return webResult.Changed, tlsResult.Changed
}

func (r *tlsReconcile) conf(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(r.confPath)
	require.NoError(t, err)
	return string(data)
}

type fileIdentity struct {
	mode  fs.FileMode
	size  int64
	mtime time.Time
	inode uint64
}

// snapshotTree records every entry below root, so a later snapshot differs
// if any file or directory was created, removed, replaced or rewritten.
func snapshotTree(t *testing.T, root string) map[string]fileIdentity {
	t.Helper()
	out := make(map[string]fileIdentity)
	require.NoError(t, filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		out[path] = fileIdentity{mode: info.Mode(), size: info.Size(), mtime: info.ModTime(), inode: uint64(st.Ino)}
		return nil
	}))
	return out
}

func forEachTLSPath(t *testing.T, run func(t *testing.T, viaACME bool)) {
	for _, viaACME := range []bool{false, true} {
		name := "custom certificate"
		if viaACME {
			name = "acme helper"
		}
		t.Run(name, func(t *testing.T) { run(t, viaACME) })
	}
}

// TestTLSRewriteKeepsProtectedDirectoriesAndErrorPages proves the SSL
// provisioner's TLS vhost rewrite (custom certificate and ACME) keeps the
// protected directory's auth_basic and the custom error_page the web
// provisioner rendered, in the HTTPS server block, and that the web
// provisioner then renders the same bytes.
func TestTLSRewriteKeepsProtectedDirectoriesAndErrorPages(t *testing.T) {
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		r := newTLSReconcile(t, viaACME)
		r.pass(t)

		conf := r.conf(t)
		tlsStart := strings.Index(conf, "listen 443 ssl;")
		require.GreaterOrEqual(t, tlsStart, 0, "vhost was not rewritten for TLS:\n%s", conf)
		httpsBlock := conf[tlsStart:]
		authDir := filepath.Join(r.nginxDir, ".auth", "alice") + string(filepath.Separator)
		errorDir := filepath.Join(r.nginxDir, ".errorpages", "alice") + string(filepath.Separator)
		for _, want := range []string{
			"location = /admin {",
			"location ^~ /admin/ {",
			`auth_basic "Members";`,
			"auth_basic_user_file " + authDir,
			"error_page 404 /__phpanel_errors/404.html;",
			"location ^~ /__phpanel_errors/ {",
			"alias " + errorDir,
			"fastcgi_intercept_errors on;",
		} {
			assert.Contains(t, httpsBlock, want)
		}

		_, err := r.web.Provision(context.Background(), r.tenant)
		require.NoError(t, err)
		assert.Equal(t, conf, r.conf(t), "web and SSL must render the TLS vhost identically")
	})
}

// TestTLSReconcileIsIdempotent proves that once a tenant's TLS vhost has
// converged, a full reconcile (web, then SSL) rewrites no vhost,
// certificate, htpasswd or error page file and does not reload nginx.
func TestTLSReconcileIsIdempotent(t *testing.T) {
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		r := newTLSReconcile(t, viaACME)
		r.pass(t)
		require.Positive(t, *r.reloads, "the first pass must activate the TLS vhost")
		require.Contains(t, r.conf(t), "listen 443 ssl;")
		before := snapshotTree(t, r.root)
		reloads := *r.reloads

		webChanged, tlsChanged := r.pass(t)

		assert.Zero(t, webChanged, "web must report no drift")
		assert.Zero(t, tlsChanged, "ssl must report no drift")
		assert.Equal(t, reloads, *r.reloads, "an unchanged reconcile must not reload nginx")
		assert.Equal(t, before, snapshotTree(t, r.root), "an unchanged reconcile must not write any file")
	})
}

// TestCustomCertificateRotationReloadsOnce proves the change-aware install
// still activates a new panel-supplied certificate: the files are replaced
// and nginx reloads once, while the unchanged vhost is left alone.
func TestCustomCertificateRotationReloadsOnce(t *testing.T) {
	r := newTLSReconcile(t, false)
	r.pass(t)
	vhostBefore := snapshotTree(t, r.confPath)
	reloads := *r.reloads

	certPEM, keyPEM := testCertPEM(t, "site.example")
	r.tenant.Domains[0].CustomCert = certPEM
	r.tenant.Domains[0].CustomKey = keyPEM
	webChanged, tlsChanged := r.pass(t)

	assert.Zero(t, webChanged)
	assert.Equal(t, 1, tlsChanged)
	assert.Equal(t, reloads+1, *r.reloads, "a new certificate must reload nginx exactly once")
	assert.Equal(t, vhostBefore, snapshotTree(t, r.confPath), "the vhost did not change")
	installed, err := os.ReadFile(filepath.Join(r.root, "certs", "site.example", "cert.pem"))
	require.NoError(t, err)
	assert.Equal(t, certPEM, installed)
	installedKey, err := os.ReadFile(filepath.Join(r.root, "certs", "site.example", "key.pem"))
	require.NoError(t, err)
	assert.Equal(t, keyPEM, installedKey)
}

func TestCustomCertificateRotationRetriesAfterPartialFailure(t *testing.T) {
	for _, failure := range []string{"vhost write", "vhost render", "bundle cleanup"} {
		t.Run(failure, func(t *testing.T) {
			r := newTLSReconcile(t, false)
			r.pass(t)
			reloads := *r.reloads
			certPEM, keyPEM := testCertPEM(t, "site.example")
			r.tenant.Domains[0].CustomCert = certPEM
			r.tenant.Domains[0].CustomKey = keyPEM

			var repair func()
			switch failure {
			case "vhost write":
				require.NoError(t, os.Rename(r.confPath, r.confPath+".saved"))
				require.NoError(t, os.Mkdir(r.confPath, 0o755))
				repair = func() {
					require.NoError(t, os.Remove(r.confPath))
					require.NoError(t, os.Rename(r.confPath+".saved", r.confPath))
				}
			case "vhost render":
				pages := r.tenant.Domains[0].ErrorPages
				r.tenant.Domains[0].ErrorPages = []provisioner.ErrorPageInfo{{StatusCode: 418, Content: "invalid"}}
				repair = func() { r.tenant.Domains[0].ErrorPages = pages }
			case "bundle cleanup":
				store, err := state.Open(filepath.Join(t.TempDir(), "closed.db"))
				require.NoError(t, err)
				r.tls.SetBundleStore(acme.NewBundleStore(store))
				require.NoError(t, store.Close())
				repair = func() { r.tls.SetBundleStore(nil) }
			}

			_, err := r.tls.Provision(context.Background(), r.tenant)
			require.Error(t, err, "the partial provision must surface its failure")
			assert.Equal(t, reloads, *r.reloads, "do not activate an incomplete pass")
			installed, err := os.ReadFile(filepath.Join(r.root, "certs", "site.example", "cert.pem"))
			require.NoError(t, err)
			require.Equal(t, certPEM, installed, "the certificate changed before the failure")
			repair()
			before := snapshotTree(t, r.root)

			r.pass(t)
			assert.Equal(t, reloads+1, *r.reloads, "retry must activate the certificate even when disk already matches")
			assert.Equal(t, before, snapshotTree(t, r.root), "recovery must not rewrite converged files")
			r.pass(t)
			assert.Equal(t, reloads+1, *r.reloads, "successful recovery must clear the pending reload")
		})
	}
}

// testTenantUID mirrors testTenantGID: the web pass resolves the tenant's
// account unless both IDs are set, and no "alice" account exists here.
func testTenantUID() int {
	if uid := os.Getuid(); uid != 0 {
		return uid
	}
	return 1001
}
