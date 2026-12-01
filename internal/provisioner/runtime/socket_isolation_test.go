package runtime_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

// shortTempDir returns a directory whose paths fit in sun_path. macOS caps
// unix socket paths at 104 bytes and t.TempDir lives far deeper.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "phpanel-rt-")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(dir)) })
	return dir
}

// expectedSocketDirOwner mirrors the ownership rule for the per-tenant socket
// directory: the tenant owns it when the agent runs as root. An unprivileged
// test run cannot give files away, so the directory stays the test user's.
func expectedSocketDirOwner(uid, gid int) (int, int) {
	if os.Geteuid() == 0 {
		return uid, gid
	}
	return os.Geteuid(), os.Getegid()
}

func sharedSocketDir(t *testing.T, dir string) string {
	t.Helper()
	socketDir := filepath.Join(dir, "sockets")
	require.NoError(t, os.MkdirAll(socketDir, 0o755))
	require.NoError(t, os.Chmod(socketDir, 0o755))
	return socketDir
}

// listeningLauncher binds a real unix listener at path on every start, the
// way a php-fpm master binds its pool socket.
type listeningLauncher struct {
	base *runtime.FakeLauncher
	path string
	// Leave a foreign listener at the expected name for rejection tests.
	keepAgentOwner bool

	mu        sync.Mutex
	listeners []net.Listener
}

func newListeningLauncher(t *testing.T, path string, sandboxed bool) *listeningLauncher {
	t.Helper()
	base := runtime.NewFakeLauncher()
	base.SetSandboxed(sandboxed)
	l := &listeningLauncher{base: base, path: path}
	t.Cleanup(l.close)
	return l
}

func (l *listeningLauncher) Start(ctx context.Context, req runtime.LaunchRequest) (runtime.Process, error) {
	ln, err := net.Listen("unix", l.path)
	if err != nil {
		return nil, err
	}
	if os.Geteuid() == 0 && req.Tenant != nil && !l.keepAgentOwner {
		if err := os.Chown(l.path, req.Tenant.UID, req.Tenant.GID); err != nil {
			return nil, errors.Join(err, ln.Close())
		}
	}
	l.mu.Lock()
	l.listeners = append(l.listeners, ln)
	l.mu.Unlock()
	return l.base.Start(ctx, req)
}

func (l *listeningLauncher) Sandboxed() bool { return l.base.Sandboxed() }

func (l *listeningLauncher) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ln := range l.listeners {
		_ = ln.Close()
	}
	l.listeners = nil
}

func nodeSocketDefs(healthCheck runtime.HealthCheckDef) map[string]*runtime.Definition {
	return map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{{
				ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
				SocketType: "unix", HealthCheck: healthCheck,
			}},
		},
	}
}

func nodeTenant(t *testing.T, dir string, uid, gid int) *provisioner.TenantInfo {
	t.Helper()
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: filepath.Join(dir, "home", "alice"), UID: uid, GID: gid,
		Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0o755))
	return tenant
}

func TestRuntimeProvisionJailMountsOnlyTenantSocketDir(t *testing.T) {
	dir := t.TempDir()
	socketDir := sharedSocketDir(t, dir)
	launcher := runtime.NewFakeLauncher()
	launcher.SetSandboxed(true)
	p := runtime.NewProvisioner(multiPHPDefs(), socketDir, filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := multiPHPTenant(t, dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tenantSocketDir := filepath.Join(socketDir, "alice")
	for _, jail := range []string{"nsjail.cfg", "nsjail-php-8.3.cfg"} {
		content, readErr := os.ReadFile(filepath.Join(dir, "runtime", "alice", jail))
		require.NoError(t, readErr)
		cfg := string(content)
		assert.Contains(t, cfg, `src: "`+tenantSocketDir+`"`, jail)
		assert.Contains(t, cfg, `dst: "`+tenantSocketDir+`"`, jail)
		assert.NotContains(t, cfg, `src: "`+socketDir+`"`,
			"%s: the shared socket dir must never be visible inside a tenant jail", jail)
	}
}

func TestRuntimeProvisionPreparesPrivateTenantSocketDir(t *testing.T) {
	dir := t.TempDir()
	socketDir := sharedSocketDir(t, dir)
	// A pre-isolation leftover: another tenant could create entries named
	// after any username in the old world-writable socket dir.
	elsewhere := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.Mkdir(elsewhere, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(elsewhere, "keep"), []byte("x"), 0o600))
	require.NoError(t, os.Symlink(elsewhere, filepath.Join(socketDir, "alice")))

	launcher := runtime.NewFakeLauncher()
	launcher.SetSandboxed(true)
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "none"}), socketDir,
		filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := nodeTenant(t, dir, 5001, 5001)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	info, err := os.Lstat(filepath.Join(socketDir, "alice"))
	require.NoError(t, err)
	require.True(t, info.IsDir(), "the planted symlink must be replaced by a real directory")
	assert.Equal(t, os.FileMode(0o750), info.Mode().Perm())
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	wantUID, wantGID := expectedSocketDirOwner(5001, 5001)
	assert.Equal(t, wantUID, int(stat.Uid))
	assert.Equal(t, wantGID, int(stat.Gid))

	target, err := os.Stat(elsewhere)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), target.Mode().Perm(), "the symlink target must not be chmodded")
	assert.FileExists(t, filepath.Join(elsewhere, "keep"))
}

func TestRuntimeProvisionRepairsTenantSocketDirInPlace(t *testing.T) {
	dir := t.TempDir()
	socketDir := sharedSocketDir(t, dir)
	tenantSocketDir := filepath.Join(socketDir, "alice")
	wantUID, wantGID := expectedSocketDirOwner(5001, 5001)
	require.NoError(t, os.Mkdir(tenantSocketDir, 0o700))
	require.NoError(t, os.Chown(tenantSocketDir, wantUID, wantGID))
	require.NoError(t, os.Chmod(tenantSocketDir, 0o777))
	sentinel := filepath.Join(tenantSocketDir, "sentinel")
	require.NoError(t, os.WriteFile(sentinel, nil, 0o600))

	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "none"}), socketDir,
		filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, runtime.NewFakeLauncher(), nil)
	_, err := p.Provision(context.Background(), nodeTenant(t, dir, 5001, 5001))
	require.NoError(t, err)

	info, err := os.Lstat(tenantSocketDir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o750), info.Mode().Perm(), "a tenant-widened mode must be reset every reconcile")
	assert.FileExists(t, sentinel, "the tenant's own directory is repaired in place, not recreated")
}

func TestRuntimeProvisionRefusesUnsafeSharedSocketDir(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, socketDir string) string
	}{
		{
			name: "world-writable sticky legacy mode",
			prepare: func(t *testing.T, socketDir string) string {
				require.NoError(t, os.Chmod(socketDir, 0o777|os.ModeSticky))
				return socketDir
			},
		},
		{
			name: "group-writable",
			prepare: func(t *testing.T, socketDir string) string {
				require.NoError(t, os.Chmod(socketDir, 0o775))
				return socketDir
			},
		},
		{
			name: "symlink",
			prepare: func(t *testing.T, socketDir string) string {
				link := socketDir + "-link"
				require.NoError(t, os.Symlink(socketDir, link))
				return link
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			socketDir := tt.prepare(t, sharedSocketDir(t, dir))
			launcher := runtime.NewFakeLauncher()
			p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "none"}), socketDir,
				filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)

			_, err := p.Provision(context.Background(), nodeTenant(t, dir, 5001, 5001))
			require.ErrorContains(t, err, "socket dir")
			assert.Equal(t, 0, launcher.Launches(), "a tenant must not launch while other users can plant its socket")
			assert.NoDirExists(t, filepath.Join(socketDir, "alice"))
		})
	}
}

func TestRuntimeProvisionHealthCheckRejectsSocketOwnedByAnotherUID(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	socketPath := filepath.Join(socketDir, "alice", "alice.sock")
	// The jailed runtime runs as the tenant, so a listener owned by any other
	// uid cannot be the tenant's pool. The test process owns the listener and
	// the tenant uid, above the tenant id floor, is deliberately different.
	tenantUID := 5001
	if os.Geteuid() == tenantUID {
		tenantUID++
	}
	launcher := newListeningLauncher(t, socketPath, true)
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "5s"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)

	_, err := p.Provision(context.Background(), nodeTenant(t, dir, tenantUID, tenantUID))
	require.ErrorContains(t, err, "owned by uid")
	require.NotNil(t, launcher.base.LastProcess())
	assert.True(t, launcher.base.LastProcess().Killed(), "an unverified pool must not stay supervised")
	assert.NoFileExists(t, socketPath, "the foreign listener's name must not survive the failed launch")
}

// Direct launches run as the tenant when the agent is root, and otherwise
// as the unprivileged developer. Both startup and reconciliation accept the
// socket that the actual launch account owns.
func TestRuntimeProvisionHealthCheckAcceptsDirectRuntimeSocket(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	socketPath := filepath.Join(socketDir, "alice", "alice.sock")
	launcher := newListeningLauncher(t, socketPath, false)
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "5s"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)

	tenant := nodeTenant(t, dir, 5001, 5001)
	t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })
	for range 2 {
		_, err := p.Provision(context.Background(), tenant)
		require.NoError(t, err)
	}
	assert.Equal(t, 1, launcher.base.Launches())
}

func TestRuntimeProvisionRejectsRootOwnedDirectSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create both tenant-owned and root-owned sockets")
	}
	for _, reconcile := range []bool{false, true} {
		t.Run(fmt.Sprintf("reconcile=%v", reconcile), func(t *testing.T) {
			dir := shortTempDir(t)
			socketDir := sharedSocketDir(t, dir)
			socketPath := filepath.Join(socketDir, "alice", "alice.sock")
			launcher := newListeningLauncher(t, socketPath, false)
			launcher.keepAgentOwner = !reconcile
			p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "1s"}),
				socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			tenant := nodeTenant(t, dir, 5001, 5001)
			t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })
			if reconcile {
				_, err := p.Provision(context.Background(), tenant)
				require.NoError(t, err)
				require.NoError(t, os.Chown(socketPath, 0, 0))
			}

			_, err := p.Provision(context.Background(), tenant)
			require.ErrorContains(t, err, "owned by uid 0")
			require.NotNil(t, launcher.base.LastProcess())
			assert.True(t, launcher.base.LastProcess().Killed())
			assert.NoFileExists(t, socketPath)
		})
	}
}

func TestRuntimeProvisionLinksLegacySocketNamesDuringMigration(t *testing.T) {
	dir := t.TempDir()
	socketDir := sharedSocketDir(t, dir)
	// Pre-isolation layout: every pool socket sat directly in the shared dir
	// and existing vhosts still point there until the web provisioner
	// rewrites them. 7.4 is no longer desired.
	for _, name := range []string{"alice.sock", "alice.php-8.3.sock", "alice.php-7.4.sock"} {
		require.NoError(t, os.WriteFile(filepath.Join(socketDir, name), []byte("old socket inode"), 0o600))
	}
	p := runtime.NewProvisioner(multiPHPDefs(), socketDir, filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, runtime.NewFakeLauncher(), nil)
	tenant := multiPHPTenant(t, dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	for range 2 {
		_, err := p.Provision(context.Background(), tenant)
		require.NoError(t, err)

		for name, want := range map[string]string{
			"alice.sock":         filepath.Join("alice", "alice.sock"),
			"alice.php-8.3.sock": filepath.Join("alice", "alice.php-8.3.sock"),
		} {
			info, err := os.Lstat(filepath.Join(socketDir, name))
			require.NoError(t, err, name)
			require.NotZero(t, info.Mode()&os.ModeSymlink, "%s must point at the moved socket until nginx is rewritten", name)
			target, err := os.Readlink(filepath.Join(socketDir, name))
			require.NoError(t, err)
			assert.Equal(t, want, target)
		}
		_, err = os.Lstat(filepath.Join(socketDir, "alice.php-7.4.sock"))
		assert.ErrorIs(t, err, os.ErrNotExist, "a legacy name no pool serves is stale")
	}
}

func TestRuntimeProvisionRestoresAbsentLegacySocketNames(t *testing.T) {
	for _, name := range []string{"alice.sock", "alice.php-8.3.sock"} {
		t.Run(name, func(t *testing.T) {
			dir := shortTempDir(t)
			socketDir := sharedSocketDir(t, dir)
			path := filepath.Join(socketDir, "alice", name)
			// Model the direct runtime's socket ownership, including the
			// tenant credential when this test runs as root.
			launcher := newListeningLauncher(t, path, false)
			defs := multiPHPDefs()
			for i := range defs["php"].Versions {
				defs["php"].Versions[i].HealthCheck = runtime.HealthCheckDef{Type: "socket_connect", Timeout: "1s"}
			}
			p := runtime.NewProvisioner(defs, socketDir, filepath.Join(dir, "runtime"),
				filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			domain := provisioner.DomainInfo{Name: "a.com"}
			if name != "alice.sock" {
				domain.PHPVersion = "8.3"
			}
			tenant := multiPHPTenant(t, dir, domain)
			t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })
			legacy := filepath.Join(socketDir, name)
			for range 2 {
				// /run may have been cleared by reboot, bootstrap may have
				// removed a planted entry, or an old runtime may unlink on exit.
				_, err := p.Provision(context.Background(), tenant)
				require.NoError(t, err)
				info, err := os.Lstat(legacy)
				require.NoError(t, err, "old nginx vhosts must work even when no legacy inode survived")
				require.NotZero(t, info.Mode()&os.ModeSymlink)
				assert.Equal(t, os.Geteuid(), int(info.Sys().(*syscall.Stat_t).Uid))
				conn, err := net.Dial("unix", legacy)
				require.NoError(t, err)
				require.NoError(t, conn.Close())
				require.NoError(t, os.Remove(legacy))
			}
			assert.Equal(t, 1, launcher.base.Launches(), "repairing the alias must not restart the healthy pool")
		})
	}
}

func TestRuntimeLifecycleClearsTenantAndLegacySockets(t *testing.T) {
	tests := []struct {
		name          string
		run           func(*runtime.Provisioner, *provisioner.TenantInfo) error
		wantDirExists bool
	}{
		{
			name: "suspend",
			run: func(p *runtime.Provisioner, tenant *provisioner.TenantInfo) error {
				_, err := p.Suspend(context.Background(), tenant)
				return err
			},
			wantDirExists: true,
		},
		{
			name: "deprovision",
			run: func(p *runtime.Provisioner, tenant *provisioner.TenantInfo) error {
				_, err := p.Deprovision(context.Background(), tenant)
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			socketDir := sharedSocketDir(t, dir)
			require.NoError(t, os.WriteFile(filepath.Join(socketDir, "alice.sock"), nil, 0o600))
			p := runtime.NewProvisioner(multiPHPDefs(), socketDir, filepath.Join(dir, "runtime"),
				filepath.Join(dir, "cgroup"), "", nil, runtime.NewFakeLauncher(), nil)
			tenant := multiPHPTenant(t, dir,
				provisioner.DomainInfo{Name: "a.com"},
				provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
			)
			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			tenantSockets := []string{
				filepath.Join(socketDir, "alice", "alice.sock"),
				filepath.Join(socketDir, "alice", "alice.php-8.3.sock"),
			}
			for _, socket := range tenantSockets {
				require.NoError(t, os.WriteFile(socket, []byte("socket inode"), 0o600))
			}

			require.NoError(t, tt.run(p, tenant))
			for _, socket := range tenantSockets {
				assert.NoFileExists(t, socket)
			}
			for _, name := range []string{"alice.sock", "alice.php-8.3.sock"} {
				_, statErr := os.Lstat(filepath.Join(socketDir, name))
				assert.ErrorIs(t, statErr, os.ErrNotExist, "remove the alias itself, not just its target: %s", name)
			}
			if tt.wantDirExists {
				assert.DirExists(t, filepath.Join(socketDir, "alice"))
			} else {
				assert.NoDirExists(t, filepath.Join(socketDir, "alice"))
			}
		})
	}
}

// TestPoolListenMatchesNginxBackend pins the contract between the runtime and
// web provisioners: nginx must proxy to exactly the socket each pool binds,
// for the default pool, an override pool, and single-process runtimes.
func TestPoolListenMatchesNginxBackend(t *testing.T) {
	const socketDir = "/run/phpanel"
	def, version := phpPoolDefVersion()
	php := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{
			{Name: "main.example"},
			{Name: "legacy.example", PHPVersion: "8.3"},
		},
	}
	for _, tt := range []struct {
		domain    provisioner.DomainInfo
		effective string
		want      string
	}{
		{domain: php.Domains[0], effective: "8.4", want: "/run/phpanel/alice/alice.sock"},
		{domain: php.Domains[1], effective: "8.3", want: "/run/phpanel/alice/alice.php-8.3.sock"},
	} {
		t.Run(tt.domain.Name, func(t *testing.T) {
			spec, err := runtime.RenderPHPPoolSpec(php, def, version, socketDir, "/etc/phpanel/runtime", tt.effective, 2)
			require.NoError(t, err)
			require.Len(t, spec.GeneratedFiles, 1)
			assert.Equal(t, tt.want, spec.SocketPath)
			assert.Contains(t, string(spec.GeneratedFiles[0].Content), "listen = "+tt.want+"\n")

			vhost, err := nginx.RenderVHost(php, tt.domain, socketDir, t.TempDir())
			require.NoError(t, err)
			assert.Contains(t, vhost, "fastcgi_pass unix:"+tt.want+";")
		})
	}

	t.Run("python", func(t *testing.T) {
		python := &provisioner.TenantInfo{
			Username: "bob",
			HomeDir:  "/home/bob",
			Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12", Entrypoint: "app:app"},
		}
		spec, err := runtime.RenderLaunchSpec(python, &runtime.Definition{Name: "python"}, &runtime.VersionDef{
			Binary:     "/usr/bin/python3.12",
			Args:       []string{"-m", "gunicorn", "--bind", "unix:{{.SocketPath}}", "{{.Entrypoint}}"},
			SocketType: "unix",
		}, socketDir, "/etc/phpanel/runtime")
		require.NoError(t, err)
		assert.Equal(t, "/run/phpanel/bob/bob.sock", spec.SocketPath)
		assert.Contains(t, spec.Args, "unix:/run/phpanel/bob/bob.sock")

		vhost, err := nginx.RenderVHost(python, provisioner.DomainInfo{Name: "app.example"}, socketDir, t.TempDir())
		require.NoError(t, err)
		assert.Contains(t, vhost, "proxy_pass http://unix:"+spec.SocketPath+";")
	})
}

func TestRenderLaunchSpecSocketPathMustNameTheAgentSocket(t *testing.T) {
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
	}
	tests := []struct {
		name       string
		socketPath string
		wantErr    string
	}{
		{name: "omitted", socketPath: ""},
		{name: "pre-isolation spelling", socketPath: "/run/phpanel/{{.Username}}.sock"},
		{name: "tenant socket dir placeholder", socketPath: "{{.SocketDir}}/{{.Username}}.sock"},
		{name: "shared dir other name", socketPath: "/run/phpanel/{{.Username}}-fpm.sock", wantErr: "socket_path"},
		{name: "another tenant", socketPath: "/run/phpanel/bob.sock", wantErr: "socket_path"},
		{name: "outside the socket dir", socketPath: "/tmp/{{.Username}}.sock", wantErr: "socket_path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			def, version := phpPoolDefVersion()
			version.SocketPath = tt.socketPath
			spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "/run/phpanel/alice/alice.sock", spec.SocketPath)
		})
	}
}

func TestRuntimeSocketCleanupDoesNotFollowDirectorySymlinks(t *testing.T) {
	for _, action := range []string{"suspend", "deprovision"} {
		for _, sharedLink := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/shared-link=%t", action, sharedLink), func(t *testing.T) {
				dir := t.TempDir()
				socketDir := sharedSocketDir(t, dir)
				target := filepath.Join(dir, "target")
				require.NoError(t, os.MkdirAll(filepath.Join(target, "alice"), 0o755))
				victim := filepath.Join(target, "alice", "alice.sock")
				require.NoError(t, os.WriteFile(victim, []byte("untouched"), 0o600))
				if sharedLink {
					require.NoError(t, os.Remove(socketDir))
					require.NoError(t, os.Symlink(target, socketDir))
				} else {
					require.NoError(t, os.Symlink(filepath.Join(target, "alice"), filepath.Join(socketDir, "alice")))
				}
				p := runtime.NewProvisioner(nil, socketDir, filepath.Join(dir, "runtime"),
					filepath.Join(dir, "cgroup"), "", nil, runtime.NewFakeLauncher(), nil)
				tenant := nodeTenant(t, dir, 5001, 5001)
				var err error
				if action == "suspend" {
					_, err = p.Suspend(context.Background(), tenant)
				} else {
					_, err = p.Deprovision(context.Background(), tenant)
				}
				if sharedLink {
					require.Error(t, err, "the shared socket root must be a real, agent-owned directory")
				} else {
					require.NoError(t, err, "a planted tenant directory link can be removed safely")
				}
				content, readErr := os.ReadFile(victim)
				require.NoError(t, readErr, "cleanup must not enter the link target")
				assert.Equal(t, "untouched", string(content))
			})
		}
	}
}

func TestRuntimeProvisionRemovesDirectoriesAtSocketNames(t *testing.T) {
	for _, action := range []string{"resume", "restart", "suspend", "deprovision"} {
		t.Run(action, func(t *testing.T) {
			dir := shortTempDir(t)
			socketDir := sharedSocketDir(t, dir)
			path := filepath.Join(socketDir, "alice", "alice.sock")
			launcher := newListeningLauncher(t, path, false)
			p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "1s"}),
				socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			tenant := nodeTenant(t, dir, 5001, 5001)
			t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })
			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			launcher.close()
			if action == "resume" {
				_, err = p.Suspend(context.Background(), tenant)
				require.NoError(t, err)
			}
			for _, name := range []string{"alice.sock", "alice.php-old.sock"} {
				planted := filepath.Join(socketDir, "alice", name)
				require.NoError(t, os.Mkdir(planted, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(planted, "keep-busy"), nil, 0o600))
			}
			switch action {
			case "suspend":
				_, err = p.Suspend(context.Background(), tenant)
			case "deprovision":
				_, err = p.Deprovision(context.Background(), tenant)
			default:
				tenant.Runtime.Entrypoint = "changed.js"
				_, err = p.Provision(context.Background(), tenant)
			}
			require.NoError(t, err, "reconcile must recover from non-socket entries in the tenant-writable directory")
			if action == "suspend" || action == "deprovision" {
				_, err := os.Lstat(path)
				require.ErrorIs(t, err, os.ErrNotExist)
			} else {
				conn, err := net.Dial("unix", path)
				require.NoError(t, err)
				require.NoError(t, conn.Close())
			}
		})
	}
}

func TestRuntimeProvisionRechecksUnchangedSocketOwner(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	path := filepath.Join(socketDir, "alice", "alice.sock")
	launcher := newListeningLauncher(t, path, false)
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "1s"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := nodeTenant(t, dir, 5001, 5001)
	t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	foreign := filepath.Join(dir, "foreign.sock")
	ln, err := net.Listen("unix", foreign)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ln.Close()) })
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink(foreign, path))
	_, err = p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "not a unix socket", "an unchanged supervisor does not prove socket identity")
	assert.True(t, launcher.base.LastProcess().Killed())
	_, err = os.Lstat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
	conn, err := net.Dial("unix", foreign)
	require.NoError(t, err, "rejecting a foreign listener must not remove its target")
	require.NoError(t, conn.Close())
}
