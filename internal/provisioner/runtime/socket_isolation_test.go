package runtime_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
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
// directory: the agent owns it, with the tenant's group when the agent runs
// as root. An unprivileged test run cannot give files to another group, so
// the group stays the test user's.
func expectedSocketDirOwner(_, gid int) (int, int) {
	if os.Geteuid() == 0 {
		return 0, gid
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

// fcgiValuesResult is php-fpm's reply to a FastCGI management probe.
var fcgiValuesResult = []byte{1, 10, 0, 0, 0, 0, 0, 0}

var httpBadRequest = []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")

// servingLauncher stands in for a runtime that serves the listening socket
// it inherits: every launch answers readiness probes on ExtraFiles[0] until
// its process exits. With replaceSocket it also puts its own listener at
// path, the way a runtime that binds the name itself would.
type servingLauncher struct {
	base          *runtime.FakeLauncher
	path          string
	reply         []byte
	replaceSocket bool
	// silent processes never accept, like a pool whose workers are all busy.
	silent bool

	mu        sync.Mutex
	listeners []net.Listener
}

func newServingLauncher(t *testing.T, path string, sandboxed bool) *servingLauncher {
	t.Helper()
	base := runtime.NewFakeLauncher()
	base.SetSandboxed(sandboxed)
	l := &servingLauncher{base: base, path: path, reply: httpBadRequest}
	t.Cleanup(l.close)
	return l
}

func (l *servingLauncher) Start(ctx context.Context, req runtime.LaunchRequest) (runtime.Process, error) {
	if len(req.ExtraFiles) != 1 {
		return nil, fmt.Errorf("want one inherited listener, got %d", len(req.ExtraFiles))
	}
	ln, err := net.FileListener(req.ExtraFiles[0])
	if err != nil {
		return nil, err
	}
	served := []net.Listener{ln}
	if l.replaceSocket {
		if err := os.Remove(l.path); err != nil {
			return nil, errors.Join(err, ln.Close())
		}
		own, err := net.Listen("unix", l.path)
		if err != nil {
			return nil, errors.Join(err, ln.Close())
		}
		served = append(served, own)
	}
	proc, err := l.base.Start(ctx, req)
	if err != nil {
		for _, s := range served {
			_ = s.Close()
		}
		return nil, err
	}
	l.mu.Lock()
	l.listeners = append(l.listeners, served...)
	l.mu.Unlock()
	for _, s := range served {
		if !l.silent {
			go serve(s, l.reply)
		}
	}
	return &servingProcess{Process: proc, listeners: served}, nil
}

func serve(ln net.Listener, reply []byte) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		buf := make([]byte, 64)
		_, _ = conn.Read(buf)
		_, _ = conn.Write(reply)
		_ = conn.Close()
	}
}

// servingProcess stops serving once the fake runtime process exits.
type servingProcess struct {
	runtime.Process
	listeners []net.Listener
}

func (p *servingProcess) Wait() error {
	err := p.Process.Wait()
	for _, ln := range p.listeners {
		_ = ln.Close()
	}
	return err
}

func (l *servingLauncher) Sandboxed() bool { return l.base.Sandboxed() }

func (l *servingLauncher) close() {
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

func TestRuntimeProvisionJailMountsNoSocketDir(t *testing.T) {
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
		assert.Contains(t, cfg, "pass_fd: 3\n", jail)
		for _, mounted := range []string{socketDir, tenantSocketDir} {
			assert.NotContains(t, cfg, `src: "`+mounted, "%s: no socket dir is visible inside a tenant jail", jail)
			assert.NotContains(t, cfg, `dst: "`+mounted, "%s: no socket dir is visible inside a tenant jail", jail)
		}
	}
}

// Each pool's jail sees only its tenant's runtime config directory of the
// agent's /etc tree, and an account list with only that tenant.
func TestRuntimeProvisionJailSeesOnlyItsOwnEtc(t *testing.T) {
	dir := t.TempDir()
	socketDir := sharedSocketDir(t, dir)
	launcher := runtime.NewFakeLauncher()
	launcher.SetSandboxed(true)
	configBase := filepath.Join(dir, "runtime")
	p := runtime.NewProvisioner(multiPHPDefs(), socketDir, configBase,
		filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := multiPHPTenant(t, dir, provisioner.DomainInfo{Name: "a.com"})

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	content, err := os.ReadFile(filepath.Join(configBase, "alice", "nsjail.cfg"))
	require.NoError(t, err)
	cfg := string(content)
	own := filepath.Join(configBase, "alice")
	assert.Contains(t, cfg, `src: "`+own+`"`)
	assert.NotContains(t, cfg, `src: "`+configBase+`"`)
	assert.NotContains(t, cfg, `src: "/etc"`)
	assert.Contains(t, cfg, fmt.Sprintf(`src_content: "alice:x:%d:%d::%s:`, tenant.UID, tenant.GID, tenant.HomeDir))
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
	assert.Equal(t, os.FileMode(0o710), info.Mode().Perm())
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
	assert.Equal(t, os.FileMode(0o710), info.Mode().Perm(), "a widened mode must be reset every reconcile")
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

// Only the agent's own listener may sit at the name nginx proxies to. A
// different socket there, whether a runtime bound the name itself or the
// entry was replaced after a healthy launch, fails the pool both at launch and
// when an unchanged supervisor is reconciled.
func TestRuntimeProvisionRejectsAnotherListenerAtTheName(t *testing.T) {
	for _, reconcile := range []bool{false, true} {
		t.Run(fmt.Sprintf("reconcile=%v", reconcile), func(t *testing.T) {
			dir := shortTempDir(t)
			socketDir := sharedSocketDir(t, dir)
			socketPath := filepath.Join(socketDir, "alice", "alice.sock")
			launcher := newServingLauncher(t, socketPath, true)
			launcher.replaceSocket = !reconcile
			p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "5s"}),
				socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			tenant := nodeTenant(t, dir, 5001, 5001)
			t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })
			if reconcile {
				_, err := p.Provision(context.Background(), tenant)
				require.NoError(t, err)
				require.NoError(t, os.Remove(socketPath))
				foreign, err := net.Listen("unix", socketPath)
				require.NoError(t, err)
				t.Cleanup(func() { _ = foreign.Close() })
				go serve(foreign, httpBadRequest)
			}

			_, err := p.Provision(context.Background(), tenant)
			require.ErrorContains(t, err, "not the pool's listener")
			require.NotNil(t, launcher.base.LastProcess())
			assert.True(t, launcher.base.LastProcess().Killed(), "an unverified pool must not stay supervised")
			assert.NoFileExists(t, socketPath, "the foreign listener's name must not survive the failed launch")
		})
	}
}

// The agent hands the same kind of listener to a direct launch as to a jailed
// one; startup and reconciliation both accept it without a restart.
func TestRuntimeProvisionHealthCheckAcceptsDirectRuntimeSocket(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	socketPath := filepath.Join(socketDir, "alice", "alice.sock")
	launcher := newServingLauncher(t, socketPath, false)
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

// A runtime that never answers on the inherited socket fails the health
// check, even though the agent's listener accepts the connection itself.
func TestRuntimeProvisionHealthCheckNeedsTheRuntimeToAnswer(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	socketPath := filepath.Join(socketDir, "alice", "alice.sock")
	launcher := runtime.NewFakeLauncher()
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "socket_connect", Timeout: "300ms"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)

	_, err := p.Provision(context.Background(), nodeTenant(t, dir, 5001, 5001))
	require.ErrorContains(t, err, "health check failed")
	assert.True(t, launcher.LastProcess().Killed())
	assert.NoFileExists(t, socketPath)
}

// A supervisor restart reuses the pool's listener, so clients queue in its
// backlog instead of finding no socket; replacing or stopping the pool
// releases it.
func TestRuntimeRestartReusesTheListener(t *testing.T) {
	dir := shortTempDir(t)
	socketDir := sharedSocketDir(t, dir)
	socketPath := filepath.Join(socketDir, "alice", "alice.sock")
	launcher := runtime.NewFakeLauncher()
	p := runtime.NewProvisioner(nodeSocketDefs(runtime.HealthCheckDef{Type: "none"}),
		socketDir, filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := nodeTenant(t, dir, 5001, 5001)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	first := launcher.LastRequest().ExtraFiles
	require.Len(t, first, 1)
	before, err := os.Lstat(socketPath)
	require.NoError(t, err)

	launcher.LastProcess().SimulateExit(errors.New("crashed"))
	require.Eventually(t, func() bool { return launcher.Launches() == 2 }, 5*time.Second, 10*time.Millisecond)
	assert.Same(t, first[0], launcher.LastRequest().ExtraFiles[0], "a crash restart reuses the same listener")
	after, err := os.Lstat(socketPath)
	require.NoError(t, err)
	assert.True(t, os.SameFile(before, after), "the socket nginx uses is never recreated by a restart")

	tenant.Runtime.Entrypoint = "changed.js"
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Equal(t, 3, launcher.Launches())
	_, err = first[0].Stat()
	assert.ErrorIs(t, err, os.ErrClosed, "replacing the pool closes its listener")
	replaced := launcher.LastRequest().ExtraFiles[0]

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	_, err = replaced.Stat()
	assert.ErrorIs(t, err, os.ErrClosed, "teardown closes the listener")
	assert.NoFileExists(t, socketPath)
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
			launcher := newServingLauncher(t, path, false)
			launcher.reply = fcgiValuesResult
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
				require.FileExists(t, socket, "the agent bound each pool's listener")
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
			Args:       []string{"-m", "gunicorn", "--bind", "fd://{{.ListenFD}}", "{{.Entrypoint}}"},
			SocketType: "unix",
		}, socketDir, "/etc/phpanel/runtime")
		require.NoError(t, err)
		assert.Equal(t, "/run/phpanel/bob/bob.sock", spec.SocketPath, "the agent binds the socket nginx proxies to")
		assert.Contains(t, spec.Args, "fd://3")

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
			launcher := newServingLauncher(t, path, false)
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
				// An earlier agent may have left anything at a socket name.
				require.NoError(t, os.RemoveAll(planted))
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
	launcher := newServingLauncher(t, path, false)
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

// TestTenantCannotRedirectItsBackendSocket pins the closed runtime socket gap
// recorded in docs/STATUS.md. nginx reaches a tenant runtime through a name in
// <socket_dir>/<username>, and a unix connect follows a symlink at that name.
// The agent now owns that directory and the socket at the name, and hands the
// runtime the listening descriptor, so the tenant can neither remove the name
// nor plant a link there, and the name nginx uses always reaches the
// descriptor the runtime serves.
func TestTenantCannotRedirectItsBackendSocket(t *testing.T) {
	for _, tc := range []struct {
		name       string
		longTmpDir bool
	}{
		{name: "default_tmpdir"},
		{name: "long_tmpdir", longTmpDir: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.longTmpDir {
				tmpDir := filepath.Join(t.TempDir(), strings.Repeat("x", 120))
				require.NoError(t, os.Mkdir(tmpDir, 0o700))
				t.Setenv("TMPDIR", tmpDir)
			}
			checkBackendSocketIsAgentOwned(t)
		})
	}
}

// redirectFixture is a provisioned PHP tenant whose backend socket the tests
// try to redirect.
type redirectFixture struct {
	socketDir string
	backend   string
	tenant    *provisioner.TenantInfo
	launcher  *runtime.FakeLauncher
	jail      string
}

func provisionRedirectFixture(t *testing.T) redirectFixture {
	t.Helper()
	// TMPDIR can exceed the unix socket path limit (including on macOS).
	// Keep the socket fixture short regardless of the test's temporary root.
	base, err := os.MkdirTemp("/tmp", "gap")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.RemoveAll(base)) })
	require.NoError(t, os.Chmod(base, 0o755))
	socketDir := filepath.Join(base, "run")
	require.NoError(t, os.Mkdir(socketDir, 0o755))
	require.NoError(t, os.Chmod(socketDir, 0o755))

	dir := t.TempDir()
	launcher := runtime.NewFakeLauncher()
	launcher.SetSandboxed(true)
	p := runtime.NewProvisioner(multiPHPDefs(), socketDir, filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := multiPHPTenant(t, dir, provisioner.DomainInfo{Name: "a.com"})
	if os.Geteuid() == tenant.UID {
		tenant.UID++
		tenant.GID++
	}
	t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	backend, err := provisioner.TenantSocketPath(socketDir, tenant, "")
	require.NoError(t, err)
	return redirectFixture{
		socketDir: socketDir,
		backend:   backend,
		tenant:    tenant,
		launcher:  launcher,
		jail:      filepath.Join(dir, "runtime", "alice", "nsjail.cfg"),
	}
}

func checkBackendSocketIsAgentOwned(t *testing.T) {
	t.Helper()
	fx := provisionRedirectFixture(t)

	vhost, err := nginx.RenderVHost(fx.tenant, fx.tenant.Domains[0], fx.socketDir, t.TempDir())
	require.NoError(t, err)
	require.Contains(t, vhost, "fastcgi_pass unix:"+fx.backend+";",
		"nginx is pointed at the name inside the tenant's socket directory")

	wantGID := fx.tenant.GID
	if os.Geteuid() != 0 {
		wantGID = os.Getegid()
	}
	dirInfo, err := os.Lstat(filepath.Dir(fx.backend))
	require.NoError(t, err)
	require.True(t, dirInfo.IsDir())
	dirStat := dirInfo.Sys().(*syscall.Stat_t)
	assert.Equal(t, os.Geteuid(), int(dirStat.Uid), "the agent, not the tenant, owns the socket directory")
	assert.NotEqual(t, fx.tenant.UID, int(dirStat.Uid))
	assert.Equal(t, wantGID, int(dirStat.Gid))
	assert.Equal(t, os.FileMode(0o710), dirInfo.Mode().Perm(), "group may traverse but never list or write")

	sockInfo, err := os.Lstat(fx.backend)
	require.NoError(t, err)
	require.Equal(t, os.ModeSocket, sockInfo.Mode().Type(), "the backend name is a real socket, not a link")
	assert.Equal(t, os.Geteuid(), int(sockInfo.Sys().(*syscall.Stat_t).Uid))
	assert.Equal(t, os.FileMode(0o660), sockInfo.Mode().Perm())

	req := fx.launcher.LastRequest()
	require.Len(t, req.ExtraFiles, 1, "the runtime gets the agent's listener as fd 3")
	listener := req.ExtraFiles[0]
	raw, err := listener.SyscallConn()
	require.NoError(t, err)
	var flags int
	var flagsErr error
	require.NoError(t, raw.Control(func(fd uintptr) { flags, flagsErr = unix.FcntlInt(fd, unix.F_GETFL, 0) }))
	require.NoError(t, flagsErr)
	assert.Zero(t, flags&unix.O_NONBLOCK, "php-fpm workers treat EAGAIN from accept as fatal")

	conn, err := net.Dial("unix", fx.backend)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.Write([]byte("x"))
	require.NoError(t, err)
	var accepted int
	var acceptErr error
	require.NoError(t, raw.Control(func(fd uintptr) { accepted, _, acceptErr = unix.Accept(int(fd)) }))
	require.NoError(t, acceptErr, "a connect to nginx's backend name reaches the descriptor the runtime serves")
	buf := make([]byte, 1)
	n, err := unix.Read(accepted, buf)
	require.NoError(t, unix.Close(accepted))
	require.NoError(t, err)
	assert.Equal(t, "x", string(buf[:n]))

	jail, err := os.ReadFile(fx.jail)
	require.NoError(t, err)
	assert.Contains(t, string(jail), "pass_fd: 3")
	assert.NotContains(t, string(jail), `src: "`+fx.socketDir, "no socket directory is mounted into the jail")
	assert.NotContains(t, string(jail), `dst: "`+fx.socketDir, "no socket directory is mounted into the jail")
	assert.Contains(t, string(jail), `envar: "FPM_SOCKETS=`+fx.backend+`=3"`)
}
