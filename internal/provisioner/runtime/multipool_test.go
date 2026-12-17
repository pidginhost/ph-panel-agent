package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type observingLauncher struct {
	base        *runtime.FakeLauncher
	beforeStart func(number int, processes []*runtime.FakeProcess)
}

func (l *observingLauncher) Start(ctx context.Context, req runtime.LaunchRequest) (runtime.Process, error) {
	number := l.base.Launches() + 1
	if l.beforeStart != nil {
		l.beforeStart(number, l.base.Processes())
	}
	return l.base.Start(ctx, req)
}

func (l *observingLauncher) Sandboxed() bool { return l.base.Sandboxed() }

type healthStartedEmitter struct {
	started chan struct{}
}

func (e *healthStartedEmitter) EmitRuntimeProgress(event runtime.ProgressEvent) {
	if event.Step != "health_check" || event.Status != "started" {
		return
	}
	select {
	case e.started <- struct{}{}:
	default:
	}
}

func (e *healthStartedEmitter) EmitRuntimeHealth(runtime.HealthEvent) bool { return true }

func multiPHPDefs() map[string]*runtime.Definition {
	version := func(id string) runtime.VersionDef {
		return runtime.VersionDef{
			ID:             id,
			Binary:         "/usr/sbin/php-fpm" + id,
			Args:           []string{"--nodaemonize", "--fpm-config", "{{.FpmConfigPath}}"},
			SocketType:     "unix",
			SocketPath:     "{{.SocketDir}}/{{.Username}}.sock",
			ConfigTemplate: "php-fpm-pool.conf.tmpl",
			Env:            map[string]string{"B_VAR": "b", "A_VAR": "a"},
			HealthCheck:    runtime.HealthCheckDef{Type: "none"},
		}
	}
	return map[string]*runtime.Definition{
		"php": {
			Name:     "php",
			Versions: []runtime.VersionDef{version("8.4"), version("8.3"), version("8.5")},
		},
	}
}

type multiPoolHarness struct {
	p         *runtime.Provisioner
	launcher  *runtime.FakeLauncher
	dir       string
	socketDir string
	store     *state.Store
}

func newMultiPoolHarness(t *testing.T) *multiPoolHarness {
	t.Helper()
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() }) //nolint:errcheck

	launcher := runtime.NewFakeLauncher()
	socketDir := filepath.Join(dir, "sockets")
	require.NoError(t, os.MkdirAll(socketDir, 0755))
	p := runtime.NewProvisioner(multiPHPDefs(), socketDir, filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, store)
	return &multiPoolHarness{p: p, launcher: launcher, dir: dir, socketDir: socketDir, store: store}
}

func multiPHPTenant(t *testing.T, dir string, domains ...provisioner.DomainInfo) *provisioner.TenantInfo {
	t.Helper()
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		UID:      5001,
		GID:      5001,
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Limits:   provisioner.ResourceLimits{MaxEntryProcs: 10},
		Domains:  domains,
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))
	return tenant
}

func TestPHPMultiPoolProvisionStartsPoolPerVersion(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com", DocumentRoot: "public_html/a"},
		provisioner.DomainInfo{Name: "b.com", DocumentRoot: "public_html/b", PHPVersion: "8.3"},
	)

	result, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, result.Changed)

	assert.Eventually(t, func() bool { return h.launcher.Launches() == 2 }, 2*time.Second, 10*time.Millisecond)

	confDir := filepath.Join(h.dir, "runtime", "alice")
	defaultConf, err := os.ReadFile(filepath.Join(confDir, "alice.conf"))
	require.NoError(t, err)
	overrideConf, err := os.ReadFile(filepath.Join(confDir, "php-8.3.conf"))
	require.NoError(t, err)

	assert.Contains(t, string(defaultConf), "[alice]")
	assert.Contains(t, string(defaultConf), "listen = "+filepath.Join(h.socketDir, "alice", "alice.sock"))
	assert.Contains(t, string(overrideConf), "[alice.php-8.3]")
	assert.Contains(t, string(overrideConf), "listen = "+filepath.Join(h.socketDir, "alice", "alice.php-8.3.sock"))

	// MaxEntryProcs 10 across 2 pools: 5 children each.
	assert.Contains(t, string(defaultConf), "pm.max_children = 5")
	assert.Contains(t, string(overrideConf), "pm.max_children = 5")

	// Per-pool docroot: each pool chdirs into a domain served by that pool.
	assert.Contains(t, string(defaultConf), filepath.Join(tenant.HomeDir, "public_html/a"))
	assert.Contains(t, string(overrideConf), filepath.Join(tenant.HomeDir, "public_html/b"))

	// Each pool launches its own version's binary.
	binaries := map[string]bool{}
	for _, req := range h.launcher.Requests() {
		for _, arg := range req.Command {
			if arg == "/usr/sbin/php-fpm8.4" || arg == "/usr/sbin/php-fpm8.3" {
				binaries[arg] = true
			}
		}
	}
	assert.Len(t, binaries, 2)
}

func TestPHPMultiPoolSkipsUnchangedOnReprovision(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 2 }, 2*time.Second, 10*time.Millisecond)

	result, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed, "unchanged pools must not restart")
	assert.Equal(t, 2, h.launcher.Launches(), "no new launches for unchanged pools")
}

func TestPHPMultiPoolRestartsOnSettingsChange(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir, provisioner.DomainInfo{Name: "a.com"})

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 1 }, 2*time.Second, 10*time.Millisecond)

	tenant.Runtime.Settings = map[string]string{"memory_limit": "256M"}
	result, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 2 }, 2*time.Second, 10*time.Millisecond)
}

func TestPHPMultiPoolDropsStalePoolOnDomainChange(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 2 }, 2*time.Second, 10*time.Millisecond)
	stale := h.launcher.LastProcess()

	tenant.Domains = tenant.Domains[:1]
	result, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	// The surviving pool restarts once: its entry-process budget grows
	// back from the 2-pool split to the full plan allowance.
	assert.Equal(t, 1, result.Changed)

	assert.NoFileExists(t, filepath.Join(h.dir, "runtime", "alice", "php-8.3.conf"))
	assert.True(t, stale.Killed(), "stale pool process must be stopped")
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 3 }, 2*time.Second, 10*time.Millisecond)
}

func TestPHPMultiPoolInvalidVersionKeepsSiblingPools(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "9.9"},
	)

	result, err := h.p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "9.9")
	require.NotNil(t, result)

	assert.FileExists(t, filepath.Join(h.dir, "runtime", "alice", "alice.conf"))
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 1 }, 2*time.Second, 10*time.Millisecond)
}

func TestPHPMultiPoolCatalogErrorPreservesRunningPool(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return h.launcher.Launches() == 2 }, 2*time.Second, 10*time.Millisecond)
	requests := h.launcher.Requests()
	processes := h.launcher.Processes()
	require.Len(t, requests, 2)
	require.Len(t, processes, 2)
	var overrideProcess *runtime.FakeProcess
	for i, req := range requests {
		if len(req.Command) > 0 && req.Command[0] == "/usr/sbin/php-fpm8.3" {
			overrideProcess = processes[i]
		}
	}
	require.NotNil(t, overrideProcess)
	overrideConfig := filepath.Join(h.dir, "runtime", "alice", "php-8.3.conf")
	require.FileExists(t, overrideConfig)

	defs := multiPHPDefs()
	defs["php"].Versions = defs["php"].Versions[:1]
	h.p.SetDefinitions(defs)

	_, err = h.p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "8.3")
	assert.False(t, overrideProcess.Killed(), "an unresolved desired pool must keep serving until desired state is valid")
	assert.FileExists(t, overrideConfig)
}

func TestPHPMultiPoolCatalogErrorDoesNotOverwriteConflictingPoolFiles(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Equal(t, 2, h.launcher.Launches())
	defaultConfig := filepath.Join(h.dir, "runtime", "alice", "alice.conf")
	before, err := os.ReadFile(defaultConfig)
	require.NoError(t, err)
	processes := h.launcher.Processes()
	require.Len(t, processes, 2)

	// The desired default role transfers from 8.4 to 8.3 while 8.4 is
	// unavailable in the catalog. The old 8.4 pool must keep its unsuffixed
	// artifacts untouched until the complete desired set can be resolved.
	defs := multiPHPDefs()
	defs["php"].Versions = defs["php"].Versions[1:]
	h.p.SetDefinitions(defs)
	tenant.Runtime.Version = "8.3"
	tenant.Domains[1].PHPVersion = "8.4"
	tenant.Runtime.Settings = map[string]string{"memory_limit": "128M"}

	_, err = h.p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "owned by pool 8.4")
	after, readErr := os.ReadFile(defaultConfig)
	require.NoError(t, readErr)
	assert.Equal(t, before, after, "a partial plan must not rewrite a preserved pool's config")
	assert.Equal(t, 2, h.launcher.Launches())
	for _, process := range processes {
		assert.False(t, process.Killed())
	}
}

func TestPHPMultiPoolRejectsBudgetSmallerThanPoolCount(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)
	tenant.Limits.MaxEntryProcs = 1

	_, err := h.p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "max entry processes")
	assert.Equal(t, 0, h.launcher.Launches())
}

func TestPHPMultiPoolUsesVersionSpecificNsjailProfiles(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	profilesDir := filepath.Join(dir, "profiles")
	require.NoError(t, os.MkdirAll(profilesDir, 0755))
	profiles := map[string]string{"8.4": "php84.cfg", "8.3": "php83.cfg"}
	for _, profile := range profiles {
		require.NoError(t, os.WriteFile(filepath.Join(profilesDir, profile), []byte("ALLOW {}"), 0644))
	}
	defs := multiPHPDefs()
	for i := range defs["php"].Versions {
		if profile, ok := profiles[defs["php"].Versions[i].ID]; ok {
			defs["php"].Versions[i].NsjailProfile = profile
		}
	}
	launcher := runtime.NewFakeLauncher()
	launcher.SetSandboxed(true)
	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), profilesDir, nil, launcher, store).WithRequireNsjail(true)
	tenant := multiPHPTenant(t, dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return launcher.Launches() == 2 }, 2*time.Second, 10*time.Millisecond)

	jailsByBinary := make(map[string]string)
	for _, req := range launcher.Requests() {
		require.GreaterOrEqual(t, len(req.Command), 2)
		jailsByBinary[req.Command[1]] = req.Command[0]
	}
	require.Len(t, jailsByBinary, 2)
	assert.NotEqual(t, jailsByBinary["/usr/sbin/php-fpm8.4"], jailsByBinary["/usr/sbin/php-fpm8.3"])
	for version, profile := range profiles {
		content, readErr := os.ReadFile(jailsByBinary["/usr/sbin/php-fpm"+version])
		require.NoError(t, readErr)
		assert.Contains(t, string(content), filepath.Join(profilesDir, profile))
	}
}

func TestPHPMultiPoolSurfacesStaleFileCleanupFailure(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir, provisioner.DomainInfo{Name: "a.com"})

	stale := filepath.Join(h.dir, "runtime", "alice", "php-7.4.conf")
	require.NoError(t, os.MkdirAll(stale, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(stale, "keep"), []byte("x"), 0644))

	_, err := h.p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "remove stale pool file")
	assert.Equal(t, 0, h.launcher.Launches(), "cleanup failure must not be reported as a converged launch")
}

func TestPHPMultiPoolDeprovisionStopsAllPools(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 2 }, 2*time.Second, 10*time.Millisecond)

	_, err = h.p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoDirExists(t, filepath.Join(h.dir, "runtime", "alice"))

	// All supervisors are gone: a fresh Provision starts both pools again.
	_, err = h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 4 }, 2*time.Second, 10*time.Millisecond)
}

func TestPHPMultiPoolLifecycleSweepsUntrackedSockets(t *testing.T) {
	tests := []struct {
		name string
		run  func(*runtime.Provisioner, *provisioner.TenantInfo) error
	}{
		{
			name: "deprovision",
			run: func(p *runtime.Provisioner, tenant *provisioner.TenantInfo) error {
				_, err := p.Deprovision(context.Background(), tenant)
				return err
			},
		},
		{
			name: "suspend",
			run: func(p *runtime.Provisioner, tenant *provisioner.TenantInfo) error {
				_, err := p.Suspend(context.Background(), tenant)
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newMultiPoolHarness(t)
			tenant := multiPHPTenant(t, h.dir,
				provisioner.DomainInfo{Name: "a.com"},
				provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
			)
			tenantSocketDir := ownedTenantSocketDir(t, h.socketDir, tenant)
			sockets := []string{
				filepath.Join(tenantSocketDir, "alice.sock"),
				filepath.Join(tenantSocketDir, "alice.php-8.3.sock"),
				filepath.Join(h.socketDir, "alice.sock"),
				filepath.Join(h.socketDir, "alice.php-8.3.sock"),
			}
			for _, socket := range sockets {
				require.NoError(t, os.WriteFile(socket, []byte("orphan socket inode"), 0644))
			}

			require.NoError(t, tt.run(h.p, tenant))
			for _, socket := range sockets {
				assert.NoFileExists(t, socket,
					"lifecycle cleanup must converge after an agent restart loses the supervisor registry")
			}
		})
	}
}

func TestPHPMultiPoolSuspendStopsAllPools(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 2 }, 2*time.Second, 10*time.Millisecond)
	sockets := []string{
		filepath.Join(h.socketDir, "alice", "alice.sock"),
		filepath.Join(h.socketDir, "alice", "alice.php-8.3.sock"),
	}
	for _, socket := range sockets {
		require.FileExists(t, socket, "the agent bound each pool's listener")
	}

	_, err = h.p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.True(t, h.launcher.LastProcess().Killed())
	assertListenersClosed(t, h.launcher.Requests())
	for _, socket := range sockets {
		assert.NoFileExists(t, socket, "suspend must unlink the killed pool's socket before resume")
	}

	// Resume relaunches both pools.
	_, err = h.p.Resume(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return h.launcher.Launches() == 4 }, 2*time.Second, 10*time.Millisecond)
}

func TestPHPMultiPoolSweepsUnmanagedDefaultAndOverrideArtifacts(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir, provisioner.DomainInfo{Name: "a.com", PHPVersion: "8.3"})

	confDir := filepath.Join(h.dir, "runtime", "alice")
	require.NoError(t, os.MkdirAll(confDir, 0755))
	tenantSocketDir := ownedTenantSocketDir(t, h.socketDir, tenant)
	stale := []string{
		filepath.Join(confDir, "alice.conf"),
		filepath.Join(confDir, "php-7.4.conf"),
		filepath.Join(confDir, "nsjail.cfg"),
		filepath.Join(confDir, "nsjail-php-7.4.cfg"),
		filepath.Join(tenantSocketDir, "alice.sock"),
		filepath.Join(tenantSocketDir, "alice.php-7.4.sock"),
		filepath.Join(h.socketDir, "alice.sock"),
		filepath.Join(h.socketDir, "alice.php-7.4.sock"),
	}
	for _, path := range stale {
		require.NoError(t, os.WriteFile(path, []byte("stale"), 0644))
	}

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	for _, path := range stale {
		assert.NoFileExists(t, path, "leftover artifact from a previous agent life must be swept")
	}
}

func TestPHPMultiPoolSweepsUnmanagedDesiredSocketBeforeLaunch(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir, provisioner.DomainInfo{Name: "a.com"})
	desiredSocket := filepath.Join(ownedTenantSocketDir(t, h.socketDir, tenant), "alice.sock")
	require.NoError(t, os.WriteFile(desiredSocket, []byte("orphan socket inode"), 0644))

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	info, err := os.Lstat(desiredSocket)
	require.NoError(t, err)
	assert.Equal(t, os.ModeSocket, info.Mode().Type(),
		"an unmanaged desired socket must be replaced by the new owner's listener")
}

func TestPHPMultiPoolRemovesSocketAfterHealthCheckFailure(t *testing.T) {
	dir := t.TempDir()
	socketDir := sharedSocketDir(t, dir)
	socketPath := filepath.Join(socketDir, "alice", "alice.sock")
	defs := multiPHPDefs()
	defs["php"].Versions[0].HealthCheck = runtime.HealthCheckDef{Type: "socket_connect", Timeout: "10ms"}
	launcher := runtime.NewFakeLauncher()
	p := runtime.NewProvisioner(defs, socketDir, filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := multiPHPTenant(t, dir, provisioner.DomainInfo{Name: "a.com"})

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "health check failed")
	assertListenersClosed(t, launcher.Requests())
	assert.NoFileExists(t, socketPath, "a failed launch must not leave an inode that blocks the retry")
}

func TestPHPMultiPoolHealthCheckHonorsContextCancellation(t *testing.T) {
	dir := t.TempDir()
	socketDir := filepath.Join(dir, "sockets")
	require.NoError(t, os.MkdirAll(socketDir, 0755))
	defs := multiPHPDefs()
	defs["php"].Versions[0].HealthCheck = runtime.HealthCheckDef{Type: "socket_connect", Timeout: "5s"}
	emitter := &healthStartedEmitter{started: make(chan struct{}, 1)}
	p := runtime.NewProvisioner(defs, socketDir, filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, runtime.NewFakeLauncher(), nil).WithEventEmitter(emitter)
	tenant := multiPHPTenant(t, dir, provisioner.DomainInfo{Name: "a.com"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := p.Provision(ctx, tenant)
		done <- err
	}()

	select {
	case <-emitter.started:
	case <-time.After(time.Second):
		t.Fatal("health check did not start")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("health check ignored request cancellation")
	}
}

func TestPHPMultiPoolRemovesSocketBeforeReplacingPool(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir, provisioner.DomainInfo{Name: "a.com"})

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	oldSocket := filepath.Join(h.socketDir, "alice", "alice.sock")
	old := socketSnapshot(t, oldSocket, h.launcher)

	tenant.Runtime.Settings = map[string]string{"memory_limit": "256M"}
	_, err = h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	old.assertReplaced(t, "replacement must not leave the killed process's socket behind")
	assert.Equal(t, 2, h.launcher.Launches())
}

func TestPHPMultiPoolStopsPathOwnersBeforeDefaultRoleSwap(t *testing.T) {
	dir := t.TempDir()
	base := runtime.NewFakeLauncher()
	var thirdLaunchSawIncumbentsStopped atomic.Bool
	launcher := &observingLauncher{
		base: base,
		beforeStart: func(number int, processes []*runtime.FakeProcess) {
			if number != 3 || len(processes) != 2 {
				return
			}
			thirdLaunchSawIncumbentsStopped.Store(processes[0].Killed() && processes[1].Killed())
		},
	}
	socketDir := filepath.Join(dir, "sockets")
	require.NoError(t, os.MkdirAll(socketDir, 0755))
	p := runtime.NewProvisioner(multiPHPDefs(), socketDir, filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := multiPHPTenant(t, dir,
		provisioner.DomainInfo{Name: "a.com"},
		provisioner.DomainInfo{Name: "b.com", PHPVersion: "8.3"},
	)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Equal(t, 2, base.Launches())

	// Both version keys remain desired, but their default/override file
	// and socket paths trade owners. Every incumbent must stop before the
	// first replacement starts, or that replacement races a live owner.
	tenant.Runtime.Version = "8.3"
	tenant.Domains[1].PHPVersion = "8.4"
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.True(t, thirdLaunchSawIncumbentsStopped.Load())
	assert.Equal(t, 4, base.Launches())
	assertListenersClosed(t, base.Requests()[:2])
}

func TestPHPMultiPoolRemovesStaleSocketTransferredToNewDefault(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir, provisioner.DomainInfo{Name: "a.com"})

	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	staleSocket := filepath.Join(h.socketDir, "alice", "alice.sock")
	old := socketSnapshot(t, staleSocket, h.launcher)

	// The unsuffixed socket transfers from the stale 8.4 pool to the new
	// 8.3 default pool. It must still be unlinked after its owner stops.
	tenant.Runtime.Version = "8.3"
	_, err = h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	old.assertReplaced(t, "the new default pool gets its own socket")
	assert.Equal(t, 2, h.launcher.Launches())
}

func TestRuntimeFamilySwitchSweepsUntrackedPHPArtifacts(t *testing.T) {
	dir := t.TempDir()
	defs := multiPHPDefs()
	defs["node"] = &runtime.Definition{
		Name: "node",
		Versions: []runtime.VersionDef{{
			ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
			SocketType: "unix", SocketPath: "{{.SocketDir}}/{{.Username}}.sock",
			HealthCheck: runtime.HealthCheckDef{Type: "none"},
		}},
	}
	socketDir := sharedSocketDir(t, dir)
	configDir := filepath.Join(dir, "runtime", "alice")
	require.NoError(t, os.MkdirAll(configDir, 0755))
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: filepath.Join(dir, "home", "alice"), UID: 5001, GID: 5001,
		Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))
	tenantSocketDir := ownedTenantSocketDir(t, socketDir, tenant)
	stale := []string{
		filepath.Join(configDir, "alice.conf"),
		filepath.Join(configDir, "php-8.3.conf"),
		filepath.Join(configDir, "nsjail-php-8.3.cfg"),
		filepath.Join(tenantSocketDir, "alice.php-8.3.sock"),
		filepath.Join(socketDir, "alice.php-8.3.sock"),
	}
	for _, path := range stale {
		require.NoError(t, os.WriteFile(path, []byte("stale"), 0644))
	}
	// The node runtime keeps the default name; its stale inode is replaced.
	defaultSocket := filepath.Join(tenantSocketDir, "alice.sock")
	require.NoError(t, os.WriteFile(defaultSocket, []byte("stale"), 0644))
	legacyDefault := filepath.Join(socketDir, "alice.sock")
	require.NoError(t, os.WriteFile(legacyDefault, []byte("stale"), 0644))

	launcher := runtime.NewFakeLauncher()
	p := runtime.NewProvisioner(defs, socketDir, filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, nil)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	for _, path := range stale {
		assert.NoFileExists(t, path, "a runtime-family switch must remove orphaned PHP pool artifacts")
	}
	info, err := os.Lstat(defaultSocket)
	require.NoError(t, err)
	assert.Equal(t, os.ModeSocket, info.Mode().Type(), "the stale default inode is replaced by the agent's listener")
	target, err := os.Readlink(legacyDefault)
	require.NoError(t, err, "the default name the node runtime still answers to must keep resolving")
	assert.Equal(t, filepath.Join("alice", "alice.sock"), target)
	assert.Equal(t, 1, launcher.Launches())

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
}

func TestNonPHPRuntimeSkipsUnchangedOnReprovision(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close() //nolint:errcheck

	launcher := runtime.NewFakeLauncher()
	defs := map[string]*runtime.Definition{
		"python": {
			Name: "python",
			Versions: []runtime.VersionDef{{
				ID: "3.12", Binary: "/usr/bin/python3.12",
				Args:        []string{"-m", "gunicorn", "{{.Entrypoint}}"},
				SocketType:  "unix",
				SocketPath:  "{{.SocketDir}}/{{.Username}}.sock",
				Env:         map[string]string{"PYTHONUNBUFFERED": "1", "APP_ENV": "prod"},
				HealthCheck: runtime.HealthCheckDef{Type: "none"},
			}},
		},
	}
	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, store)

	tenant := &provisioner.TenantInfo{
		ID:       "t2",
		Username: "bob",
		HomeDir:  filepath.Join(dir, "home", "bob"),
		UID:      5002,
		GID:      5002,
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12", Entrypoint: "app:app"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return launcher.Launches() == 1 }, 2*time.Second, 10*time.Millisecond)

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed)
	assert.Equal(t, 1, launcher.Launches(), "unchanged runtime must not restart on reconcile")
}

// ownedTenantSocketDir creates the tenant's private socket dir the way the
// provisioner leaves it, so a test can plant leftovers from an earlier agent
// life that the provisioner must sweep rather than replace wholesale.
func ownedTenantSocketDir(t *testing.T, socketDir string, tenant *provisioner.TenantInfo) string {
	t.Helper()
	dir := filepath.Join(socketDir, tenant.Username)
	require.NoError(t, os.Mkdir(dir, 0o750))
	uid, gid := expectedSocketDirOwner(tenant.UID, tenant.GID)
	require.NoError(t, os.Chown(dir, uid, gid))
	return dir
}

// poolSocket records a pool's socket and listener before a replacement.
type poolSocket struct {
	path     string
	info     os.FileInfo
	listener *os.File
}

func socketSnapshot(t *testing.T, path string, launcher *runtime.FakeLauncher) poolSocket {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	// Keep the old inode allocated until the identity comparison. Once the
	// last name and listener are gone Linux can immediately reuse its number.
	require.NoError(t, os.Link(path, path+".snapshot"))
	extra := launcher.LastRequest().ExtraFiles
	require.Len(t, extra, 1)
	return poolSocket{path: path, info: info, listener: extra[0]}
}

// assertReplaced checks that the stopped pool's listener is closed and the
// name now holds a different socket.
func (s poolSocket) assertReplaced(t *testing.T, msg string) {
	t.Helper()
	_, err := s.listener.Stat()
	assert.ErrorIs(t, err, os.ErrClosed, msg)
	info, err := os.Lstat(s.path)
	require.NoError(t, err)
	assert.Equal(t, os.ModeSocket, info.Mode().Type())
	assert.False(t, os.SameFile(s.info, info), msg)
}

func assertListenersClosed(t *testing.T, requests []runtime.LaunchRequest) {
	t.Helper()
	require.NotEmpty(t, requests)
	for _, req := range requests {
		require.Len(t, req.ExtraFiles, 1)
		_, err := req.ExtraFiles[0].Stat()
		assert.ErrorIs(t, err, os.ErrClosed)
	}
}
