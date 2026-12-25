package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

type stubPlatform struct {
	installErr        error
	installedPackages []string
	uid               int
	gid               int
	id                string
	name              string
}

func (s *stubPlatform) ID() string {
	if s.id != "" {
		return s.id
	}
	return "debian"
}
func (s *stubPlatform) String() string {
	if s.name != "" {
		return s.name
	}
	return s.ID() + "-test"
}

func (s *stubPlatform) InstallPackages(_ context.Context, packages ...string) error {
	s.installedPackages = append(s.installedPackages, packages...)
	return s.installErr
}
func (s *stubPlatform) InstallPackageVersion(_ context.Context, _, _ string) error { return nil }
func (s *stubPlatform) RemovePackages(_ context.Context, _ ...string) error        { return nil }
func (s *stubPlatform) ServiceStart(_ context.Context, _ string) error             { return nil }
func (s *stubPlatform) ServiceStop(_ context.Context, _ string) error              { return nil }
func (s *stubPlatform) ServiceReload(_ context.Context, _ string) error            { return nil }
func (s *stubPlatform) ServiceEnable(_ context.Context, _ string) error            { return nil }
func (s *stubPlatform) ConfigPath(service string) string                           { return service }
func (s *stubPlatform) LoadMACProfile(_ context.Context, _ []byte) error           { return nil }
func (s *stubPlatform) ValidateServiceConfig(_ context.Context, _ string) error    { return nil }
func (s *stubPlatform) CreateUser(_ context.Context, _, _ string, _, _ int) error {
	return nil
}
func (s *stubPlatform) DeleteUser(_ context.Context, _ string) error           { return nil }
func (s *stubPlatform) LockUser(_ context.Context, _ string) error             { return nil }
func (s *stubPlatform) UnlockUser(_ context.Context, _ string) error           { return nil }
func (s *stubPlatform) UserExists(_ context.Context, _ string) bool            { return true }
func (s *stubPlatform) AddNftablesRule(_ context.Context, _ int) (bool, error) { return false, nil }
func (s *stubPlatform) RemoveNftablesRule(_ context.Context, _ int) error      { return nil }
func (s *stubPlatform) AddUserToGroup(_ context.Context, _, _ string) error {
	return nil
}
func (s *stubPlatform) WebServerUser() string { return "www-data" }
func (s *stubPlatform) LookupUserIDs(_ context.Context, username string) (int, int, error) {
	if username == "" {
		return 0, 0, fmt.Errorf("missing username")
	}
	uid, gid := s.uid, s.gid
	if uid == 0 {
		uid = 5001
	}
	if gid == 0 {
		gid = uid
	}
	return uid, gid, nil
}

type captureRuntimeEmitter struct {
	events []runtime.ProgressEvent
}

type stopErrorProcess struct {
	waitCh chan error
}

func newStopErrorProcess() *stopErrorProcess {
	return &stopErrorProcess{waitCh: make(chan error, 1)}
}

func (p *stopErrorProcess) PID() int    { return 4321 }
func (p *stopErrorProcess) Wait() error { return <-p.waitCh }
func (p *stopErrorProcess) Kill() error { return fmt.Errorf("kill denied") }
func (p *stopErrorProcess) release() {
	select {
	case p.waitCh <- nil:
	default:
	}
}

type stopErrorLauncher struct {
	mu     sync.Mutex
	starts int
	proc   *stopErrorProcess
}

func (l *stopErrorLauncher) Sandboxed() bool { return false }
func (l *stopErrorLauncher) Start(_ context.Context, _ runtime.LaunchRequest) (runtime.Process, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.starts++
	l.proc = newStopErrorProcess()
	return l.proc, nil
}
func (l *stopErrorLauncher) Starts() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.starts
}
func (l *stopErrorLauncher) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.proc != nil {
		l.proc.release()
	}
}

func (c *captureRuntimeEmitter) EmitRuntimeProgress(event runtime.ProgressEvent) {
	c.events = append(c.events, event)
}

func (c *captureRuntimeEmitter) EmitRuntimeHealth(runtime.HealthEvent) bool { return true }

func TestRuntimeProvisionerName(t *testing.T) {
	p := runtime.NewProvisioner(nil, "", "", "", "", nil, nil, nil)
	assert.Equal(t, "runtime", p.Name())
}

func TestRuntimeProvisionStaticIsNoop(t *testing.T) {
	p := runtime.NewProvisioner(nil, "", "", "", "", nil, nil, nil)
	tenant := &provisioner.TenantInfo{
		Runtime: provisioner.RuntimeInfo{Runtime: "static"},
	}
	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed)
}

func TestRuntimeProvisionEmptyRuntimeIsNoop(t *testing.T) {
	p := runtime.NewProvisioner(nil, "", "", "", "", nil, nil, nil)
	tenant := &provisioner.TenantInfo{}
	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 0, result.Changed)
}

func TestRuntimeProvisionUnknownRuntimeFails(t *testing.T) {
	p := runtime.NewProvisioner(map[string]*runtime.Definition{}, "", "", "", "", nil, nil, nil)
	tenant := &provisioner.TenantInfo{
		Runtime: provisioner.RuntimeInfo{Runtime: "ruby", Version: "3.2"},
	}
	_, err := p.Provision(context.Background(), tenant)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unknown runtime")
}

func TestRuntimeProvisionRejectsUnsafeUsernameBeforeFilesystemWrites(t *testing.T) {
	dir := t.TempDir()
	launcher := runtime.NewFakeLauncher()
	p := runtime.NewProvisioner(map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{{
				ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
				SocketType: "unix", SocketPath: "{{.SocketDir}}/{{.Username}}.sock",
				HealthCheck: runtime.HealthCheckDef{Type: "none"},
			}},
		},
	}, filepath.Join(dir, "sockets"), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "../escape", HomeDir: filepath.Join(dir, "home", "escape"), UID: 5001, GID: 5001,
		Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "invalid username")
	assert.Equal(t, 0, launcher.Launches())
	assert.NoDirExists(t, filepath.Join(dir, "escape"))
}

func TestRuntimeProvisionRejectsVersionUnsupportedOnDistro(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	defs := map[string]*runtime.Definition{
		"python": {
			Name: "python",
			Versions: []runtime.VersionDef{
				{
					ID:       "3.14",
					Binary:   "/usr/bin/python3.14",
					Packages: map[string][]string{"ubuntu-26.04": {"python3.14"}},
				},
			},
		},
	}
	plat := &stubPlatform{id: "debian", name: "debian-13"}
	p := runtime.NewProvisioner(defs, sharedSocketDir(t, t.TempDir()), "", "", "", plat, launcher, nil)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.14", Entrypoint: "app:app"},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "python version 3.14 is not supported on debian-13")
	assert.Equal(t, 0, launcher.Launches())
}

func TestRuntimeProvisionEmitsProgressEvents(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	launcher := runtime.NewFakeLauncher()
	defs := map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{
				{
					ID:          "22",
					Binary:      "/usr/bin/node",
					Args:        []string{"{{.Entrypoint}}"},
					SocketType:  "unix",
					SocketPath:  "{{.SocketDir}}/{{.Username}}.sock",
					HealthCheck: runtime.HealthCheckDef{Type: "none"},
				},
			},
		},
	}
	emitter := &captureRuntimeEmitter{}
	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, store).
		WithEventEmitter(emitter)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		UID:      5001,
		GID:      5001,
		Runtime:  provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	require.NotEmpty(t, emitter.events)
	assert.Equal(t, "t1", emitter.events[0].TenantID)
	assert.Equal(t, "provision", emitter.events[0].Operation)
	assert.Equal(t, "started", emitter.events[0].Status)
	assert.Equal(t, "node", emitter.events[0].Runtime)
	assert.Equal(t, "22", emitter.events[0].Version)

	last := emitter.events[len(emitter.events)-1]
	assert.Equal(t, "completed", last.Status)
	assert.Empty(t, last.Error)
	assert.Equal(t, &runtime.RuntimeOutput{HomeDir: tenant.HomeDir, Owner: tenantcmd.Credential{UID: 5001, GID: 5001}},
		launcher.LastRequest().Output, "the app's output must stay out of the agent's journal")
}

func TestRuntimeProvisionStartsLauncher(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	launcher := runtime.NewFakeLauncher()
	if !runtime.IsDarwin() {
		// On Linux the production wiring uses NsjailLauncher.Sandboxed()
		// = true. Mirror that here so the test exercises the same wrap
		// path operators see in prod.
		launcher.SetSandboxed(true)
	}

	defs := map[string]*runtime.Definition{
		"python": {
			Name: "python",
			Versions: []runtime.VersionDef{
				{
					ID: "3.12", Binary: "/usr/bin/python3.12",
					Args:        []string{"-m", "gunicorn", "{{.Entrypoint}}"},
					SocketType:  "unix",
					SocketPath:  "{{.SocketDir}}/{{.Username}}.sock",
					HealthCheck: runtime.HealthCheckDef{Type: "none"},
				},
			},
		},
	}

	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, store)

	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		UID:      5001,
		GID:      5001,
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12", Entrypoint: "app:app"},
		Limits:   provisioner.ResourceLimits{MemoryMaxBytes: 512 * 1024 * 1024, PidsMax: 50},
	}

	// Create home dir for cgroup device resolution.
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	result, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	// Verify launcher was called.
	assert.Eventually(t, func() bool { return launcher.Launches() == 1 }, 2*time.Second, 10*time.Millisecond)
	req := launcher.LastRequest()
	if runtime.IsDarwin() {
		assert.Equal(t, []string{"/usr/bin/python3.12", "-m", "gunicorn", "app:app"}, req.Command)
	} else {
		assert.Equal(t, filepath.Join(dir, "runtime", "alice", "nsjail.cfg"), req.Command[0])
		assert.Equal(t, "/usr/bin/python3.12", req.Command[1])
		assert.Equal(t, filepath.Join(dir, "cgroup", "tenant-alice"), req.CgroupDir,
			"the child must enter the tenant cgroup atomically before nsjail can fork")
		cfg, readErr := os.ReadFile(filepath.Join(dir, "runtime", "alice", "nsjail.cfg"))
		require.NoError(t, readErr)
		assert.NotContains(t, string(cfg), "cgroupv2_mount")
	}

	// Verify nsjail config was written.
	assert.FileExists(t, filepath.Join(dir, "runtime", "alice", "nsjail.cfg"))

	// Cleanup.
	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoDirExists(t, filepath.Join(dir, "runtime", "alice"))
}

func TestRuntimeDeprovisionStopsSupervisor(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	launcher := runtime.NewFakeLauncher()
	defs := map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{
				{
					ID: "22", Binary: "/usr/bin/node",
					Args:        []string{"{{.Entrypoint}}"},
					SocketType:  "unix",
					SocketPath:  "{{.SocketDir}}/{{.Username}}.sock",
					HealthCheck: runtime.HealthCheckDef{Type: "none"},
				},
			},
		},
	}

	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, store)

	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "bob", HomeDir: filepath.Join(dir, "home", "bob"),
		UID: 5002, GID: 5002,
		Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return launcher.Launches() == 1 }, 2*time.Second, 10*time.Millisecond)

	result, err := p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)
}

func TestRuntimeDeprovisionRejectsUnsafeUsernameBeforeCleanup(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	require.NoError(t, os.MkdirAll(victim, 0755))
	sentinel := filepath.Join(victim, "keep")
	require.NoError(t, os.WriteFile(sentinel, []byte("keep"), 0644))
	p := runtime.NewProvisioner(nil, "", filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, runtime.NewFakeLauncher(), nil)

	_, err := p.Deprovision(context.Background(), &provisioner.TenantInfo{ID: "t1", Username: "../victim"})
	require.ErrorContains(t, err, "invalid username")
	assert.FileExists(t, sentinel, "invalid desired state must not escape the runtime config base during cleanup")
}

func TestRuntimeProvisionPHPWritesConfig(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	launcher := runtime.NewFakeLauncher()
	defs := map[string]*runtime.Definition{
		"php": {
			Name: "php",
			Versions: []runtime.VersionDef{
				{
					ID:             "8.3",
					Binary:         "/usr/sbin/php-fpm8.3",
					Args:           []string{"--nodaemonize", "--fpm-config", "{{.FpmConfigPath}}"},
					SocketType:     "unix",
					SocketPath:     "{{.SocketDir}}/{{.Username}}.sock",
					ConfigTemplate: "php-fpm-pool.conf.tmpl",
					HealthCheck:    runtime.HealthCheckDef{Type: "none"},
				},
			},
		},
	}

	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, store)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		UID:      5001,
		GID:      5001,
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
		Domains: []provisioner.DomainInfo{
			{Name: "example.com", DocumentRoot: "public"},
		},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	phpConf := filepath.Join(dir, "runtime", "alice", "alice.conf")
	assert.FileExists(t, phpConf)
	content, err := os.ReadFile(phpConf)
	require.NoError(t, err)
	assert.Contains(t, string(content), "[alice]")
	assert.Contains(t, string(content), "listen = "+filepath.Join(dir, "sockets", "alice", "alice.sock"))
	assert.Contains(t, string(content), filepath.Join(tenant.HomeDir, "public"))
}

func TestRuntimeProvisionUsesRHELRemiPHPBinaryForMaterializedBuiltinDefinition(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	launcher := runtime.NewFakeLauncher()
	defs := map[string]*runtime.Definition{
		"php": {
			Name: "php",
			Versions: []runtime.VersionDef{
				{
					ID:          "8.4",
					Binary:      "/usr/sbin/php-fpm8.4",
					Args:        []string{"--nodaemonize", "--fpm-config", "{{.FpmConfigPath}}"},
					SocketType:  "unix",
					SocketPath:  "{{.SocketDir}}/{{.Username}}.sock",
					HealthCheck: runtime.HealthCheckDef{Type: "none"},
				},
			},
		},
	}

	p := runtime.NewProvisioner(
		defs,
		sharedSocketDir(t, dir),
		filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"),
		"",
		&stubPlatform{id: "rhel"},
		launcher,
		store,
	)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Eventually(t, func() bool { return launcher.Launches() == 1 }, 2*time.Second, 10*time.Millisecond)

	req := launcher.LastRequest()
	require.NotEmpty(t, req.Command)
	assert.Equal(t, "/opt/remi/php84/root/usr/sbin/php-fpm", req.Command[0])
}

func TestRuntimeProvisionHealthCheckFailureReturnsError(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	launcher := runtime.NewFakeLauncher()
	defs := map[string]*runtime.Definition{
		"python": {
			Name: "python",
			Versions: []runtime.VersionDef{
				{
					ID: "3.12", Binary: "/usr/bin/python3.12",
					Args:        []string{"-m", "gunicorn", "{{.Entrypoint}}"},
					SocketType:  "unix",
					SocketPath:  "{{.SocketDir}}/{{.Username}}.sock",
					HealthCheck: runtime.HealthCheckDef{Type: "socket_connect", Timeout: "100ms"},
				},
			},
		},
	}

	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, store)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		UID:      5001,
		GID:      5001,
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12", Entrypoint: "app:app"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	_, err = p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "health check failed")
	assert.True(t, launcher.LastProcess().Killed())
}

func TestRuntimeProvisionWaitsForSupervisorLaunchBeforeHealthCheck(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	launcher := newBlockingLauncher()
	defs := map[string]*runtime.Definition{
		"python": {
			Name: "python",
			Versions: []runtime.VersionDef{
				{
					ID: "3.12", Binary: "/usr/bin/python3.12",
					Args:        []string{"-m", "gunicorn", "{{.Entrypoint}}"},
					SocketType:  "unix",
					SocketPath:  "{{.SocketDir}}/{{.Username}}.sock",
					HealthCheck: runtime.HealthCheckDef{Type: "socket_connect", Timeout: "50ms"},
				},
			},
		},
	}

	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, store)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		UID:      5001,
		GID:      5001,
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12", Entrypoint: "app:app"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	done := make(chan error, 1)
	go func() {
		_, provisionErr := p.Provision(context.Background(), tenant)
		done <- provisionErr
	}()

	select {
	case <-launcher.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("supervisor did not enter launcher.Start")
	}

	select {
	case provisionErr := <-done:
		close(launcher.release)
		t.Fatalf("Provision returned before supervisor launch completed: %v", provisionErr)
	case <-time.After(350 * time.Millisecond):
	}

	close(launcher.release)

	select {
	case err = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Provision did not finish after supervisor launch completed")
	}

	require.Error(t, err)
	assert.Contains(t, err.Error(), "health check failed")
	require.Eventually(t, func() bool {
		p := launcher.Process()
		return p != nil && p.Killed()
	}, time.Second, 10*time.Millisecond, "health-check failure must stop the launched process")
}

func TestRuntimeProvisionSerializesConcurrentTenantLaunch(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })

	launcher := newBlockingLauncher()
	defs := map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{{
				ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
				SocketType: "unix", SocketPath: "{{.SocketDir}}/{{.Username}}.sock",
				HealthCheck: runtime.HealthCheckDef{Type: "none"},
			}},
		},
	}
	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"), "", nil, launcher, store)
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: filepath.Join(dir, "home", "alice"), UID: 5001, GID: 5001,
		Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	done := make(chan error, 2)
	go func() {
		_, provisionErr := p.Provision(context.Background(), tenant)
		done <- provisionErr
	}()
	select {
	case <-launcher.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("first launch did not enter launcher.Start")
	}
	go func() {
		_, provisionErr := p.Provision(context.Background(), tenant)
		done <- provisionErr
	}()

	assert.Never(t, func() bool { return launcher.Starts() > 1 }, 250*time.Millisecond, 10*time.Millisecond,
		"a concurrent reconcile must not replace a supervisor that is still starting")
	close(launcher.release)
	for range 2 {
		select {
		case provisionErr := <-done:
			require.NoError(t, provisionErr)
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent Provision did not finish")
		}
	}
	assert.Equal(t, 1, launcher.Starts())

	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
}

func TestRuntimeDefinitionsAreSafeDuringReload(t *testing.T) {
	p := runtime.NewProvisioner(map[string]*runtime.Definition{
		"node": {Name: "node"},
	}, "", "", "", "", nil, runtime.NewFakeLauncher(), nil)

	start := make(chan struct{})
	done := make(chan struct{})
	validateErr := make(chan error, 1)
	go func() {
		<-start
		for range 1000 {
			p.SetDefinitions(map[string]*runtime.Definition{"node": {Name: "node"}})
		}
		close(done)
	}()
	go func() {
		<-start
		for range 1000 {
			if err := p.Validate(context.Background()); err != nil {
				validateErr <- err
				return
			}
		}
		validateErr <- nil
	}()
	close(start)
	<-done
	require.NoError(t, <-validateErr)
}

func TestRuntimeLifecycleSurfacesProcessStopFailures(t *testing.T) {
	tests := []struct {
		name string
		run  func(*runtime.Provisioner, *provisioner.TenantInfo) error
	}{
		{
			name: "replacement",
			run: func(p *runtime.Provisioner, tenant *provisioner.TenantInfo) error {
				// A changed entrypoint changes the launch request, which
				// forces the running supervisor to be replaced. (Tenant
				// env is refused outright on this unsandboxed launcher.)
				tenant.Runtime.Entrypoint = "changed.js"
				_, err := p.Provision(context.Background(), tenant)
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
			launcher := &stopErrorLauncher{}
			p := runtime.NewProvisioner(map[string]*runtime.Definition{
				"node": {
					Name: "node",
					Versions: []runtime.VersionDef{{
						ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
						SocketType: "unix", SocketPath: "{{.SocketDir}}/{{.Username}}.sock",
						HealthCheck: runtime.HealthCheckDef{Type: "none"},
					}},
				},
			}, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			tenant := &provisioner.TenantInfo{
				ID: "t1", Username: "alice", HomeDir: filepath.Join(dir, "home", "alice"), UID: 5001, GID: 5001,
				Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
			}
			require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))
			t.Cleanup(launcher.release)

			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)

			err = tt.run(p, tenant)
			require.ErrorContains(t, err, "kill denied")
			assert.Equal(t, 1, launcher.Starts(), "a failed stop must never launch a duplicate process")
		})
	}
}

func TestRuntimeProvisionDoesNotReuseSupervisorAfterFailedSuspend(t *testing.T) {
	dir := t.TempDir()
	launcher := &stopErrorLauncher{}
	p := runtime.NewProvisioner(map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{{
				ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
				SocketType: "unix", SocketPath: "{{.SocketDir}}/{{.Username}}.sock",
				HealthCheck: runtime.HealthCheckDef{Type: "none"},
			}},
		},
	}, sharedSocketDir(t, dir), filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: filepath.Join(dir, "home", "alice"), UID: 5001, GID: 5001,
		Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))
	t.Cleanup(launcher.release)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	_, err = p.Suspend(context.Background(), tenant)
	require.ErrorContains(t, err, "kill denied")

	result, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "kill denied")
	require.NotNil(t, result)
	assert.Zero(t, result.Changed, "a stopped supervisor must not satisfy the unchanged-pool skip guard")
	assert.Equal(t, 1, launcher.Starts())
}

func TestRuntimeLifecyclePreservesSharedStateWhenProcessStopFails(t *testing.T) {
	tests := []struct {
		name string
		run  func(*runtime.Provisioner, *provisioner.TenantInfo) error
	}{
		{
			name: "suspend",
			run: func(p *runtime.Provisioner, tenant *provisioner.TenantInfo) error {
				_, err := p.Suspend(context.Background(), tenant)
				return err
			},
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
			configBase := filepath.Join(dir, "runtime")
			cgroupBase := filepath.Join(dir, "cgroup")
			socketPath := filepath.Join(socketDir, "alice", "alice.sock")
			launcher := &stopErrorLauncher{}
			p := runtime.NewProvisioner(map[string]*runtime.Definition{
				"node": {
					Name: "node",
					Versions: []runtime.VersionDef{{
						ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
						SocketType: "unix", SocketPath: "{{.SocketDir}}/{{.Username}}.sock",
						HealthCheck: runtime.HealthCheckDef{Type: "none"},
					}},
				},
			}, socketDir, configBase, cgroupBase, "", nil, launcher, nil)
			tenant := &provisioner.TenantInfo{
				ID: "t1", Username: "alice", HomeDir: filepath.Join(dir, "home", "alice"), UID: 5001, GID: 5001,
				Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
			}
			require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))
			t.Cleanup(launcher.release)

			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			require.FileExists(t, socketPath, "the agent bound the pool's listener")

			err = tt.run(p, tenant)
			require.ErrorContains(t, err, "kill denied")
			assert.FileExists(t, socketPath, "the failed process may still be serving this socket")
			assert.DirExists(t, filepath.Join(configBase, "alice"), "live process config must remain retryable")
			assert.DirExists(t, filepath.Join(cgroupBase, "tenant-alice"), "a live process must retain its cgroup")
		})
	}
}

func TestRuntimeProvisionPackageInstallFailureReturnsError(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	launcher := runtime.NewFakeLauncher()
	plat := &stubPlatform{installErr: fmt.Errorf("apt failed")}
	defs := map[string]*runtime.Definition{
		"python": {
			Name: "python",
			Versions: []runtime.VersionDef{
				{
					ID:         "3.12",
					Binary:     "/usr/bin/python3.12",
					Args:       []string{"-m", "gunicorn", "{{.Entrypoint}}"},
					SocketType: "unix",
					SocketPath: "/run/phpanel/{{.Username}}.sock",
					Packages: map[string][]string{
						"debian":      {"family-python"},
						"debian-test": {"python3.12", "python3-gunicorn"},
					},
					HealthCheck: runtime.HealthCheckDef{
						Type: "none",
					},
				},
			},
		},
	}

	p := runtime.NewProvisioner(defs, "/run/phpanel", filepath.Join(dir, "runtime"), filepath.Join(dir, "cgroup"), "", plat, launcher, store)
	emitter := &captureRuntimeEmitter{}
	p.WithEventEmitter(emitter)
	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		Runtime:  provisioner.RuntimeInfo{Runtime: "python", Version: "3.12", Entrypoint: "app:app"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	_, err = p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "install runtime packages")
	assert.Equal(t, []string{"python3.12", "python3-gunicorn"}, plat.installedPackages)
	assert.Equal(t, 0, launcher.Launches())
	require.NotEmpty(t, emitter.events)
	last := emitter.events[len(emitter.events)-1]
	assert.Equal(t, "package_install", last.Step)
	assert.Equal(t, "failed", last.Status)
	assert.Contains(t, last.Error, "apt failed")
}

// TestRuntimeDeprovisionSurfacesCleanupFailure pins the fix for
// silent teardown: a failed config-dir removal used to be a
// slog.Warn while Deprovision reported success, leaving orphaned
// state with a "converged" panel. The error must surface so the
// idempotent retry re-runs the cleanup.
func TestRuntimeDeprovisionSurfacesCleanupFailure(t *testing.T) {
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	defer store.Close()

	// Make the runtime config base a regular FILE. The Deprovision then
	// computes configDir = <file>/carol and os.RemoveAll traverses
	// through a non-directory, failing with ENOTDIR. This denial is
	// uid-independent (root cannot traverse through a file either), so
	// the test holds in the root CI environment where a chmod-based
	// permission block would be bypassed.
	configBase := filepath.Join(dir, "runtime-not-a-dir")
	require.NoError(t, os.WriteFile(configBase, []byte("x"), 0644))
	p := runtime.NewProvisioner(map[string]*runtime.Definition{}, "/run/phpanel", configBase, filepath.Join(dir, "cgroup"), "", nil, runtime.NewFakeLauncher(), store)

	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "carol", HomeDir: filepath.Join(dir, "home", "carol"),
	}

	_, err = p.Deprovision(context.Background(), tenant)
	require.Error(t, err, "failed cleanup must fail the deprovision")
	assert.Contains(t, err.Error(), "carol")
}

// TestRemoveCgroupIdempotent pins retry semantics: removing an
// already-removed cgroup is a no-op, not an error.
func TestRemoveCgroupIdempotent(t *testing.T) {
	base := t.TempDir()
	require.NoError(t, provisioner.RemoveCgroup(base, "tenant-none"))
}
