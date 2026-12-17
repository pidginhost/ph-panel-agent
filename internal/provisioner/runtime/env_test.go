package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// Tenant runtime env is set by the panel on behalf of a tenant. It is only
// ever delivered to the tenant's own jailed process, and never with variables
// that make the dynamic loader or glibc load a shared object, nor with bytes
// that would break the jail config it is rendered into.
func TestRenderLaunchSpecRejectsUnsafeTenantEnv(t *testing.T) {
	longValue := strings.Repeat("v", 4097)
	tooMany := map[string]string{}
	for i := range 65 {
		tooMany["VAR_"+strings.Repeat("X", i+1)] = "1"
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{name: "LD_PRELOAD", env: map[string]string{"LD_PRELOAD": "/home/alice/evil.so"}},
		{name: "LD_LIBRARY_PATH", env: map[string]string{"LD_LIBRARY_PATH": "/home/alice/lib"}},
		{name: "lowercase loader prefix", env: map[string]string{"ld_preload": "/home/alice/evil.so"}},
		{name: "GCONV_PATH", env: map[string]string{"GCONV_PATH": "/home/alice/gconv"}},
		{name: "FPM_SOCKETS", env: map[string]string{"FPM_SOCKETS": "/run/phpanel/bob/bob.sock=3"}},
		{name: "PHPANEL_LISTEN_FD", env: map[string]string{"PHPANEL_LISTEN_FD": "0"}},
		{name: "key with equals", env: map[string]string{"A=B": "c"}},
		{name: "key with NUL", env: map[string]string{"A\x00B": "c"}},
		{name: "key with newline", env: map[string]string{"A\nB": "c"}},
		{name: "key with dash", env: map[string]string{"A-B": "c"}},
		{name: "key with leading digit", env: map[string]string{"1ABC": "c"}},
		{name: "empty key", env: map[string]string{"": "c"}},
		{name: "value with newline", env: map[string]string{"APP_ENV": "prod\nenvar: \"LD_PRELOAD=/x.so\""}},
		{name: "value with carriage return", env: map[string]string{"APP_ENV": "prod\r"}},
		{name: "value with NUL", env: map[string]string{"APP_ENV": "prod\x00x"}},
		{name: "value too long", env: map[string]string{"APP_ENV": longValue}},
		{name: "too many variables", env: tooMany},
	} {
		t.Run(tc.name, func(t *testing.T) {
			def, version := phpPoolDefVersion()
			tenant := &provisioner.TenantInfo{
				Username: "alice", HomeDir: "/home/alice",
				Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.3", Env: tc.env},
			}
			_, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "runtime env")
		})
	}
}

func TestRenderLaunchSpecAcceptsTenantEnv(t *testing.T) {
	def, version := phpPoolDefVersion()
	tenant := &provisioner.TenantInfo{
		Username: "alice", HomeDir: "/home/alice",
		Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.3", Env: map[string]string{
			"APP_ENV":   "production",
			"DB_DSN":    "mysql://user:p=ss@localhost/db?x=\"1\"\\y",
			"_PRIVATE1": "tab\there",
		}},
	}
	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"APP_ENV=production",
		"DB_DSN=mysql://user:p=ss@localhost/db?x=\"1\"\\y",
		"FPM_SOCKETS=/run/phpanel/alice/alice.sock=3",
		"PHPANEL_LISTEN_FD=3",
		"_PRIVATE1=tab\there",
	}, spec.Env)
}

// nsjail clears the child's environment and sets only the config's envar
// entries, so that is how runtime env reaches the jailed process without ever
// being placed in the environment of the root nsjail process.
func TestRenderNsjailConfigRendersEnvForTheJailedChild(t *testing.T) {
	cfg, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
		TenantName: "alice", UID: 5001, GID: 5001, HomeDir: "/home/alice",
		Env: []string{
			"APP_ENV=production",
			`DB_DSN=mysql://user:p=ss@localhost/db?x="1"\y`,
			"_PRIVATE1=tab\there",
			"UNICODE=caf\u00e9",
		},
	})
	require.NoError(t, err)
	assert.Contains(t, cfg, "envar: \"APP_ENV=production\"\n")
	assert.Contains(t, cfg, `envar: "DB_DSN=mysql://user:p=ss@localhost/db?x=\"1\"\\y"`+"\n")
	assert.Contains(t, cfg, `envar: "_PRIVATE1=tab\011here"`+"\n")
	assert.Contains(t, cfg, `envar: "UNICODE=caf\303\251"`+"\n")
	assert.NotContains(t, cfg, "keep_env", "the child must never inherit the root nsjail process environment")
}

func TestRenderNsjailConfigRejectsUnsafeEnvEntries(t *testing.T) {
	for _, entry := range []string{
		"NOEQUALS",
		"=value",
		"A-B=c",
		"APP_ENV=line\nbreak",
		"APP_ENV=nul\x00byte",
		"APP_ENV=cr\rhere",
	} {
		_, err := runtime.RenderNsjailConfig(runtime.NsjailConfig{
			TenantName: "alice", UID: 5001, GID: 5001, HomeDir: "/home/alice",
			Env: []string{entry},
		})
		require.Error(t, err, "%q", entry)
	}
}

func envTestProvisioner(t *testing.T, launcher runtime.Launcher) (*runtime.Provisioner, *provisioner.TenantInfo, string) {
	t.Helper()
	dir := t.TempDir()
	configBase := filepath.Join(dir, "runtime")
	defs := map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{{
				ID: "22", Binary: "/usr/bin/node", Args: []string{"{{.Entrypoint}}"},
				SocketType: "unix", SocketPath: "{{.SocketDir}}/{{.Username}}.sock",
				Env:         map[string]string{"NODE_ENV": "production"},
				HealthCheck: runtime.HealthCheckDef{Type: "none"},
			}},
		},
	}
	p := runtime.NewProvisioner(defs, sharedSocketDir(t, dir), configBase, filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
	tenant := &provisioner.TenantInfo{
		ID: "t1", Username: "alice", HomeDir: filepath.Join(dir, "home", "alice"), UID: 5001, GID: 5001,
		Runtime: provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0o755))
	return p, tenant, filepath.Join(configBase, "alice", "nsjail.cfg")
}

// With nsjail the launched process is root nsjail itself. Runtime env must
// reach the jailed child through the jail config and never the root
// process's own environment, where LD_PRELOAD and friends act before any
// privilege drop.
func TestSandboxedProvisionDeliversEnvThroughTheJailOnly(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	launcher.SetSandboxed(true)
	p, tenant, jailPath := envTestProvisioner(t, launcher)
	tenant.Runtime.Env = map[string]string{"APP_ENV": "staging", "API_TOKEN": "s3cret"}
	t.Cleanup(func() { _, _ = p.Deprovision(context.Background(), tenant) })

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Equal(t, 1, launcher.Launches())
	assert.Empty(t, launcher.LastRequest().Env, "no runtime env may be placed in the root launcher's environment")

	jail, err := os.ReadFile(jailPath)
	require.NoError(t, err)
	for _, want := range []string{
		`envar: "API_TOKEN=s3cret"`,
		`envar: "APP_ENV=staging"`,
		`envar: "NODE_ENV=production"`,
		`envar: "PHPANEL_LISTEN_FD=3"`,
	} {
		assert.Contains(t, string(jail), want)
	}
	// The jail config now carries tenant values that may be secrets, and
	// other tenants' cron jobs run on the host, so only root may read it.
	info, err := os.Stat(jailPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// An env change must restart the pool: it changes the jail config even though
// the launch request itself no longer carries env.
func TestSandboxedEnvChangeRestartsThePool(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	launcher.SetSandboxed(true)
	p, tenant, _ := envTestProvisioner(t, launcher)
	tenant.Runtime.Env = map[string]string{"APP_ENV": "staging"}
	t.Cleanup(func() { _, _ = p.Deprovision(context.Background(), tenant) })

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Equal(t, 1, launcher.Launches(), "unchanged env must not restart")

	tenant.Runtime.Env = map[string]string{"APP_ENV": "production"}
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 2, launcher.Launches())
}

func TestSandboxedEnvChangeConvergesAfterFailedReconcile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		env    map[string]string
		revert bool
	}{
		{name: "changed", env: map[string]string{"APP_ENV": "production"}},
		{name: "removed"},
		{name: "reverted after supervisor restart", env: map[string]string{"APP_ENV": "production"}, revert: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			launcher := &envRecordingLauncher{FakeLauncher: runtime.NewFakeLauncher(), configs: make(chan string, 8)}
			launcher.SetSandboxed(true)
			p, tenant, jailPath := envTestProvisioner(t, launcher)
			tenant.Runtime.Env = map[string]string{"APP_ENV": "staging"}
			t.Cleanup(func() {
				_, err := p.Deprovision(context.Background(), tenant)
				require.NoError(t, err)
			})

			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			require.Contains(t, launcher.awaitConfig(t), "APP_ENV=staging")
			original := launcher.LastProcess()

			// Fail after the new jail config is saved, before the pool can
			// restart. A directory in place of a required cgroup control
			// file produces a real write failure on both Linux and macOS.
			tenant.Runtime.Env = tc.env
			tenant.Limits.MemoryMaxBytes = 64 * 1024 * 1024
			base := filepath.Dir(filepath.Dir(filepath.Dir(jailPath)))
			controlPath := filepath.Join(base, "cgroup", "tenant-alice", "memory.max")
			require.NoError(t, os.Mkdir(controlPath, 0o755))
			_, err = p.Provision(context.Background(), tenant)
			require.ErrorContains(t, err, "write memory.max")
			require.Equal(t, 1, launcher.Launches())
			require.False(t, original.Killed())
			jail, err := os.ReadFile(jailPath)
			require.NoError(t, err)
			require.NotContains(t, string(jail), "APP_ENV=staging")
			wantLaunches := 2
			if tc.revert {
				// The supervisor reloads the jail file after a crash. Its
				// child can now have the new env even though Provision failed.
				original.SimulateExit(nil)
				require.Contains(t, launcher.awaitConfig(t), "APP_ENV=production")
				original = launcher.LastProcess()
				tenant.Runtime.Env = map[string]string{"APP_ENV": "staging"}
				_, err = p.Provision(context.Background(), tenant)
				require.ErrorContains(t, err, "write memory.max")
				wantLaunches++
			}

			require.NoError(t, os.Remove(controlPath))
			result, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, 1, result.Changed, "retry must apply env to the running process")
			assert.Equal(t, wantLaunches, launcher.Launches())
			require.True(t, original.Killed())
			assert.Empty(t, launcher.LastRequest().Env)
			jail, err = os.ReadFile(jailPath)
			require.NoError(t, err)
			assert.Equal(t, string(jail), launcher.awaitConfig(t))

			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, wantLaunches, launcher.Launches(), "converged env must not restart again")
		})
	}
}

// Observe the config read at every launch, including supervisor crash retries.
type envRecordingLauncher struct {
	*runtime.FakeLauncher
	configs chan string
}

func (l *envRecordingLauncher) Start(ctx context.Context, req runtime.LaunchRequest) (runtime.Process, error) {
	config, err := os.ReadFile(req.Command[0])
	if err != nil {
		return nil, err
	}
	proc, err := l.FakeLauncher.Start(ctx, req)
	if err != nil {
		return nil, err
	}
	return &envRecordingProcess{Process: proc, config: string(config), configs: l.configs}, nil
}

func (l *envRecordingLauncher) awaitConfig(t *testing.T) string {
	t.Helper()
	select {
	case config := <-l.configs:
		return config
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not start the process")
		return ""
	}
}

type envRecordingProcess struct {
	runtime.Process
	config  string
	configs chan<- string
}

func (p *envRecordingProcess) Wait() error {
	// Supervisor has set IsRunning before it enters Wait, avoiding a race
	// between the test's next reconcile and the supervisor's launch bookkeeping.
	p.configs <- p.config
	return p.Process.Wait()
}

func TestSandboxedProvisionRejectsLoaderEnv(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	launcher.SetSandboxed(true)
	p, tenant, jailPath := envTestProvisioner(t, launcher)
	tenant.Runtime.Env = map[string]string{"LD_PRELOAD": "/home/alice/evil.so"}

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "LD_PRELOAD")
	assert.Equal(t, 0, launcher.Launches())
	assert.NoFileExists(t, jailPath)
}

// The direct launcher has no jail: the runtime binary is the launched process,
// with no namespace or seccomp policy around it, and on a developer box it
// runs as the agent. Tenant env has no safe destination there, so it is
// refused; the operator's definition env still applies.
func TestUnsandboxedProvisionRefusesTenantEnv(t *testing.T) {
	launcher := runtime.NewFakeLauncher()
	p, tenant, _ := envTestProvisioner(t, launcher)
	tenant.Runtime.Env = map[string]string{"APP_ENV": "staging"}

	_, err := p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "nsjail")
	assert.Equal(t, 0, launcher.Launches())

	tenant.Runtime.Env = nil
	t.Cleanup(func() { _, _ = p.Deprovision(context.Background(), tenant) })
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Equal(t, 1, launcher.Launches())
	assert.Contains(t, launcher.LastRequest().Env, "NODE_ENV=production")
}

// Defense in depth at the launcher itself: whatever builds the request, the
// nsjail launcher never places env into the root nsjail process.
func TestNsjailLauncherRefusesProcessEnv(t *testing.T) {
	_, err := runtime.NewNsjailLauncher().Start(context.Background(), runtime.LaunchRequest{
		Command: []string{"/etc/phpanel/runtime/alice/nsjail.cfg", "/usr/bin/node"},
		Env:     []string{"LD_PRELOAD=/home/alice/evil.so"},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "jail config")
}

// The direct launcher has no jail to map the tenant's ids, so the request
// carries the tenant account for the launcher to drop to. The nsjail launch
// maps the ids in its jail config and runs nsjail itself as root, so its
// request carries none.
func TestProvisionHandsTheTenantAccountToTheDirectLauncher(t *testing.T) {
	for _, sandboxed := range []bool{false, true} {
		t.Run(fmt.Sprintf("sandboxed=%v", sandboxed), func(t *testing.T) {
			launcher := runtime.NewFakeLauncher()
			launcher.SetSandboxed(sandboxed)
			p, tenant, _ := envTestProvisioner(t, launcher)
			t.Cleanup(func() {
				_, err := p.Deprovision(context.Background(), tenant)
				require.NoError(t, err)
			})

			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			require.Equal(t, 1, launcher.Launches())
			if sandboxed {
				assert.Nil(t, launcher.LastRequest().Tenant)
				return
			}
			assert.Equal(t, &tenantcmd.Credential{UID: 5001, GID: 5001}, launcher.LastRequest().Tenant)
		})
	}
}
