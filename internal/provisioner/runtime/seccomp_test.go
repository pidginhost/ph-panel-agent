package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type seccompNoopProvisioner struct {
	name string
	// uid and gid, when set, are handed to the tenant the way the real
	// system stage hands later stages the account it established.
	uid, gid int
}

func (p *seccompNoopProvisioner) Name() string { return p.name }

func (p *seccompNoopProvisioner) Provision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if p.uid > 0 {
		tenant.UID, tenant.GID = p.uid, p.gid
	}
	return &provisioner.Result{}, nil
}

func (p *seccompNoopProvisioner) Deprovision(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}

func (p *seccompNoopProvisioner) Suspend(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}

func (p *seccompNoopProvisioner) Resume(context.Context, *provisioner.TenantInfo) (*provisioner.Result, error) {
	return &provisioner.Result{}, nil
}

func (p *seccompNoopProvisioner) Validate(context.Context) error { return nil }

// seccompTestProvisioner builds a runtime Provisioner whose single
// runtime def declares the given nsjail_profile, wired with the given
// nsjailProfilesDir and require_nsjail setting. Returns the provisioner,
// a ready-to-provision tenant, and the per-tenant config dir where
// nsjail.cfg is written.
func seccompTestProvisioner(t *testing.T, profilesDir, nsjailProfile string, requireNsjail bool) (*runtime.Provisioner, *provisioner.TenantInfo, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := state.Open(filepath.Join(dir, "test.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	launcher := runtime.NewFakeLauncher()
	if !runtime.IsDarwin() {
		launcher.SetSandboxed(true)
	}
	defs := map[string]*runtime.Definition{
		"node": {
			Name: "node",
			Versions: []runtime.VersionDef{
				{
					ID:            "22",
					Binary:        "/usr/bin/node",
					Args:          []string{"{{.Entrypoint}}"},
					SocketType:    "unix",
					SocketPath:    "{{.SocketDir}}/{{.Username}}.sock",
					NsjailProfile: nsjailProfile,
					HealthCheck:   runtime.HealthCheckDef{Type: "none"},
				},
			},
		},
	}
	p := runtime.NewProvisioner(
		defs,
		sharedSocketDir(t, dir),
		filepath.Join(dir, "runtime"),
		filepath.Join(dir, "cgroup"),
		profilesDir,
		nil,
		launcher,
		store,
	).WithRequireNsjail(requireNsjail)

	tenant := &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  filepath.Join(dir, "home", "alice"),
		UID:      5001,
		GID:      5001,
		Runtime:  provisioner.RuntimeInfo{Runtime: "node", Version: "22", Entrypoint: "server.js"},
		Limits:   provisioner.ResourceLimits{MemoryMaxBytes: 256 * 1024 * 1024, PidsMax: 50},
	}
	require.NoError(t, os.MkdirAll(tenant.HomeDir, 0755))

	configDir := filepath.Join(dir, "runtime", tenant.Username)
	return p, tenant, configDir
}

// When require_nsjail is set and a runtime declares a seccomp profile
// whose file is absent, Provision must fail closed rather than silently
// launch the tenant without a syscall filter.
func TestProvisionFailsClosedWhenSeccompProfileMissingAndRequired(t *testing.T) {
	profilesDir := t.TempDir() // empty: the declared profile is not present
	p, tenant, _ := seccompTestProvisioner(t, profilesDir, "node.cfg", true)

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seccomp")
	assert.Contains(t, err.Error(), "require_nsjail")
}

// Without require_nsjail (dev/legacy fallback) a missing profile is
// tolerated: the tenant launches with namespace + cgroup confinement and
// the rendered config omits the seccomp block.
func TestProvisionSkipsSeccompWhenMissingAndNotRequired(t *testing.T) {
	profilesDir := t.TempDir()
	p, tenant, configDir := seccompTestProvisioner(t, profilesDir, "node.cfg", false)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(configDir, "nsjail.cfg"))
	require.NoError(t, err)
	assert.NotContains(t, string(cfg), "seccomp_policy_file:")
}

// A runtime that declares no profile has no seccomp policy by design;
// require_nsjail must not reject it.
func TestProvisionAllowsUndeclaredSeccompProfileWhenRequired(t *testing.T) {
	profilesDir := t.TempDir()
	p, tenant, configDir := seccompTestProvisioner(t, profilesDir, "", true)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(configDir, "nsjail.cfg"))
	require.NoError(t, err)
	assert.NotContains(t, string(cfg), "seccomp_policy_file:")
}

// When the declared profile is present, Provision succeeds and the
// rendered config references the resolved absolute policy path.
func TestProvisionUsesSeccompProfileWhenPresentAndRequired(t *testing.T) {
	profilesDir := t.TempDir()
	profilePath := filepath.Join(profilesDir, "node.cfg")
	require.NoError(t, os.WriteFile(profilePath, []byte("POLICY example { ALLOW { read } } USE example\n"), 0644))

	p, tenant, configDir := seccompTestProvisioner(t, profilesDir, "node.cfg", true)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(configDir, "nsjail.cfg"))
	require.NoError(t, err)
	assert.Contains(t, string(cfg), "seccomp_policy_file: \""+profilePath+"\"")
}

func TestProvisionRejectsSeccompProfileOutsideProfilesDirWhenRequired(t *testing.T) {
	baseDir := t.TempDir()
	profilesDir := filepath.Join(baseDir, "profiles")
	require.NoError(t, os.Mkdir(profilesDir, 0755))
	outsidePath := filepath.Join(baseDir, "outside.cfg")
	require.NoError(t, os.WriteFile(outsidePath, []byte("POLICY example { ALLOW { read } } USE example\n"), 0644))

	p, tenant, _ := seccompTestProvisioner(t, profilesDir, "../outside.cfg", true)

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seccomp")
	assert.Contains(t, err.Error(), "outside")
	assert.Contains(t, err.Error(), "require_nsjail")
}

func TestProvisionSkipsInvalidSeccompProfileWhenNotRequired(t *testing.T) {
	baseDir := t.TempDir()
	profilesDir := filepath.Join(baseDir, "profiles")
	require.NoError(t, os.Mkdir(profilesDir, 0755))
	outsidePath := filepath.Join(baseDir, "outside.cfg")
	require.NoError(t, os.WriteFile(outsidePath, []byte("POLICY example { ALLOW { read } } USE example\n"), 0644))

	p, tenant, configDir := seccompTestProvisioner(t, profilesDir, "../outside.cfg", false)

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(configDir, "nsjail.cfg"))
	require.NoError(t, err)
	assert.NotContains(t, string(cfg), "seccomp_policy_file:")
	assert.NotContains(t, string(cfg), outsidePath)
}

func TestProvisionRejectsSeccompProfileDirectoryWhenRequired(t *testing.T) {
	profilesDir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(profilesDir, "node.cfg"), 0755))

	p, tenant, _ := seccompTestProvisioner(t, profilesDir, "node.cfg", true)

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seccomp")
	assert.Contains(t, err.Error(), "regular file")
	assert.Contains(t, err.Error(), "require_nsjail")
}

func TestProvisionRejectsSeccompProfileSymlinkWhenRequired(t *testing.T) {
	baseDir := t.TempDir()
	profilesDir := filepath.Join(baseDir, "profiles")
	require.NoError(t, os.Mkdir(profilesDir, 0755))
	outsidePath := filepath.Join(baseDir, "outside.cfg")
	require.NoError(t, os.WriteFile(outsidePath, []byte("POLICY example { ALLOW { read } } USE example\n"), 0644))
	if err := os.Symlink(outsidePath, filepath.Join(profilesDir, "node.cfg")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	p, tenant, _ := seccompTestProvisioner(t, profilesDir, "node.cfg", true)

	_, err := p.Provision(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seccomp")
	assert.Contains(t, err.Error(), "regular file")
	assert.Contains(t, err.Error(), "require_nsjail")
}

func TestResumeAppliesRequiredSeccompProfileGate(t *testing.T) {
	profilesDir := t.TempDir()
	p, tenant, _ := seccompTestProvisioner(t, profilesDir, "node.cfg", true)

	_, err := p.Resume(context.Background(), tenant)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seccomp")
	assert.Contains(t, err.Error(), "require_nsjail")
}

func TestReconcileAppliesRequiredSeccompProfileGate(t *testing.T) {
	profilesDir := t.TempDir()
	rtProv, tenant, _ := seccompTestProvisioner(t, profilesDir, "node.cfg", true)
	reg := provisioner.NewRegistry()
	reg.Register(&seccompNoopProvisioner{name: "system", uid: 5001, gid: 5001})
	reg.Register(rtProv)
	orch := orchestrator.New(reg, filepath.Dir(tenant.HomeDir), true, false, false)
	desired := &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{
				Id:       tenant.ID,
				Username: tenant.Username,
				Status:   "active",
				Runtime: &agentv1.RuntimeConfig{
					Runtime:    tenant.Runtime.Runtime,
					Version:    tenant.Runtime.Version,
					Entrypoint: tenant.Runtime.Entrypoint,
				},
				Limits: &agentv1.ResourceLimits{
					MemoryMaxBytes: tenant.Limits.MemoryMaxBytes,
					PidsMax:        tenant.Limits.PidsMax,
				},
			},
		},
	}

	result, err := orch.Reconcile(context.Background(), desired)
	require.NoError(t, err)
	require.False(t, result.Success)
	require.Len(t, result.Results, 2)
	runtimeResult := result.Results[1]
	assert.Equal(t, "runtime", runtimeResult.Name)
	assert.False(t, runtimeResult.Success)
	require.Len(t, runtimeResult.Errors, 1)
	assert.Contains(t, runtimeResult.Errors[0], "seccomp")
	assert.Contains(t, runtimeResult.Errors[0], "require_nsjail")
}

func TestProvisionSkipsSeccompGateForStaticRuntimes(t *testing.T) {
	tests := []struct {
		name        string
		runtimeName string
	}{
		{name: "empty runtime", runtimeName: ""},
		{name: "static runtime", runtimeName: "static"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			profilesDir := t.TempDir()
			p, tenant, _ := seccompTestProvisioner(t, profilesDir, "node.cfg", true)
			tenant.Runtime.Runtime = tt.runtimeName

			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
		})
	}
}
