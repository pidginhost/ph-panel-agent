package haproxy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// newTestProvisioner wires a Provisioner against a Debian platform backed by
// the mock executor and a real bbolt store, with all paths pinned under a temp
// dir and the active probe forced so tests never touch the host filesystem or
// a live haproxy.
func newTestProvisioner(t *testing.T, exec platform.Executor, active bool) (*Provisioner, string) {
	t.Helper()
	tmp := t.TempDir()
	store, err := state.Open(filepath.Join(tmp, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	plat := platform.NewDebianProvider("debian", "12", exec)
	p := New(plat, exec, store, Paths{
		ConfigDir: filepath.Join(tmp, "etc", "haproxy"),
		UnitPath:  filepath.Join(tmp, "systemd", "phpanel-haproxy.service"),
	}, WithActiveProbe(func(context.Context) (bool, error) { return active, nil }))
	return p, tmp
}

func healthyExec(t *testing.T) *platform.MockExecutor {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.Register("apt-get", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("apt-cache", platform.CmdResult{ExitCode: 0, Stdout: "haproxy:\n  Installed: (none)\n  Candidate: 2.8.5-1\n"}, nil)
	exec.Register("dpkg-query", platform.CmdResult{ExitCode: 1}, nil)
	exec.Register("systemctl", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("/usr/sbin/haproxy", platform.CmdResult{ExitCode: 0}, nil)
	return exec
}

func validSpec() Spec {
	return Spec{
		ClusterID: "11111111-1111-1111-1111-111111111111",
		Version:   "2.8.5-1",
		WritePort: 5000,
		ReadPort:  5001,
		Backends: []Backend{
			{Name: "m1", Host: "10.0.0.1", PostgresPort: 5432, RestPort: 8008},
			{Name: "m2", Host: "10.0.0.2", PostgresPort: 5432, RestPort: 8008},
			{Name: "m3", Host: "10.0.0.3", PostgresPort: 5432, RestPort: 8008},
		},
	}
}

func TestBootstrap_FreshMember_ReachesDone(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec, true)

	st, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.True(t, st.Running)

	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "haproxy", "haproxy.cfg"))
	require.NoError(t, err)
	cfgStr := string(cfg)
	// Two frontends bound to the write/read ports.
	assert.Contains(t, cfgStr, "bind *:5000")
	assert.Contains(t, cfgStr, "bind *:5001")
	// Leader/replica health checks against the Patroni REST API.
	assert.Contains(t, cfgStr, "option httpchk GET /leader")
	assert.Contains(t, cfgStr, "option httpchk GET /replica")
	assert.Contains(t, cfgStr, "http-check expect status 200")
	// Section-7 default-server tuning.
	assert.Contains(t, cfgStr, "default-server inter 1000 fall 2 rise 2 on-marked-down shutdown-sessions")
	// Every backend appears as a server line health-checked on its REST port.
	assert.Contains(t, cfgStr, "server m1 10.0.0.1:5432 check port 8008")
	assert.Contains(t, cfgStr, "server m2 10.0.0.2:5432 check port 8008")
	assert.Contains(t, cfgStr, "server m3 10.0.0.3:5432 check port 8008")
	assert.Contains(t, cfgStr, "balance roundrobin")

	// Config written 0600.
	info, err := os.Stat(filepath.Join(tmp, "etc", "haproxy", "haproxy.cfg"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// systemd unit references our config; service enabled + started.
	unit, err := os.ReadFile(filepath.Join(tmp, "systemd", "phpanel-haproxy.service"))
	require.NoError(t, err)
	assert.Contains(t, string(unit), filepath.Join(tmp, "etc", "haproxy", "haproxy.cfg"))

	assert.Contains(t, commandHistory(exec)["apt-get"], "haproxy=2.8.5-1")
	assert.True(t, sawSystemctl(exec, "daemon-reload"))
	assert.True(t, sawSystemctl(exec, "enable"))
	assert.True(t, sawSystemctl(exec, "start"))
}

func TestBootstrap_IPv6Backend_RendersBracketedServer(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec, true)
	spec := validSpec()
	spec.Backends = []Backend{
		{Name: "m1", Host: "2001:db8::10", PostgresPort: 5432, RestPort: 8008},
		{Name: "m2", Host: "2001:db8::11", PostgresPort: 5432, RestPort: 8008},
	}

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "haproxy", "haproxy.cfg"))
	require.NoError(t, err)
	assert.Contains(t, string(cfg), "server m1 [2001:db8::10]:5432 check port 8008")
}

func TestBootstrap_NotActiveYet_StaysRunning(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec, false)

	st, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseConfigured, st.Phase)
	assert.False(t, st.Running)
}

func TestBootstrap_Resume_SkipsPackageInstall(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec, true)

	_, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)

	exec2 := healthyExec(t)
	p2 := New(platform.NewDebianProvider("debian", "12", exec2), exec2, p.store, p.paths,
		WithActiveProbe(func(context.Context) (bool, error) { return true, nil }))
	st, err := p2.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.NotContains(t, commandHistory(exec2), "apt-get")
}

func TestBootstrap_DefaultsPortsAndProbes(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec, true)
	spec := validSpec()
	spec.WritePort = 0
	spec.ReadPort = 0
	spec.Backends = []Backend{{Name: "m1", Host: "10.0.0.1"}}

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "haproxy", "haproxy.cfg"))
	require.NoError(t, err)
	cfgStr := string(cfg)
	assert.Contains(t, cfgStr, "bind *:5000")
	assert.Contains(t, cfgStr, "bind *:5001")
	assert.Contains(t, cfgStr, "server m1 10.0.0.1:5432 check port 8008")
}

func TestBootstrap_EmptyVersionInstallsUnpinnedPackage(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec, true)
	spec := validSpec()
	spec.Version = ""

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)
	assert.Contains(t, commandHistory(exec)["apt-get"], "install -y -o Acquire::Retries=3 haproxy")
	assert.NotContains(t, commandHistory(exec)["apt-get"], "haproxy=")
}

func TestBootstrap_Validation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Spec)
	}{
		{"no cluster id", func(s *Spec) { s.ClusterID = "" }},
		{"version metacharacter", func(s *Spec) { s.Version = "2.8.5;rm" }},
		{"no backends", func(s *Spec) { s.Backends = nil }},
		{"backend bad name", func(s *Spec) { s.Backends[0].Name = "../m1" }},
		{"backend host injection", func(s *Spec) { s.Backends[0].Host = "10.0.0.1\nbind *:6000" }},
		{"backend bad pg port", func(s *Spec) { s.Backends[0].PostgresPort = 70000 }},
		{"backend bad rest port", func(s *Spec) { s.Backends[0].RestPort = -1 }},
		{"write read equal", func(s *Spec) { s.WritePort = 5001; s.ReadPort = 5001 }},
		{"write port too large", func(s *Spec) { s.WritePort = 70000 }},
		{"duplicate backend name", func(s *Spec) { s.Backends[1].Name = "m1" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := healthyExec(t)
			p, _ := newTestProvisioner(t, exec, true)
			spec := validSpec()
			tc.mutate(&spec)
			_, err := p.Bootstrap(context.Background(), spec)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidSpec)
		})
	}
}

func TestBootstrap_RenderedConfigPassesCheck(t *testing.T) {
	// The provisioner validates the rendered config (haproxy -c) before
	// enabling the service so a malformed render never reaches systemd.
	exec := healthyExec(t)
	var checked bool
	exec.RegisterFunc("/usr/sbin/haproxy", func(args []string) (platform.CmdResult, error) {
		for _, a := range args {
			if a == "-c" {
				checked = true
			}
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})
	p, _ := newTestProvisioner(t, exec, true)

	_, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.True(t, checked, "expected haproxy -c config validation")
}

// --- test helpers ---

func commandHistory(exec *platform.MockExecutor) map[string]string {
	out := map[string]string{}
	for _, rec := range exec.History() {
		out[rec.Command] += strings.Join(rec.Args, " ") + "\n"
	}
	return out
}

func sawSystemctl(exec *platform.MockExecutor, action string) bool {
	for _, rec := range exec.History() {
		if rec.Command == "systemctl" {
			for _, a := range rec.Args {
				if a == action {
					return true
				}
			}
		}
	}
	return false
}
