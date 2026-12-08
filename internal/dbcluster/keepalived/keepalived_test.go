package keepalived

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func newTestProvisioner(t *testing.T, exec platform.Executor, running, vipActive bool) (*Provisioner, string) {
	t.Helper()
	tmp := t.TempDir()
	store, err := state.Open(filepath.Join(tmp, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	plat := platform.NewDebianProvider("debian", "12", exec)
	p := New(plat, exec, store, Paths{
		ConfigDir:       filepath.Join(tmp, "etc", "keepalived"),
		UnitPath:        filepath.Join(tmp, "systemd", "phpanel-keepalived.service"),
		CheckScriptPath: filepath.Join(tmp, "etc", "keepalived", "check_haproxy.sh"),
	}, WithProbe(func(context.Context, Spec) (bool, bool, error) { return running, vipActive, nil }))
	return p, tmp
}

func healthyExec(t *testing.T) *platform.MockExecutor {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.Register("apt-get", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("apt-cache", platform.CmdResult{ExitCode: 0, Stdout: "keepalived:\n  Installed: (none)\n  Candidate: 1:2.2.8-1\n"}, nil)
	exec.Register("dpkg-query", platform.CmdResult{ExitCode: 1}, nil)
	exec.Register("systemctl", platform.CmdResult{ExitCode: 0}, nil)
	return exec
}

func validSpec() Spec {
	return Spec{
		ClusterID:       "11111111-1111-1111-1111-111111111111",
		Version:         "2.2.8-1",
		VIP:             "10.0.0.100",
		Interface:       "ens18",
		VirtualRouterID: 51,
		Priority:        200,
		AuthPass:        "s3cr3tpw",
		CheckPort:       5000,
	}
}

func TestBootstrap_FreshMember_ReachesDone(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec, true, true)

	st, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.True(t, st.Running)
	assert.True(t, st.VIPActive)

	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "keepalived", "keepalived.conf"))
	require.NoError(t, err)
	cfgStr := string(cfg)
	assert.Contains(t, cfgStr, "vrrp_instance")
	assert.Contains(t, cfgStr, "vrrp_script chk_haproxy")
	assert.Contains(t, cfgStr, "interface ens18")
	assert.Contains(t, cfgStr, "virtual_router_id 51")
	assert.Contains(t, cfgStr, "priority 200")
	assert.Contains(t, cfgStr, "auth_pass s3cr3tpw")
	assert.Contains(t, cfgStr, "10.0.0.100")
	assert.Contains(t, cfgStr, "track_script")
	assert.NotContains(t, cfgStr, "weight ")
	// Election hygiene: all nodes start BACKUP + nopreempt so the first live
	// node holds the VIP and recovery does not flap it.
	assert.Contains(t, cfgStr, "state BACKUP")
	assert.Contains(t, cfgStr, "nopreempt")

	// conf is 0600.
	info, err := os.Stat(filepath.Join(tmp, "etc", "keepalived", "keepalived.conf"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// Health-check script written executable and references haproxy.
	script, err := os.ReadFile(filepath.Join(tmp, "etc", "keepalived", "check_haproxy.sh"))
	require.NoError(t, err)
	assert.Contains(t, string(script), "ss -H -ltnp 'sport = :5000'")
	assert.Contains(t, string(script), "users:((\"haproxy\"")
	assert.NotContains(t, string(script), "pidof haproxy")
	sinfo, err := os.Stat(filepath.Join(tmp, "etc", "keepalived", "check_haproxy.sh"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), sinfo.Mode().Perm())

	unit, err := os.ReadFile(filepath.Join(tmp, "systemd", "phpanel-keepalived.service"))
	require.NoError(t, err)
	assert.Contains(t, string(unit), filepath.Join(tmp, "etc", "keepalived", "keepalived.conf"))

	assert.Contains(t, commandHistory(exec)["apt-get"], "keepalived=2.2.8-1")
	assert.True(t, sawSystemctl(exec, "daemon-reload"))
	assert.True(t, sawSystemctl(exec, "enable"))
	assert.True(t, sawSystemctl(exec, "start"))
}

func TestBootstrap_BackupHoldsVIP_RunningButNotActive(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec, true, false)

	st, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	// A live keepalived that does not currently hold the VIP is still done:
	// only one member holds the VIP at a time.
	assert.Equal(t, PhaseDone, st.Phase)
	assert.True(t, st.Running)
	assert.False(t, st.VIPActive)
}

func TestBootstrap_NotRunningYet_StaysConfigured(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec, false, false)

	st, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseConfigured, st.Phase)
	assert.False(t, st.Running)
}

func TestBootstrap_Resume_SkipsPackageInstall(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec, true, true)

	_, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)

	exec2 := healthyExec(t)
	p2 := New(platform.NewDebianProvider("debian", "12", exec2), exec2, p.store, p.paths,
		WithProbe(func(context.Context, Spec) (bool, bool, error) { return true, true, nil }))
	st, err := p2.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.NotContains(t, commandHistory(exec2), "apt-get")
}

func TestBootstrap_TrackScriptChecksCheckPort(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec, true, true)
	spec := validSpec()
	spec.CheckPort = 5000

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "keepalived", "keepalived.conf"))
	require.NoError(t, err)
	// The track script is wired into the vrrp_instance.
	assert.Contains(t, string(cfg), filepath.Join(tmp, "etc", "keepalived", "check_haproxy.sh"))
}

func TestBootstrap_EmptyVersionInstallsUnpinnedPackage(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec, true, true)
	spec := validSpec()
	spec.Version = ""

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)
	assert.Contains(t, commandHistory(exec)["apt-get"], "install -y -o Acquire::Retries=3 keepalived")
	assert.NotContains(t, commandHistory(exec)["apt-get"], "keepalived=")
}

func TestVIPHeld_RequiresExactAssignedAddress(t *testing.T) {
	tests := []struct {
		name string
		vip  string
		out  string
		want bool
	}{
		{
			name: "exact IPv4 match",
			vip:  "203.0.113.1",
			out:  "2: ens18    inet 203.0.113.1/32 scope global ens18\n",
			want: true,
		},
		{
			name: "IPv4 substring does not match",
			vip:  "203.0.113.1",
			out:  "2: ens18    inet 203.0.113.10/24 brd 203.0.113.255 scope global ens18\n",
			want: false,
		},
		{
			name: "IPv4 peer address is not locally held",
			vip:  "203.0.113.1",
			out:  "2: ens18    inet 192.0.2.5 peer 203.0.113.1/32 scope global ens18\n",
			want: false,
		},
		{
			name: "exact IPv6 match",
			vip:  "2001:db8::10",
			out:  "2: ens18    inet6 2001:db8::10/64 scope global\n",
			want: true,
		},
		{
			name: "IPv6 address suffix before slash does not match",
			vip:  "2001:db8::1",
			out:  "2: ens18    inet6 2001:db8:2001:db8::1/64 scope global\n",
			want: false,
		},
		{
			name: "IPv6 substring does not match",
			vip:  "2001:db8::10",
			out:  "2: ens18    inet6 2001:db8::100/64 scope global\n",
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			exec.Register("ip", platform.CmdResult{ExitCode: 0, Stdout: tc.out}, nil)
			p := New(platform.NewDebianProvider("debian", "12", exec), exec, nil, Paths{})
			spec := validSpec()
			spec.VIP = tc.vip

			got := p.vipHeld(context.Background(), spec)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestBootstrap_Validation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Spec)
	}{
		{"no cluster id", func(s *Spec) { s.ClusterID = "" }},
		{"version metacharacter", func(s *Spec) { s.Version = "2.2;rm" }},
		{"vip empty", func(s *Spec) { s.VIP = "" }},
		{"vip not an ip", func(s *Spec) { s.VIP = "not-an-ip" }},
		{"interface injection", func(s *Spec) { s.Interface = "ens18\n}" }},
		{"vrid zero", func(s *Spec) { s.VirtualRouterID = 0 }},
		{"vrid too large", func(s *Spec) { s.VirtualRouterID = 256 }},
		{"priority zero", func(s *Spec) { s.Priority = 0 }},
		{"priority too large", func(s *Spec) { s.Priority = 255 }},
		{"auth empty", func(s *Spec) { s.AuthPass = "" }},
		{"auth whitespace", func(s *Spec) { s.AuthPass = "a b" }},
		{"auth brace", func(s *Spec) { s.AuthPass = "a}b" }},
		{"auth longer than keepalived pass limit", func(s *Spec) { s.AuthPass = "s3cr3tpw9" }},
		{"check port bad", func(s *Spec) { s.CheckPort = 70000 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := healthyExec(t)
			p, _ := newTestProvisioner(t, exec, true, true)
			spec := validSpec()
			tc.mutate(&spec)
			_, err := p.Bootstrap(context.Background(), spec)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidSpec)
		})
	}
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
