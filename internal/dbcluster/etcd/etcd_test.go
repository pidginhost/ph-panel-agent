package etcd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// newTestProvisioner wires a Provisioner against a Debian platform backed by
// the given mock executor (so package + systemctl calls are recorded) and a
// real bbolt state store under a temp dir. Config/data/unit paths are pinned
// into tmp so tests never touch the host filesystem.
func newTestProvisioner(t *testing.T, exec platform.Executor) (*Provisioner, string) {
	t.Helper()
	tmp := t.TempDir()
	store, err := state.Open(filepath.Join(tmp, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	plat := platform.NewDebianProvider("debian", "12", exec)
	p := New(plat, exec, store, Paths{
		ConfigDir: filepath.Join(tmp, "etc", "etcd"),
		DataDir:   filepath.Join(tmp, "var", "etcd"),
		UnitPath:  filepath.Join(tmp, "systemd", "phpanel-etcd.service"),
	})
	return p, tmp
}

func healthyExec(t *testing.T) *platform.MockExecutor {
	t.Helper()
	exec := platform.NewMockExecutor()
	exec.Register("apt-get", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("systemctl", platform.CmdResult{ExitCode: 0}, nil)
	exec.RegisterFunc("etcdctl", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stdout: "https://h1:2379 is healthy: successfully committed proposal", ExitCode: 0}, nil
	})
	return exec
}

func validSpec() Spec {
	return Spec{
		ClusterID:     "11111111-1111-1111-1111-111111111111",
		MemberName:    "m1",
		AdvertiseHost: "10.0.0.1",
		InitialCluster: []Peer{
			{Name: "m1", PeerURL: "https://10.0.0.1:2380"},
			{Name: "m2", PeerURL: "https://10.0.0.2:2380"},
			{Name: "m3", PeerURL: "https://10.0.0.3:2380"},
		},
		ClusterToken: "tok-abc",
		Version:      "3.5.16",
		TLS: TLSMaterial{
			CACert:     []byte("CA-PEM"),
			ServerCert: []byte("SRV-PEM"),
			ServerKey:  []byte("SRV-KEY"),
			ClientCert: []byte("CLI-PEM"),
			ClientKey:  []byte("CLI-KEY"),
		},
	}
}

func TestBootstrap_FreshMember_ReachesDone(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec)

	st, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.True(t, st.Healthy)

	// A genuinely fresh member is configured with initial-cluster-state: new
	// for its first formation. The persisted state flips to "existing" for
	// the next reconcile, but the on-disk config etcd just read is left as-is
	// (etcd ignores the flag once its data dir is populated).
	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "etcd", "etcd.conf.yml"))
	require.NoError(t, err)
	cfgStr := string(cfg)
	assert.Contains(t, cfgStr, "name: m1")
	assert.Contains(t, cfgStr, "initial-cluster-state: new")
	assert.Contains(t, cfgStr, "initial-cluster-token: tok-abc")
	assert.Contains(t, cfgStr, "m1=https://10.0.0.1:2380,m2=https://10.0.0.2:2380,m3=https://10.0.0.3:2380")
	assert.Contains(t, cfgStr, "initial-advertise-peer-urls: https://10.0.0.1:2380")
	assert.Contains(t, cfgStr, "advertise-client-urls: https://10.0.0.1:2379")
	assert.Contains(t, cfgStr, "client-cert-auth: true")

	// TLS material written 0600 root-only.
	for _, f := range []string{"ca.crt", "server.crt", "server.key", "client.crt", "client.key"} {
		path := filepath.Join(tmp, "etc", "etcd", "tls", "m1", f)
		info, statErr := os.Stat(path)
		require.NoError(t, statErr, f)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), f)
	}

	// systemd unit written + service enabled and started.
	unit, err := os.ReadFile(filepath.Join(tmp, "systemd", "phpanel-etcd.service"))
	require.NoError(t, err)
	assert.Contains(t, string(unit), "--config-file="+filepath.Join(tmp, "etc", "etcd", "etcd.conf.yml"))

	hist := commandHistory(exec)
	assert.Contains(t, hist["apt-get"], "etcd-server=3.5.16")
	assert.True(t, sawSystemctl(exec, "daemon-reload"))
	assert.True(t, sawSystemctl(exec, "enable"))
	assert.True(t, sawSystemctl(exec, "start"))
}

func TestBootstrap_IPv6AdvertiseHost_RendersBracketedURLs(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec)
	spec := validSpec()
	spec.AdvertiseHost = "2001:db8::10"
	spec.InitialCluster = []Peer{
		{Name: "m1", PeerURL: "https://[2001:db8::10]:2380"},
		{Name: "m2", PeerURL: "https://[2001:db8::11]:2380"},
	}

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "etcd", "etcd.conf.yml"))
	require.NoError(t, err)
	cfgStr := string(cfg)
	assert.Contains(t, cfgStr, "initial-advertise-peer-urls: https://[2001:db8::10]:2380")
	assert.Contains(t, cfgStr, "listen-peer-urls: https://[2001:db8::10]:2380")
	assert.Contains(t, cfgStr, "advertise-client-urls: https://[2001:db8::10]:2379")
	assert.Contains(t, cfgStr, "listen-client-urls: https://[2001:db8::10]:2379,https://127.0.0.1:2379")

	require.NotEmpty(t, exec.History())
	assert.Contains(t, commandHistory(exec)["etcdctl"], "--endpoints=https://[2001:db8::10]:2379")
}

func TestBootstrap_ConfigEscapesYamlScalars(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec)
	spec := validSpec()
	spec.ClusterToken = "tok # not a yaml comment"

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "etcd", "etcd.conf.yml"))
	require.NoError(t, err)
	var parsed map[string]any
	require.NoError(t, yaml.Unmarshal(cfg, &parsed))
	assert.Equal(t, spec.ClusterToken, parsed["initial-cluster-token"])
}

func TestBootstrap_ETCDCTLAPIOverridesInheritedEnvironment(t *testing.T) {
	t.Setenv("ETCDCTL_API", "2")
	t.Setenv("ETCDCTL_ENDPOINTS", "https://wrong:2379")
	t.Setenv("SECRET_TOKEN", "do-not-forward")
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec)

	_, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)

	var got []string
	for _, rec := range exec.History() {
		if rec.Command != "etcdctl" {
			continue
		}
		got = rec.Env
	}
	assert.Equal(t, []string{"ETCDCTL_API=3"}, got)
}

func TestBootstrap_TightensExistingSecretFileModes(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec)

	configDir := filepath.Join(tmp, "etc", "etcd")
	tlsDir := filepath.Join(configDir, "tls", "m1")
	require.NoError(t, os.MkdirAll(tlsDir, 0o755))

	for _, path := range []string{
		filepath.Join(tlsDir, "server.key"),
		filepath.Join(configDir, "etcd.conf.yml"),
		filepath.Join(tmp, "systemd", "phpanel-etcd.service"),
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
	}

	_, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)

	for _, path := range []string{
		filepath.Join(tlsDir, "ca.crt"),
		filepath.Join(tlsDir, "server.crt"),
		filepath.Join(tlsDir, "server.key"),
		filepath.Join(tlsDir, "client.crt"),
		filepath.Join(tlsDir, "client.key"),
		filepath.Join(configDir, "etcd.conf.yml"),
		filepath.Join(tmp, "systemd", "phpanel-etcd.service"),
	} {
		info, statErr := os.Stat(path)
		require.NoError(t, statErr, path)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), path)
	}

	for _, path := range []string{configDir, tlsDir} {
		info, statErr := os.Stat(path)
		require.NoError(t, statErr, path)
		assert.Equal(t, os.FileMode(0o700), info.Mode().Perm(), path)
	}
}

func TestBootstrap_NoQuorumYet_StaysEtcdUp(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("apt-get", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("systemctl", platform.CmdResult{ExitCode: 0}, nil)
	exec.RegisterFunc("etcdctl", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stderr: "context deadline exceeded", ExitCode: 1}, nil
	})
	p, _ := newTestProvisioner(t, exec)

	st, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseEtcdUp, st.Phase)
	assert.False(t, st.Healthy)
}

func TestBootstrap_ExistingDataDir_NeverReinitialises(t *testing.T) {
	exec := healthyExec(t)
	p, tmp := newTestProvisioner(t, exec)

	// Pre-seed a populated member directory: a real etcd writes member/.
	memberDir := filepath.Join(tmp, "var", "etcd", "m1", "member")
	require.NoError(t, os.MkdirAll(memberDir, 0o700))
	sentinel := filepath.Join(memberDir, "snap")
	require.NoError(t, os.WriteFile(sentinel, []byte("keep"), 0o600))

	st, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)

	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "etcd", "etcd.conf.yml"))
	require.NoError(t, err)
	assert.Contains(t, string(cfg), "initial-cluster-state: existing")

	// The populated dir is untouched (no wipe).
	body, err := os.ReadFile(sentinel)
	require.NoError(t, err)
	assert.Equal(t, "keep", string(body))
}

func TestBootstrap_StartFailureWithPopulatedDataDirPersistsExistingState(t *testing.T) {
	exec := platform.NewMockExecutor()
	exec.Register("apt-get", platform.CmdResult{ExitCode: 0}, nil)
	p, tmp := newTestProvisioner(t, exec)
	spec := validSpec()
	// etcd already initialised this member's data dir on an earlier attempt
	// (it writes member/), so the member must never be re-initialised even
	// though the service start now fails. Pre-creating the directory keeps
	// the populated-state check independent of executor timing.
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "var", "etcd", spec.MemberName, "member"), 0o700))
	exec.RegisterFunc("systemctl", func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "start" {
			return platform.CmdResult{ExitCode: 1, Stderr: "start timeout"}, nil
		}
		return platform.CmdResult{ExitCode: 0}, nil
	})

	_, err := p.Bootstrap(context.Background(), spec)
	require.Error(t, err)

	bs, err := p.loadState(spec.ClusterID)
	require.NoError(t, err)
	assert.Equal(t, clusterExistingState, bs.InitialClusterState)
	cfg, err := os.ReadFile(filepath.Join(tmp, "etc", "etcd", "etcd.conf.yml"))
	require.NoError(t, err)
	assert.Contains(t, string(cfg), "initial-cluster-state: existing")

	exec2 := healthyExec(t)
	p2 := New(platform.NewDebianProvider("debian", "12", exec2), exec2, p.store, p.paths)
	st, err := p2.Bootstrap(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)

	cfg, err = os.ReadFile(filepath.Join(tmp, "etc", "etcd", "etcd.conf.yml"))
	require.NoError(t, err)
	assert.Contains(t, string(cfg), "initial-cluster-state: existing")
}

func TestBootstrap_Resume_SkipsPackageInstall(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec)

	// First call reaches done.
	_, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)

	// Second call: a fresh executor proves no apt-get runs on resume.
	exec2 := healthyExec(t)
	p2 := New(platform.NewDebianProvider("debian", "12", exec2), exec2, p.store, p.paths)
	st, err := p2.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.NotContains(t, commandHistory(exec2), "apt-get")
}

func TestBootstrap_RejectsPersistedMemberMismatch(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec)

	_, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)

	spec := validSpec()
	spec.MemberName = "m2"
	spec.AdvertiseHost = "10.0.0.2"
	_, err = p.Bootstrap(context.Background(), spec)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "member mismatch")
}

func TestBootstrap_PersistsExistingStateAfterStart(t *testing.T) {
	exec := healthyExec(t)
	p, _ := newTestProvisioner(t, exec)
	_, err := p.Bootstrap(context.Background(), validSpec())
	require.NoError(t, err)

	bs, err := p.loadState(validSpec().ClusterID)
	require.NoError(t, err)
	assert.Equal(t, "existing", bs.InitialClusterState)
	assert.Equal(t, PhaseDone, bs.Phase)
}

func TestBootstrap_Validation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Spec)
	}{
		{"no member name", func(s *Spec) { s.MemberName = "" }},
		{"no advertise host", func(s *Spec) { s.AdvertiseHost = "" }},
		{"no token", func(s *Spec) { s.ClusterToken = "" }},
		{"no version", func(s *Spec) { s.Version = "" }},
		{"empty initial cluster", func(s *Spec) { s.InitialCluster = nil }},
		{"member absent from cluster", func(s *Spec) { s.MemberName = "ghost" }},
		{"member path traversal", func(s *Spec) { s.MemberName = "../m1" }},
		{"peer path traversal", func(s *Spec) { s.InitialCluster[0].Name = "../m1" }},
		{"advertise host config injection", func(s *Spec) { s.AdvertiseHost = "10.0.0.1\nlisten-client-urls: http://0.0.0.0:2379" }},
		{"zero after negative peer port", func(s *Spec) { s.PeerPort = -1 }},
		{"too large client port", func(s *Spec) { s.ClientPort = 65536 }},
		{"relative data dir", func(s *Spec) { s.DataDir = "../etcd" }},
		{"traversal data dir", func(s *Spec) { s.DataDir = "/var/lib/etcd/../escape" }},
		{"package version metacharacter", func(s *Spec) { s.Version = "3.5.16;rm" }},
		{"plaintext peer url", func(s *Spec) { s.InitialCluster[1].PeerURL = "http://10.0.0.2:2380" }},
		{"peer url with path", func(s *Spec) { s.InitialCluster[1].PeerURL = "https://10.0.0.2:2380/member" }},
		{"duplicate peer name", func(s *Spec) { s.InitialCluster[1].Name = "m1" }},
		{"duplicate peer url", func(s *Spec) { s.InitialCluster[1].PeerURL = s.InitialCluster[0].PeerURL }},
		{"self peer url mismatch", func(s *Spec) { s.InitialCluster[0].PeerURL = "https://10.0.0.99:2380" }},
		{"missing ca", func(s *Spec) { s.TLS.CACert = nil }},
		{"missing server key", func(s *Spec) { s.TLS.ServerKey = nil }},
		{"missing client cert", func(s *Spec) { s.TLS.ClientCert = nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := healthyExec(t)
			p, _ := newTestProvisioner(t, exec)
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

// ConfiguredPeerHosts reads back the member list writeConfig renders, so
// host bootstrap can scope the CSM firewall to the other members.
func TestConfiguredPeerHosts(t *testing.T) {
	t.Run("other members of the rendered config", func(t *testing.T) {
		p, _ := newTestProvisioner(t, healthyExec(t))
		require.NoError(t, p.writeConfig(specWithDefaults(validSpec()), clusterNewState))

		hosts, err := ConfiguredPeerHosts(p.paths.ConfigDir)
		require.NoError(t, err)
		assert.Equal(t, []string{"10.0.0.2", "10.0.0.3"}, hosts)
	})

	t.Run("IPv6 and host names are returned as written", func(t *testing.T) {
		p, _ := newTestProvisioner(t, healthyExec(t))
		spec := validSpec()
		spec.AdvertiseHost = "2001:db8::1"
		spec.InitialCluster = []Peer{
			{Name: "m1", PeerURL: "https://[2001:db8::1]:2380"},
			{Name: "m2", PeerURL: "https://[2001:db8::2]:2380"},
			{Name: "m3", PeerURL: "https://db3.example.com:2380"},
		}
		require.NoError(t, p.writeConfig(specWithDefaults(spec), clusterNewState))

		hosts, err := ConfiguredPeerHosts(p.paths.ConfigDir)
		require.NoError(t, err)
		assert.Equal(t, []string{"2001:db8::2", "db3.example.com"}, hosts)
	})

	t.Run("no config yet", func(t *testing.T) {
		hosts, err := ConfiguredPeerHosts(filepath.Join(t.TempDir(), "absent"))
		require.NoError(t, err)
		assert.Nil(t, hosts)
	})

	t.Run("malformed member entry", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(dir, "etcd.conf.yml"),
			[]byte("name: m1\ninitial-cluster: m1=https://10.0.0.1:2380,broken\ninitial-advertise-peer-urls: https://10.0.0.1:2380\n"), 0o600))
		_, err := ConfiguredPeerHosts(dir)
		require.ErrorContains(t, err, "initial-cluster entry")
	})
}
