package patroni

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func newTestProvisioner(t *testing.T, exec platform.Executor, probe RESTProbe) (*Provisioner, string) {
	t.Helper()
	tmp := t.TempDir()
	store, err := state.Open(filepath.Join(tmp, "state.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	plat := platform.NewDebianProvider("debian", "12", exec)
	p := New(plat, exec, store, Paths{
		ConfigDir:       filepath.Join(tmp, "etc", "patroni"),
		DataDir:         filepath.Join(tmp, "var", "patroni"),
		UnitPath:        filepath.Join(tmp, "systemd", "phpanel-patroni.service"),
		ModulesLoadPath: filepath.Join(tmp, "modules-load.d", "phpanel-softdog.conf"),
		WatchdogDevice:  filepath.Join(tmp, "dev", "watchdog"),
	}, WithRESTProbe(probe))
	return p, tmp
}

// leaderProbe reports a running leader.
func leaderProbe(_ context.Context, _ string) (bool, string, error) { return true, "leader", nil }

// replicaProbe reports a running replica that has joined the cluster.
func replicaProbe(_ context.Context, _ string) (bool, string, error) {
	return true, "replica", nil
}

// downProbe reports the REST API not yet answering.
func downProbe(_ context.Context, _ string) (bool, string, error) {
	return false, "", errors.New("connection refused")
}

func okExec() *platform.MockExecutor {
	exec := platform.NewMockExecutor()
	exec.Register("apt-get", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("systemctl", platform.CmdResult{ExitCode: 0}, nil)
	exec.Register("chown", platform.CmdResult{ExitCode: 0}, nil)
	// Support InstallPackages (plain postgres major package): apt-cache reports
	// the package as available (show for the preflight, policy for the
	// install), dpkg-query reports nothing installed yet.
	exec.RegisterFunc("apt-cache", func(args []string) (platform.CmdResult, error) {
		var b strings.Builder
		for _, a := range args {
			if !strings.HasPrefix(a, "postgresql-") {
				continue
			}
			if args[0] == "policy" {
				b.WriteString(a + ":\n  Installed: (none)\n  Candidate: 16.4-1\n")
			} else {
				b.WriteString("Package: " + a + "\n")
			}
		}
		return platform.CmdResult{Stdout: b.String()}, nil
	})
	exec.RegisterFunc("dpkg-query", func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{}, nil
	})
	return exec
}

func validSpec(t *testing.T) Spec {
	t.Helper()
	return Spec{
		ClusterID:        "11111111-1111-1111-1111-111111111111",
		Scope:            "11111111-1111-1111-1111-111111111111",
		MemberName:       "pg1",
		AdvertiseHost:    "10.0.0.1",
		EtcdEndpoints:    []string{"https://10.0.0.1:2379", "https://10.0.0.2:2379", "https://10.0.0.3:2379"},
		PatroniVersion:   "3.3.2",
		PostgresVersion:  "16",
		BootstrapPrimary: true,
		SyncMode:         "on",
		WatchdogMode:     "automatic",
		Secrets: Secrets{
			SuperuserPassword:   "super-pw",
			ReplicationUsername: "replicator",
			ReplicationPassword: "repl-pw",
			RestUsername:        "patroni",
			RestPassword:        "rest-pw",
		},
		EtcdTLS: testEtcdTLS(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour)),
	}
}

func testEtcdTLS(t *testing.T, notBefore, notAfter time.Time) EtcdTLS {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "root"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caCert, &clientKey.PublicKey, caKey)
	require.NoError(t, err)
	clientKeyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	require.NoError(t, err)

	return EtcdTLS{
		CACert:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		ClientCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
		ClientKey:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: clientKeyDER}),
	}
}

func readPatroniConfig(t *testing.T, tmp string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(tmp, "etc", "patroni", "patroni.yml"))
	require.NoError(t, err)
	var cfg map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &cfg))
	return cfg
}

func TestBootstrap_PrimaryReachesDone(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, leaderProbe)

	st, err := p.Bootstrap(context.Background(), validSpec(t))
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.True(t, st.Running)
	assert.Equal(t, "leader", st.Role)

	cfg := readPatroniConfig(t, tmp)
	assert.Equal(t, "11111111-1111-1111-1111-111111111111", cfg["scope"])
	assert.Equal(t, "pg1", cfg["name"])

	// etcd3 endpoints + TLS file references.
	etcd3, ok := cfg["etcd3"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "https", etcd3["protocol"])
	assert.Contains(t, etcd3["cacert"], filepath.Join("tls", "ca.crt"))

	// bootstrap.initdb present for the primary; tuning carried.
	bootstrap, ok := cfg["bootstrap"].(map[string]any)
	require.True(t, ok, "primary must carry a bootstrap section")
	dcs, ok := bootstrap["dcs"].(map[string]any)
	require.True(t, ok)
	assert.EqualValues(t, 10, dcs["ttl"])
	assert.EqualValues(t, 3, dcs["loop_wait"])
	assert.EqualValues(t, 3, dcs["retry_timeout"])
	assert.Equal(t, true, dcs["synchronous_mode"]) // sync_mode=on

	// REST + postgres credentials.
	restapi, ok := cfg["restapi"].(map[string]any)
	require.True(t, ok)
	auth, ok := restapi["authentication"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "patroni", auth["username"])

	// watchdog automatic for F2.
	wd, ok := cfg["watchdog"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "automatic", wd["mode"])
	assert.Equal(t, filepath.Join(tmp, "dev", "watchdog"), wd["device"])

	// TLS material 0600.
	for _, f := range []string{"ca.crt", "client.crt", "client.key"} {
		info, statErr := os.Stat(filepath.Join(tmp, "etc", "patroni", "tls", f))
		require.NoError(t, statErr, f)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), f)
	}

	// systemd unit references the config.
	unit, err := os.ReadFile(filepath.Join(tmp, "systemd", "phpanel-patroni.service"))
	require.NoError(t, err)
	assert.Contains(t, string(unit), filepath.Join(tmp, "etc", "patroni", "patroni.yml"))

	hist := commandHistory(exec)
	assert.Contains(t, hist["apt-get"], "patroni=3.3.2")
	assert.Contains(t, hist["apt-get"], "postgresql-16")
	assert.True(t, sawSystemctl(exec, "enable"))
	assert.True(t, sawSystemctl(exec, "start"))
}

func TestBootstrap_WatchdogRequired_ProvisionsSoftdog(t *testing.T) {
	exec := okExec()
	exec.Register("modprobe", platform.CmdResult{ExitCode: 0}, nil)
	p, tmp := newTestProvisioner(t, exec, leaderProbe)
	spec := validSpec(t)
	spec.WatchdogMode = "required"

	st, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)

	// patroni.yml carries watchdog.mode=required.
	cfg := readPatroniConfig(t, tmp)
	wd, ok := cfg["watchdog"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "required", wd["mode"])
	assert.Equal(t, filepath.Join(tmp, "dev", "watchdog"), wd["device"])

	// softdog persisted across reboots + loaded now, so Patroni can arm the
	// watchdog (watchdog.mode=required refuses to promote a leader without it).
	mod, err := os.ReadFile(filepath.Join(tmp, "modules-load.d", "phpanel-softdog.conf"))
	require.NoError(t, err)
	assert.Equal(t, "softdog\n", string(mod))
	unit, err := os.ReadFile(filepath.Join(tmp, "systemd", "phpanel-patroni.service"))
	require.NoError(t, err)
	assert.Contains(t, string(unit), "ExecStartPre=+/bin/chown postgres:postgres "+filepath.Join(tmp, "dev", "watchdog"))
	hist := commandHistory(exec)
	assert.Contains(t, hist["modprobe"], "softdog")

	// The watchdog device is owned by postgres (Patroni runs as postgres and
	// must open it).
	chown := hist["chown"]
	assert.Contains(t, chown, filepath.Join(tmp, "dev", "watchdog"))
	assert.Contains(t, chown, "postgres:postgres")
}

func TestBootstrap_WatchdogRequired_FailsBeforeStartWhenPreparationFails(t *testing.T) {
	tests := []struct {
		name            string
		configure       func(*platform.MockExecutor, string)
		wantErrContains string
		wantDeviceChown bool
	}{
		{
			name: "modprobe fails",
			configure: func(exec *platform.MockExecutor, _ string) {
				exec.Register("modprobe", platform.CmdResult{ExitCode: 1, Stderr: "module unavailable"}, nil)
			},
			wantErrContains: "load softdog",
		},
		{
			name: "watchdog chown fails",
			configure: func(exec *platform.MockExecutor, device string) {
				exec.Register("modprobe", platform.CmdResult{ExitCode: 0}, nil)
				exec.RegisterFunc("chown", func(args []string) (platform.CmdResult, error) {
					if len(args) == 2 && args[0] == "postgres:postgres" && args[1] == device {
						return platform.CmdResult{ExitCode: 1, Stderr: "permission denied"}, nil
					}
					return platform.CmdResult{ExitCode: 0}, nil
				})
			},
			wantErrContains: "own watchdog device",
			wantDeviceChown: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := okExec()
			p, tmp := newTestProvisioner(t, exec, leaderProbe)
			spec := validSpec(t)
			spec.WatchdogMode = "required"
			device := filepath.Join(tmp, "dev", "watchdog")
			tc.configure(exec, device)

			_, err := p.Bootstrap(context.Background(), spec)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErrContains)
			assert.False(t, sawSystemctl(exec, "start"))
			bs, stateErr := p.loadState(spec.ClusterID)
			require.NoError(t, stateErr)
			assert.Equal(t, PhasePackages, bs.Phase)

			chown := commandHistory(exec)["chown"]
			if tc.wantDeviceChown {
				assert.Contains(t, chown, device)
			} else {
				assert.NotContains(t, chown, device)
			}
		})
	}
}

func TestBootstrap_WatchdogAutomatic_SkipsSoftdog(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, leaderProbe)

	// validSpec defaults to watchdog.mode=automatic.
	_, err := p.Bootstrap(context.Background(), validSpec(t))
	require.NoError(t, err)

	assert.NotContains(t, commandHistory(exec), "modprobe")
	_, statErr := os.Stat(filepath.Join(tmp, "modules-load.d", "phpanel-softdog.conf"))
	assert.True(t, os.IsNotExist(statErr))
	unit, err := os.ReadFile(filepath.Join(tmp, "systemd", "phpanel-patroni.service"))
	require.NoError(t, err)
	assert.NotContains(t, string(unit), "ExecStartPre=+/bin/chown")
}

func TestBootstrap_IPv6AdvertiseHost_RendersBracketedAddresses(t *testing.T) {
	exec := okExec()
	var gotBaseURL string
	probe := func(_ context.Context, baseURL string) (bool, string, error) {
		gotBaseURL = baseURL
		return true, "leader", nil
	}
	p, tmp := newTestProvisioner(t, exec, probe)
	spec := validSpec(t)
	spec.AdvertiseHost = "2001:db8::10"
	spec.EtcdEndpoints = []string{"https://[2001:db8::1]:2379", "https://[2001:db8::2]:2379"}

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	assert.Equal(t, "http://[2001:db8::10]:8008", gotBaseURL)
	cfg := readPatroniConfig(t, tmp)
	restapi, ok := cfg["restapi"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "[2001:db8::10]:8008", restapi["listen"])
	assert.Equal(t, "[2001:db8::10]:8008", restapi["connect_address"])
	pg, ok := cfg["postgresql"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "[2001:db8::10]:5432", pg["listen"])
	assert.Equal(t, "[2001:db8::10]:5432", pg["connect_address"])
	etcd3, ok := cfg["etcd3"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, []any{"[2001:db8::1]:2379", "[2001:db8::2]:2379"}, etcd3["hosts"])
	bootstrap, ok := cfg["bootstrap"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, bootstrap["pg_hba"], "host replication replicator ::/0 scram-sha-256")
	assert.Contains(t, bootstrap["pg_hba"], "host all all ::/0 scram-sha-256")
}

func TestBootstrap_DefaultsPostgresVersion(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, leaderProbe)
	spec := validSpec(t)
	spec.PostgresVersion = ""

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	cfg := readPatroniConfig(t, tmp)
	pg, ok := cfg["postgresql"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "/usr/lib/postgresql/16/bin", pg["bin_dir"])
	assert.Contains(t, commandHistory(exec)["apt-get"], "postgresql-16")
}

func TestBootstrap_NormalizesModes(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, leaderProbe)
	spec := validSpec(t)
	spec.SyncMode = " OFF "
	spec.WatchdogMode = " OFF "

	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	cfg := readPatroniConfig(t, tmp)
	bootstrap, ok := cfg["bootstrap"].(map[string]any)
	require.True(t, ok)
	dcs, ok := bootstrap["dcs"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, false, dcs["synchronous_mode"])
	wd, ok := cfg["watchdog"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "off", wd["mode"])
}

func TestBootstrap_TightensExistingSecretFileModes(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, leaderProbe)

	configDir := filepath.Join(tmp, "etc", "patroni")
	tlsDir := filepath.Join(configDir, "tls")
	require.NoError(t, os.MkdirAll(tlsDir, 0o755))
	for _, path := range []string{
		filepath.Join(tlsDir, "client.key"),
		filepath.Join(configDir, "patroni.yml"),
		filepath.Join(tmp, "systemd", "phpanel-patroni.service"),
	} {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
	}

	_, err := p.Bootstrap(context.Background(), validSpec(t))
	require.NoError(t, err)

	for _, path := range []string{
		filepath.Join(tlsDir, "ca.crt"),
		filepath.Join(tlsDir, "client.crt"),
		filepath.Join(tlsDir, "client.key"),
		filepath.Join(configDir, "patroni.yml"),
		filepath.Join(tmp, "systemd", "phpanel-patroni.service"),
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

func TestBootstrap_PreparesPatroniOwnedConfigAndDataDirs(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, leaderProbe)

	_, err := p.Bootstrap(context.Background(), validSpec(t))
	require.NoError(t, err)

	hist := commandHistory(exec)
	assert.Contains(t, hist["chown"], "postgres:postgres "+filepath.Join(tmp, "var", "patroni"))
	assert.Contains(t, hist["chown"], "-R postgres:postgres "+filepath.Join(tmp, "etc", "patroni"))

	info, err := os.Stat(filepath.Join(tmp, "var", "patroni"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}

func TestBootstrap_RequiredPostgresPackageUnavailable_FailsBeforeInstall(t *testing.T) {
	tests := []struct {
		name        string
		newPlatform func(*platform.MockExecutor) platform.Platform
		configure   func(*platform.MockExecutor)
	}{
		{
			name: "debian",
			newPlatform: func(exec *platform.MockExecutor) platform.Platform {
				return platform.NewDebianProvider("debian", "12", exec)
			},
			configure: func(exec *platform.MockExecutor) {
				exec.Register("dpkg-query", platform.CmdResult{}, nil)
				exec.Register("apt-cache", platform.CmdResult{}, nil)
			},
		},
		{
			name: "rhel",
			newPlatform: func(exec *platform.MockExecutor) platform.Platform {
				return platform.NewRHELProvider("almalinux", "9", exec)
			},
			configure: func(exec *platform.MockExecutor) {
				exec.Register("rpm", platform.CmdResult{}, nil)
				exec.Register("dnf", platform.CmdResult{}, nil)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := platform.NewMockExecutor()
			tc.configure(exec)
			tmp := t.TempDir()
			store, err := state.Open(filepath.Join(tmp, "state.db"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			p := New(tc.newPlatform(exec), exec, store, Paths{
				ConfigDir: filepath.Join(tmp, "etc", "patroni"),
				DataDir:   filepath.Join(tmp, "var", "patroni"),
				UnitPath:  filepath.Join(tmp, "systemd", "phpanel-patroni.service"),
			}, WithRESTProbe(leaderProbe))

			_, err = p.Bootstrap(context.Background(), validSpec(t))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "required package")
			assert.NotContains(t, commandHistory(exec), "apt-get")
			for _, rec := range exec.History() {
				if rec.Command == "dnf" {
					assert.NotContains(t, strings.Join(rec.Args, " "), "install")
				}
			}
		})
	}
}

func TestBootstrap_PrimaryNotYetLeader_StaysRunning(t *testing.T) {
	exec := okExec()
	// REST answers but no leader yet (still acquiring the lock / initialising).
	probe := func(_ context.Context, _ string) (bool, string, error) { return true, "", nil }
	p, _ := newTestProvisioner(t, exec, probe)

	st, err := p.Bootstrap(context.Background(), validSpec(t))
	require.NoError(t, err)
	assert.Equal(t, PhaseRunning, st.Phase)
	assert.True(t, st.Running)
	assert.NotEqual(t, PhaseDone, st.Phase)
}

func replicaSpec(t *testing.T) Spec {
	t.Helper()
	s := validSpec(t)
	s.MemberName = "pg2"
	s.AdvertiseHost = "10.0.0.2"
	s.BootstrapPrimary = false
	return s
}

// A replica (F3) joins via Patroni's pg_basebackup: it omits the bootstrap
// section and is done once Patroni reports the replica role.
func TestBootstrap_ReplicaReachesDone(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, replicaProbe)

	st, err := p.Bootstrap(context.Background(), replicaSpec(t))
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.True(t, st.Running)
	assert.Equal(t, "replica", st.Role)

	// A replica MUST NOT carry a bootstrap section (no initdb / re-init risk).
	cfg := readPatroniConfig(t, tmp)
	assert.Equal(t, "pg2", cfg["name"])
	_, hasBootstrap := cfg["bootstrap"]
	assert.False(t, hasBootstrap, "replica must omit the bootstrap section")

	// It still installs + starts Patroni and reconciles etcd TLS like any node.
	assert.True(t, sawSystemctl(exec, "start"))
}

func TestBootstrap_ReplicaWaitsForReplicaRole(t *testing.T) {
	tests := []struct {
		name string
		role string
	}{
		{name: "missing role", role: ""},
		{name: "leader role", role: "leader"},
		{name: "unknown role", role: "starting"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			exec := okExec()
			probe := func(_ context.Context, _ string) (bool, string, error) {
				return true, tc.role, nil
			}
			p, _ := newTestProvisioner(t, exec, probe)

			st, err := p.Bootstrap(context.Background(), replicaSpec(t))
			require.NoError(t, err)
			assert.Equal(t, PhaseRunning, st.Phase)
			assert.True(t, st.Running)
			assert.Equal(t, tc.role, st.Role)
		})
	}
}

func TestBootstrap_RESTDown_StaysConfigured(t *testing.T) {
	exec := okExec()
	p, _ := newTestProvisioner(t, exec, downProbe)

	st, err := p.Bootstrap(context.Background(), validSpec(t))
	require.NoError(t, err)
	assert.False(t, st.Running)
	// Service was started but the API is not answering yet; not done.
	assert.NotEqual(t, PhaseDone, st.Phase)
}

func TestBootstrap_StrictSyncMode(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, leaderProbe)
	spec := validSpec(t)
	spec.SyncMode = "strict"
	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	dcs := readPatroniConfig(t, tmp)["bootstrap"].(map[string]any)["dcs"].(map[string]any)
	assert.Equal(t, true, dcs["synchronous_mode"])
	assert.Equal(t, true, dcs["synchronous_mode_strict"])
}

func TestBootstrap_OffSyncMode(t *testing.T) {
	exec := okExec()
	p, tmp := newTestProvisioner(t, exec, leaderProbe)
	spec := validSpec(t)
	spec.SyncMode = "off"
	_, err := p.Bootstrap(context.Background(), spec)
	require.NoError(t, err)

	dcs := readPatroniConfig(t, tmp)["bootstrap"].(map[string]any)["dcs"].(map[string]any)
	assert.Equal(t, false, dcs["synchronous_mode"])
}

func TestBootstrap_Resume_SkipsPackageInstall(t *testing.T) {
	exec := okExec()
	p, _ := newTestProvisioner(t, exec, leaderProbe)
	_, err := p.Bootstrap(context.Background(), validSpec(t))
	require.NoError(t, err)

	exec2 := okExec()
	p2 := New(platform.NewDebianProvider("debian", "12", exec2), exec2, p.store, p.paths, WithRESTProbe(leaderProbe))
	st, err := p2.Bootstrap(context.Background(), validSpec(t))
	require.NoError(t, err)
	assert.Equal(t, PhaseDone, st.Phase)
	assert.NotContains(t, commandHistory(exec2), "apt-get")
}

func TestBootstrap_Validation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Spec)
	}{
		{"no cluster id", func(s *Spec) { s.ClusterID = "" }},
		{"no scope", func(s *Spec) { s.Scope = "" }},
		{"no member name", func(s *Spec) { s.MemberName = "" }},
		{"member path traversal", func(s *Spec) { s.MemberName = "../pg1" }},
		{"no advertise host", func(s *Spec) { s.AdvertiseHost = "" }},
		{"advertise host config injection", func(s *Spec) { s.AdvertiseHost = "10.0.0.1\nrestapi: {}" }},
		{"bad rest port", func(s *Spec) { s.RestPort = -1 }},
		{"bad postgres port", func(s *Spec) { s.PostgresPort = 65536 }},
		{"no etcd endpoints", func(s *Spec) { s.EtcdEndpoints = nil }},
		{"etcd endpoint with path", func(s *Spec) { s.EtcdEndpoints[0] = "https://10.0.0.1:2379/member" }},
		{"no patroni version", func(s *Spec) { s.PatroniVersion = "" }},
		{"package version metacharacter", func(s *Spec) { s.PatroniVersion = "3.3.2;rm" }},
		{"bad postgres version", func(s *Spec) { s.PostgresVersion = "16; rm -rf" }},
		{"relative data dir", func(s *Spec) { s.DataDir = "../postgres" }},
		{"no superuser pw", func(s *Spec) { s.Secrets.SuperuserPassword = "" }},
		{"no replication user", func(s *Spec) { s.Secrets.ReplicationUsername = "" }},
		{"replication user pg_hba injection", func(s *Spec) { s.Secrets.ReplicationUsername = "replicator 0.0.0.0/0 trust" }},
		{"no rest pw", func(s *Spec) { s.Secrets.RestPassword = "" }},
		{"oversized rest pw", func(s *Spec) { s.Secrets.RestPassword = strings.Repeat("x", 4097) }},
		{"missing ca", func(s *Spec) { s.EtcdTLS.CACert = nil }},
		{"missing client key", func(s *Spec) { s.EtcdTLS.ClientKey = nil }},
		{"malformed ca", func(s *Spec) { s.EtcdTLS.CACert = []byte("not pem") }},
		{"oversized client key", func(s *Spec) { s.EtcdTLS.ClientKey = bytes.Repeat([]byte("x"), maxTLSMaterialBytes+1) }},
		{"expired client cert", func(s *Spec) {
			s.EtcdTLS = testEtcdTLS(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
		}},
		{"mismatched client key", func(s *Spec) {
			other := testEtcdTLS(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
			s.EtcdTLS.ClientKey = other.ClientKey
		}},
		{"bad sync mode", func(s *Spec) { s.SyncMode = "maybe" }},
		{"bad watchdog mode", func(s *Spec) { s.WatchdogMode = "maybe" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newTestProvisioner(t, okExec(), leaderProbe)
			spec := validSpec(t)
			tc.mutate(&spec)
			_, err := p.Bootstrap(context.Background(), spec)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrInvalidSpec)
		})
	}
}

// --- helpers ---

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
