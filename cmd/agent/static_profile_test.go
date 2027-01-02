package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/dns/knot"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
	"github.com/pidginhost/ph-panel-agent/internal/server"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// staticPanelConfig is what the panel installer needs to write for a static
// node: the profile and the panel block.
const staticPanelConfig = `
profile: "static"
bootstrap:
  token: "t"
  core_ca_fingerprint: "sha256:aa"
control:
  enabled: true
  panel_endpoint: "panel.example.com:9443"
`

func writeAgentConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

// captureDefaultLog returns what fn writes to the default logger.
func captureDefaultLog(t *testing.T, fn func()) string {
	t.Helper()
	var logged bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logged, nil)))
	defer slog.SetDefault(previous)
	fn()
	return logged.String()
}

// applyStaticProfileLogged loads body, applies the profile as run does and
// returns the config with the warnings that were logged.
func applyStaticProfileLogged(t *testing.T, body string) (*config.Config, []string) {
	t.Helper()
	cfg, err := config.Load(writeAgentConfig(t, body))
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())

	logged := captureDefaultLog(t, func() { applyStaticProfile(cfg) })
	var warnings []string
	for _, line := range strings.Split(logged, "\n") {
		if len(line) == 0 {
			continue
		}
		var record struct{ Level, Msg string }
		require.NoError(t, json.Unmarshal([]byte(line), &record))
		assert.Equal(t, "WARN", record.Level)
		warnings = append(warnings, record.Msg)
	}
	return cfg, warnings
}

// assertOnlyStaticServices checks that nothing a static node does not run is
// on. dns is "knot" for a node that names it and empty otherwise.
func assertOnlyStaticServices(t *testing.T, cfg *config.Config, dns string) {
	t.Helper()
	assert.Equal(t, "nginx", cfg.Provisioners.Web)
	assert.Equal(t, dns, cfg.Provisioners.DNS)
	assert.Empty(t, cfg.Provisioners.DB)
	assert.Empty(t, cfg.Provisioners.Mail.SMTP)
	assert.Empty(t, cfg.Provisioners.Mail.IMAP)
	assert.Empty(t, cfg.Provisioners.Mail.Spam)
	assert.False(t, cfg.DAV.Enabled)
	assert.False(t, cfg.DAV.Draft.Enabled)
	assert.False(t, cfg.Apps.Redis.Enabled)
	assert.False(t, cfg.Runtimes.RequireNsjail)
	assert.False(t, cfg.Runtimes.UseCoreScheduling)

	defs := runtimeDefinitions(cfg)
	require.Len(t, defs, 1)
	require.Contains(t, defs, "static")
	for _, version := range defs["static"].Versions {
		assert.Empty(t, version.Packages)
	}
}

func TestStaticProfileTurnsOffTheRest(t *testing.T) {
	t.Run("only the profile and the panel block", func(t *testing.T) {
		loaded, err := config.Load(writeAgentConfig(t, staticPanelConfig))
		require.NoError(t, err)
		require.Equal(t, "knot", loaded.Provisioners.DNS, "the loader still defaults DNS on")
		require.Equal(t, "postfix", loaded.Provisioners.Mail.SMTP)

		cfg, warnings := applyStaticProfileLogged(t, staticPanelConfig)
		assertOnlyStaticServices(t, cfg, "")
		assert.Empty(t, warnings, "nobody asked for the defaults")
		assert.True(t, cfg.Control.Enabled)
	})

	everything := staticPanelConfig + `
provisioners:
  web: " Nginx "
  dns: "knot"
  db: ["mariadb", "postgresql"]
  mail: { smtp: "postfix", imap: "dovecot", spam: "rspamd" }
  security:
    csm: "csm"
dav:
  enabled: true
  draft:
    enabled: true
    imap_tls_server_name: "mail.example.com"
apps:
  redis:
    enabled: true
runtimes:
  require_nsjail: true
  use_core_scheduling: true
`
	t.Run("a file that asks for everything", func(t *testing.T) {
		cfg, warnings := applyStaticProfileLogged(t, everything)
		assertOnlyStaticServices(t, cfg, "knot")
		assert.ElementsMatch(t, []string{
			"static node: ignoring provisioners.db",
			"static node: ignoring provisioners.mail.smtp",
			"static node: ignoring provisioners.mail.imap",
			"static node: ignoring provisioners.mail.spam",
			"static node: ignoring dav.enabled",
			"static node: ignoring dav.draft.enabled",
			"static node: ignoring apps.redis.enabled",
			"static node: ignoring runtimes.require_nsjail",
			"static node: ignoring runtimes.use_core_scheduling",
		}, warnings)
		assert.True(t, cfg.Provisioners.Security.CSMEnabled(), "CSM stays")
	})

	// A file that turns a service off itself asks for nothing.
	t.Run("settings already off", func(t *testing.T) {
		cfg, warnings := applyStaticProfileLogged(t, staticPanelConfig+`
provisioners:
  dns: ""
  db: []
  mail: { smtp: "", imap: "", spam: "" }
dav:
  enabled: false
`)
		assertOnlyStaticServices(t, cfg, "")
		assert.Empty(t, warnings)
	})

	t.Run("no profile changes nothing", func(t *testing.T) {
		cfg, err := config.Load(writeAgentConfig(t, "provisioners:\n  db: [\"mariadb\"]\n"))
		require.NoError(t, err)
		before := *cfg
		applyStaticProfile(cfg)
		assert.Equal(t, before, *cfg)
		assert.Contains(t, runtimeDefinitions(cfg), "php")
	})
}

// DNS is the one service a static node can run besides its sites. The loader
// turns it on by default, so only a file or environment that names it does.
func TestStaticProfileKeepsNamedDNS(t *testing.T) {
	for _, tc := range []struct {
		name, extra, env, want string
	}{
		{name: "not mentioned"},
		{name: "named in the file", extra: "provisioners:\n  dns: \" Knot \"\n", want: "knot"},
		{name: "turned off in the file", extra: "provisioners:\n  dns: \"\"\n"},
		{name: "named in the environment", env: "knot", want: "knot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("PHPANEL_PROVISIONERS__DNS", tc.env)
			}
			cfg, warnings := applyStaticProfileLogged(t, staticPanelConfig+tc.extra)
			assert.Equal(t, tc.want, cfg.Provisioners.DNS)
			assert.Empty(t, warnings)

			caps := hostCapabilities(cfg.Provisioners.Web, cfg.Provisioners.DNS, "debian", cfg.IsStatic(),
				func() bool { return false }, func() bool { return true })
			var units []string
			for _, unit := range configuredServiceHealthUnits(cfg, "debian") {
				units = append(units, unit.Unit)
			}
			assert.Equal(t, tc.want == "knot", slices.Contains(caps, capabilityDNSCluster), "%v", caps)
			assert.Equal(t, tc.want == "knot", slices.Contains(units, "knot"), "%v", units)
		})
	}
}

// What is absent from the file means "on" to the loader. None of it may
// reach the checks that start or report a service.
func TestStaticProfileLeavesNoServiceToStart(t *testing.T) {
	cfg, _ := applyStaticProfileLogged(t, staticPanelConfig+"provisioners:\n  security: { csm: \"csm\" }\n")

	var units []string
	for _, unit := range configuredServiceHealthUnits(cfg, "debian") {
		units = append(units, unit.Name)
	}
	assert.ElementsMatch(t, []string{"nginx", "redis-server", "csm"}, units)
	assert.False(t, shouldManageHostCert(cfg))
	assert.Nil(t, snapshotDraftIndexer(cfg))
	assert.NotContains(t, hostCapabilities(cfg.Provisioners.Web, cfg.Provisioners.DNS, "debian", cfg.IsStatic(),
		func() bool { return false }, func() bool { return true }), capabilityDNSCluster)
	assert.False(t, servesRuntimes(cfg, runtimeDefinitions(cfg)), "no runtime launcher")
}

func TestStaticProfileRegistersNoCron(t *testing.T) {
	for _, tc := range []struct {
		profile string
		want    bool
	}{{"", true}, {"static", false}} {
		t.Run("profile "+tc.profile, func(t *testing.T) {
			cfg := &config.Config{Profile: tc.profile}
			cfg.Tenants.HomeBase = t.TempDir()
			store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			quotaBackend, _ := quota.Select(platform.NewRealExecutor(), cfg.Tenants.HomeBase)

			reg := provisioner.NewRegistry()
			registerAccountProvisioners(reg, cfg, &platform.DebianProvider{}, quotaBackend, store)
			_, err = reg.Get("system")
			require.NoError(t, err)
			_, err = reg.Get("cron")
			assert.Equal(t, tc.want, err == nil)
			assert.Equal(t, tc.want, servesRuntimes(cfg, runtimeDefinitions(cfg)))
		})
	}
}

// Both ways into the binary that read the configuration stop on a profile
// they do not know, before they touch the host.
func TestUnknownProfileStopsEveryCommand(t *testing.T) {
	for name, command := range map[string]func(string) error{
		"run":                run,
		"validate-bootstrap": runBootstrapValidation,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "agent.state")
			err := command(writeAgentConfig(t, "profile: \"statc\"\nstate:\n  path: \""+statePath+"\"\n"))
			require.ErrorContains(t, err, `"statc"`)
			assert.ErrorContains(t, err, `"static"`)
			assert.NoFileExists(t, statePath)
		})
	}
}

// Both of them apply the profile right after reading it, before anything
// decides from the settings it turns off.
func TestEveryCommandAppliesStaticProfile(t *testing.T) {
	// The state path is a directory, so run stops when it opens the store,
	// long before host bootstrap.
	path := writeAgentConfig(t, staticPanelConfig+"provisioners:\n  dns: knot\n  db: [\"mariadb\"]\ncerts_dir: \""+t.TempDir()+
		"\"\nstate:\n  path: \""+t.TempDir()+"\"\n")

	t.Run("run", func(t *testing.T) {
		stubDetectPlatform(t, platform.NewDebianProvider("debian", "13", platform.NewMockExecutor()), nil)
		var err error
		logged := captureDefaultLog(t, func() { err = run(path) })
		require.ErrorContains(t, err, "open state store")
		assert.Contains(t, logged, "static node: ignoring provisioners.db")
	})
	t.Run("validate-bootstrap", func(t *testing.T) {
		cfg, defs, err := bootstrapValidationInput(path)
		require.NoError(t, err)
		assertOnlyStaticServices(t, cfg, "knot")
		assert.Equal(t, runtimeDefinitions(cfg), defs)
	})
}

// What validate-bootstrap checks on the nodes that are not static.
func TestBootstrapValidationInputOfOtherNodes(t *testing.T) {
	cfg, defs, err := bootstrapValidationInput(writeAgentConfig(t, "runtimes:\n  definitions_dir: \""+t.TempDir()+"\"\n"))
	require.NoError(t, err)
	assert.Equal(t, "knot", cfg.Provisioners.DNS)
	assert.Contains(t, defs, "php")

	cfg, defs, err = bootstrapValidationInput(writeAgentConfig(t,
		"provisioners: { system: none, web: \"\", dns: knot, mail: { smtp: \"\", imap: \"\", spam: rspamd } }\n"))
	require.NoError(t, err)
	assert.Empty(t, cfg.Provisioners.Mail.Spam)
	assert.Nil(t, defs)
}

func stubDetectPlatform(t *testing.T, plat platform.Platform, err error) {
	t.Helper()
	previous := detectPlatform
	t.Cleanup(func() { detectPlatform = previous })
	detectPlatform = func() (platform.Platform, error) { return plat, err }
}

// A static node on a distribution that cannot serve its sites stops before it
// uses the registration token or changes the host.
func TestStaticNodeRefusesOtherDistributions(t *testing.T) {
	exec := platform.NewMockExecutor()
	for _, tc := range []struct {
		name    string
		plat    platform.Platform
		goos    string
		wantErr string
	}{
		{"debian", platform.NewDebianProvider("debian", "13", exec), "linux", ""},
		{"ubuntu", platform.NewDebianProvider("ubuntu", "24.04", exec), "linux", ""},
		{"almalinux", platform.NewRHELProvider("almalinux", "10", exec), "linux", "almalinux-10"},
		{"unknown distribution", nil, "linux", "not recognised"},
		{"development on a Mac", nil, "darwin", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.NoError(t, checkStaticHost(&config.Config{}, tc.plat, tc.goos), "a hosting node starts as before")
			err := checkStaticHost(profileConfigs["static"], tc.plat, tc.goos)
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}

	t.Run("run", func(t *testing.T) {
		stubDetectPlatform(t, platform.NewRHELProvider("almalinux", "10", exec), nil)
		dir := t.TempDir()
		statePath := filepath.Join(dir, "agent.state")
		var err error
		captureDefaultLog(t, func() {
			err = run(writeAgentConfig(t, staticPanelConfig+"certs_dir: \""+dir+"\"\nstate:\n  path: \""+statePath+"\"\n"))
		})
		require.ErrorContains(t, err, "Debian or Ubuntu")
		assert.NoFileExists(t, statePath)
		assert.Empty(t, exec.History())
	})
}

func TestStaticNodeRegistersNoRuntimes(t *testing.T) {
	for name, want := range map[string]bool{"static": false, "hosting": true, "DNS-only": false} {
		t.Run(name, func(t *testing.T) {
			cfg := profileConfigs[name]
			store := openAgentState(t, filepath.Join(t.TempDir(), "agent.state"))
			reg := provisioner.NewRegistry()
			var prov *phpruntime.Provisioner
			var err error
			captureDefaultLog(t, func() {
				prov, err = registerRuntimes(t.Context(), reg, cfg, &platform.DebianProvider{}, runtimeDefinitions(cfg), store, nil)
			})
			require.NoError(t, err)
			assert.Equal(t, want, prov != nil)
			_, err = reg.Get("runtime")
			assert.Equal(t, want, err == nil)
		})
	}
	t.Run("no platform", func(t *testing.T) {
		reg := provisioner.NewRegistry()
		prov, err := registerRuntimes(t.Context(), reg, &config.Config{}, nil, runtimeDefinitions(&config.Config{}), nil, nil)
		require.NoError(t, err)
		assert.Nil(t, prov)
	})
}

type hostCheckNames []string

func (n *hostCheckNames) AddHostCheck(name string, _ func(context.Context) error) {
	*n = append(*n, name)
}

// No site of a static node reaches a PHP-FPM pool, so the reconciler leaves
// alone the units it stops on other nodes.
func TestStaticNodeHasNoHostChecks(t *testing.T) {
	for name, want := range map[string]hostCheckNames{"static": nil, "hosting": {"distro php-fpm"}, "DNS-only": nil} {
		var got hostCheckNames
		addHostChecks(&got, profileConfigs[name], &platform.DebianProvider{})
		assert.Equal(t, want, got, name)
	}
	var got hostCheckNames
	addHostChecks(&got, &config.Config{}, nil)
	assert.Empty(t, got, "no platform")
}

// The panel gets no capability from an nginx that is too old, and the log of
// the node says why.
func TestStaticNodeReportsOldNginx(t *testing.T) {
	for _, tc := range []struct {
		name, version string
		want          bool
	}{{"static", "1.18.0", true}, {"static", "1.26.3", false}, {"hosting", "1.18.0", false}} {
		exec := platform.NewMockExecutor()
		exec.Register("nginx", platform.CmdResult{Stderr: "nginx version: nginx/" + tc.version + "\n"}, nil)
		logged := captureDefaultLog(t, func() { warnStaticSitesUnavailable(t.Context(), profileConfigs[tc.name], exec) })
		assert.Equal(t, tc.want, strings.Contains(logged, "is too old for static sites"), "%s %s", tc.name, tc.version)
	}
}

// profileConfigs are the settings a node of each kind starts with.
var profileConfigs = map[string]*config.Config{
	"static":   {Profile: config.ProfileStatic},
	"hosting":  {},
	"DNS-only": {Provisioners: config.ProvisionersConfig{System: "none", DNS: "knot"}},
}

func openAgentState(t *testing.T, path string) *state.Store {
	t.Helper()
	store, err := state.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestProfileChangeRefusedWithTenants(t *testing.T) {
	require.True(t, profileConfigs["DNS-only"].IsDNSOnly())
	account := &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t1", Username: "alice"}}}
	removed := &agentv1.DesiredState{NodeId: "n1"}
	for _, tc := range []struct {
		name    string
		stored  string // "" is also a node from before profiles
		desired *agentv1.DesiredState
		start   string
		want    string // the error, empty for a start
	}{
		{"static with accounts", "static", account, "static", ""},
		{"hosting with accounts", "", account, "hosting", ""},
		{"hosting to DNS-only with accounts", "", account, "DNS-only", ""},
		{"hosting to static with accounts", "", account, "static", `from "hosting" to "static"`},
		{"static to hosting with accounts", "static", account, "hosting", `from "static" to "hosting"`},
		{"static to DNS-only with accounts", "static", account, "DNS-only", `from "static" to "DNS-only"`},
		{"unknown to static with accounts", "later", account, "static", `from "later" to "static"`},
		{"first start as static", "", nil, "static", ""},
		{"accounts all removed, to static", "", removed, "static", ""},
		{"accounts all removed, to hosting", "static", removed, "hosting", ""},
		{"static to DNS-only", "static", nil, "DNS-only", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openAgentState(t, filepath.Join(t.TempDir(), "agent.state"))
			require.NoError(t, store.SetNodeProfile(tc.stored))
			if tc.desired != nil {
				require.NoError(t, orchestrator.SaveDesiredState(store, tc.desired))
			}
			desired, err := store.Get("desired_state", "current")
			require.NoError(t, err)

			err = adoptNodeProfile(store, profileConfigs[tc.start])
			want := ""
			if tc.want != "" {
				require.ErrorContains(t, err, tc.want)
				want = tc.stored
			} else {
				require.NoError(t, err)
				if tc.start == "static" {
					want = "static"
				}
				// An interrupted start comes back with the same settings.
				require.NoError(t, adoptNodeProfile(store, profileConfigs[tc.start]))
			}
			got, err := store.NodeProfile()
			require.NoError(t, err)
			assert.Equal(t, want, got)
			after, err := store.Get("desired_state", "current")
			require.NoError(t, err)
			assert.Equal(t, desired, after)
		})
	}
}

// Accounts that cannot be read may exist, so the profile stays. A start with
// the same profile does not read them and goes on as before.
func TestProfileChangeRefusedWithUnreadableState(t *testing.T) {
	store := openAgentState(t, filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, store.Set("desired_state", "current", []byte("\xff\xff")))
	require.NoError(t, adoptNodeProfile(store, profileConfigs["hosting"]))
	require.ErrorContains(t, adoptNodeProfile(store, profileConfigs["static"]), `from "hosting" to "static"`)
	got, err := store.NodeProfile()
	require.NoError(t, err)
	assert.Empty(t, got)

	require.NoError(t, store.Close())
	require.Error(t, adoptNodeProfile(store, profileConfigs["hosting"]), "a store that cannot be read stops the start")
}

// run checks the profile right after it opened the state, before it creates
// keys or starts anything. The broken certificates stop a start that gets
// past the check, long before host bootstrap.
func TestRunChecksTheProfileFirst(t *testing.T) {
	for _, tc := range []struct {
		name    string
		tenants []*agentv1.Tenant
		want    string
		stored  string
	}{
		{"accounts", []*agentv1.Tenant{{Id: "t1", Username: "alice"}}, `from "hosting" to "static"`, ""},
		{"no accounts", nil, "load agent key", "static"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubDetectPlatform(t, platform.NewDebianProvider("debian", "13", platform.NewMockExecutor()), nil)
			dir := t.TempDir()
			certs, statePath := filepath.Join(dir, "certs"), filepath.Join(dir, "agent.state")
			require.NoError(t, os.Mkdir(certs, 0o700))
			for _, name := range []string{"agent-key.pem", "agent-cert.pem", "ca-cert.pem"} {
				require.NoError(t, os.WriteFile(filepath.Join(certs, name), []byte("broken"), 0o600))
			}
			store, err := state.Open(statePath)
			require.NoError(t, err)
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tc.tenants}))
			require.NoError(t, store.Close())

			captureDefaultLog(t, func() {
				err = run(writeAgentConfig(t, staticPanelConfig+"certs_dir: \""+certs+"\"\nstate:\n  path: \""+statePath+
					"\"\n  key_path: \""+filepath.Join(dir, "state.key")+"\"\n"))
			})
			require.ErrorContains(t, err, tc.want)
			if tc.stored == "" {
				assert.NoFileExists(t, filepath.Join(dir, "state.key"))
				assert.NoFileExists(t, statePath+".snapshot")
			}
			store = openAgentState(t, statePath)
			got, err := store.NodeProfile()
			require.NoError(t, err)
			assert.Equal(t, tc.stored, got)
		})
	}
}

// The profile reaches the orchestrator and the gRPC server.
func TestStaticProfileIsWired(t *testing.T) {
	misfit := &agentv1.Tenant{Id: "t1", Username: "alice", Runtime: &agentv1.RuntimeConfig{Runtime: "php"}}
	for name, want := range map[string]bool{"static": true, "hosting": false, "DNS-only": false} {
		t.Run(name, func(t *testing.T) {
			cfg := profileConfigs[name]
			store := openAgentState(t, filepath.Join(t.TempDir(), "agent.state"))

			err := newOrchestrator(provisioner.NewRegistry(), cfg, store, true).CheckTenant(misfit)
			assert.Equal(t, want, errors.Is(err, orchestrator.ErrStaticProfile))

			srv := server.NewInsecure(server.Info{}, &server.Services{Database: &agentv1.UnimplementedDatabaseServiceServer{}},
				grpcServerOptions(t.Context(), cfg, store, "")...)
			lis := bufconn.Listen(1 << 20)
			go func() { _ = srv.Serve(lis) }()
			t.Cleanup(srv.Stop)
			conn, err := grpc.NewClient("passthrough:///agent.test",
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
				grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			_, err = agentv1.NewDatabaseServiceClient(conn).ListTables(t.Context(), &agentv1.ListTablesRequest{})
			assert.Equal(t, want, status.Code(err) == codes.FailedPrecondition, "%v", err)
		})
	}
}

// The gRPC server of a static node answers DNS calls only when the node
// runs DNS.
func TestStaticDNSIsWired(t *testing.T) {
	for _, dns := range []string{"", "knot"} {
		t.Run("dns "+dns, func(t *testing.T) {
			cfg := &config.Config{Profile: config.ProfileStatic}
			cfg.Provisioners.DNS = dns
			store := openAgentState(t, filepath.Join(t.TempDir(), "agent.state"))
			srv := server.NewInsecure(server.Info{}, &server.Services{DNS: &agentv1.UnimplementedDNSServiceServer{}},
				grpcServerOptions(t.Context(), cfg, store, "")...)
			lis := bufconn.Listen(1 << 20)
			go func() { _ = srv.Serve(lis) }()
			t.Cleanup(srv.Stop)
			conn, err := grpc.NewClient("passthrough:///agent.test",
				grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
				grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			_, err = agentv1.NewDNSServiceClient(conn).ListZones(t.Context(), &agentv1.ListZonesRequest{})
			want := codes.FailedPrecondition
			if dns == "knot" {
				want = codes.Unimplemented
			}
			assert.Equal(t, want, status.Code(err), "%v", err)
		})
	}
}

func TestHostCapabilitiesStatic(t *testing.T) {
	probe := func() bool { return true }
	for _, profile := range []string{"", "static"} {
		cfg := &config.Config{Profile: profile}
		got := hostCapabilities("nginx", "none", "debian", cfg.IsStatic(), probe, probe)
		assert.Contains(t, got, "static_sites_v1")
		assert.Equal(t, cfg.IsStatic(), slices.Contains(got, "node_profile_static_v1"))
	}
}

func TestNodeProfileReaderRechecksFileAndStore(t *testing.T) {
	t.Setenv("PHPANEL_PROFILE", "")
	root := t.TempDir()
	db := openAgentState(t, filepath.Join(root, "state.db"))
	path := filepath.Join(root, "agent.yaml")
	read := nodeProfileReader(path, db)
	_, err := read()
	require.Error(t, err, "an unreadable file blocks a downgrade")
	for _, tt := range []struct {
		body string
		want bool
	}{
		{"profile: statc\n", true},
		{"profile: [static]\n", true},
		{"profile: \n", false},
		{"profile: ' '\n", false},
		{"dns_cluster: {enabled: true}\n", false},
	} {
		require.NoError(t, os.WriteFile(path, []byte(tt.body), 0600))
		active, err := read()
		require.NoError(t, err)
		assert.Equal(t, tt.want, active, tt.body)
	}
	require.NoError(t, db.SetNodeProfile("static"))
	active, err := read()
	require.NoError(t, err)
	assert.True(t, active)
}

// A static node records its zones in the agent's state store.
func TestStaticZoneRecordIsWired(t *testing.T) {
	cfg := *profileConfigs["static"]
	cfg.Provisioners.Web, cfg.Provisioners.DNS = "", "knot"
	store := openAgentState(t, filepath.Join(t.TempDir(), "agent.state"))
	exec := platform.NewMockExecutor()
	exec.Register("knotc", platform.CmdResult{}, nil)
	reg := provisioner.NewRegistry()
	reg.Register(knot.NewProvisioner(exec))

	_, err := newOrchestrator(reg, &cfg, store, false).Sync(t.Context(), nil, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id: "t1", Username: "alice", Status: "active", Runtime: &agentv1.RuntimeConfig{Runtime: "static"},
			Domains: []*agentv1.Domain{{
				Name: "phost.example", StaticSite: &agentv1.StaticSite{Site: "phost.example"},
				DnsRecords: []*agentv1.DNSRecord{{Name: "@", Type: "NS", Data: "ns1.phost.example.", Ttl: 3600}},
			}},
		}},
	})
	require.NoError(t, err)
	record, err := store.Get("static_zones", "phost.example")
	require.NoError(t, err)
	assert.NotNil(t, record)
}
