package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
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

func assertOnlyStaticServices(t *testing.T, cfg *config.Config) {
	t.Helper()
	assert.Equal(t, "nginx", cfg.Provisioners.Web)
	assert.Empty(t, cfg.Provisioners.DNS)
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
		assertOnlyStaticServices(t, cfg)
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
		assertOnlyStaticServices(t, cfg)
		assert.ElementsMatch(t, []string{
			"static node: ignoring provisioners.dns",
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

	t.Run("a setting from the environment", func(t *testing.T) {
		t.Setenv("PHPANEL_PROVISIONERS__DNS", "knot")
		cfg, warnings := applyStaticProfileLogged(t, staticPanelConfig)
		assertOnlyStaticServices(t, cfg)
		assert.Equal(t, []string{"static node: ignoring provisioners.dns"}, warnings)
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
		assertOnlyStaticServices(t, cfg)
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
	assert.NotContains(t, hostCapabilities(cfg.Provisioners.Web, cfg.Provisioners.DNS, "debian",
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
	for name, command := range map[string]func(string) error{
		"run":                run,
		"validate-bootstrap": runBootstrapValidation,
	} {
		t.Run(name, func(t *testing.T) {
			// The state path is a directory, so run stops when it opens the
			// store, long before host bootstrap.
			path := writeAgentConfig(t, staticPanelConfig+"provisioners:\n  dns: knot\ncerts_dir: \""+t.TempDir()+
				"\"\nstate:\n  path: \""+t.TempDir()+"\"\n")
			var err error
			logged := captureDefaultLog(t, func() { err = command(path) })
			require.Error(t, err)
			assert.Contains(t, logged, "static node: ignoring provisioners.dns")
		})
	}
}
