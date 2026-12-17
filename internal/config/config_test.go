package config_test

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/config"
)

func TestLoadFromFile(t *testing.T) {
	yaml := `
bootstrap:
  token: "test-token"
  core_ca_fingerprint: "sha256:aa:bb"
server:
  listen: ":9091"
runtimes:
  require_nsjail: true
`
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "test-token", cfg.Bootstrap.Token)
	assert.Equal(t, "sha256:aa:bb", cfg.Bootstrap.CoreCAFingerprint)
	assert.Equal(t, ":9091", cfg.Server.Listen)
	assert.True(t, cfg.Runtimes.RequireNsjail)
}

func TestLoadDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, ":9090", cfg.Server.Listen)
	assert.False(t, cfg.DAV.Enabled)
	assert.Equal(t, ":8843", cfg.DAV.Listen)
	assert.Equal(t, "/etc/phpanel/certs/host.crt", cfg.DAV.CertFile)
	assert.Equal(t, "/etc/phpanel/certs/host.key", cfg.DAV.KeyFile)
	assert.Empty(t, cfg.DAV.ACMEHostname)
	assert.Equal(t, ":9100", cfg.Metrics.Listen)
	assert.Equal(t, "/etc/phpanel/certs", cfg.CertsDir)
	assert.Equal(t, "/var/lib/phpanel/agent.state", cfg.State.Path)
	assert.Equal(t, "6h", cfg.State.SnapshotInterval)
	assert.Equal(t, "info", cfg.Observability.LogLevel)
	assert.False(t, cfg.Runtimes.RequireNsjail)
	assert.Equal(t, "/var/lib/phpanel-agent/migrations", cfg.Tenants.MigrationStagingRoot)
	assert.Equal(t, "/var/lib/phpanel-agent/static-uploads", cfg.Tenants.StaticStagingRoot)
}

// TestLoadRefusesOneRootForBothStagingAreas: each staging area's sweep removes
// every slot directory it did not open itself, so two areas sharing a root
// would delete each other's uploads.
func TestLoadRefusesOneRootForBothStagingAreas(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{name: "static set to the migration default", yaml: "tenants:\n  static_staging_root: /var/lib/phpanel-agent/migrations\n"},
		{name: "both set alike", yaml: "tenants:\n  migration_staging_root: /srv/staging\n  static_staging_root: /srv/staging\n"},
		{name: "same directory spelled differently", yaml: "tenants:\n  migration_staging_root: /srv/staging\n  static_staging_root: /srv/./staging/\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.yaml), 0o600))
			cfg, err := config.Load(path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "static_staging_root")
			assert.Nil(t, cfg)
		})
	}

	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("tenants:\n  static_staging_root: /srv/static-uploads\n"), 0o600))
	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "/srv/static-uploads", cfg.Tenants.StaticStagingRoot)
}

// csm_config.webui_token, upstream_url and upstream_token are deprecated.
// Agent configs written by older panel installers still carry them and must
// keep loading.
func TestLoadAcceptsDeprecatedCSMKeys(t *testing.T) {
	yaml := `
provisioners:
  security:
    csm: "csm"
    csm_config:
      webui_token: "fixture-webui-token"
      upstream_url: "https://panel.example.com/api/csm/ti"
      upstream_token: "fixture-upstream-token"
      webui_port: 9444
`
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, 9444, cfg.Provisioners.Security.CSMConfig.WebUIListenPort())
}

func TestCSMWebUIListenPortDefault(t *testing.T) {
	assert.Equal(t, 9443, config.CSMConfig{}.WebUIListenPort())
	assert.Equal(t, 9500, config.CSMConfig{WebUIPort: 9500}.WebUIListenPort())
}

func TestLoadDAVACMEHostname(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
dav:
  acme_hostname: "dav.example.com"
`), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "dav.example.com", cfg.DAV.ACMEHostname)
}

func validStateConfig(interval string) *config.Config {
	return &config.Config{
		Bootstrap:      config.BootstrapConfig{Token: "t", CoreCAFingerprint: "sha256:aa"},
		CertsDir:       "/etc/phpanel/certs",
		Server:         config.ServerConfig{Listen: ":9090"},
		State:          config.StateConfig{Path: "/tmp/test.state", KeyPath: "/etc/phpanel/state.key", IdempotencyTTL: "24h", SnapshotInterval: interval},
		Metrics:        config.MetricsConfig{Listen: ":9100"},
		Reconciliation: config.ReconciliationConfig{Interval: "30m"},
	}
}

func TestValidateRejectsBadSnapshotInterval(t *testing.T) {
	require.Error(t, validStateConfig("nonsense").Validate())
}

func TestValidateRejectsNegativeSnapshotInterval(t *testing.T) {
	require.Error(t, validStateConfig("-5m").Validate())
}

func TestValidateAllowsZeroSnapshotInterval(t *testing.T) {
	require.NoError(t, validStateConfig("0").Validate(), "zero disables periodic snapshots")
}

func TestValidateAllowsEmptySnapshotInterval(t *testing.T) {
	require.NoError(t, validStateConfig("").Validate(), "empty falls back to the default")
}

func TestLoadDAVDraftConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
dav:
  enabled: true
  draft:
    enabled: true
    imap_host: "mail.example.com"
    imap_port: 993
    imap_tls_server_name: "mail.example.com"
    imap_root_ca_file: "/etc/ssl/certs/phpanel-mail.pem"
    imap_master_user: "phpanel-webmail"
    imap_timeout: "7s"
    max_body_bytes: 1048576
`), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.True(t, cfg.DAV.Draft.Enabled)
	assert.Equal(t, "mail.example.com", cfg.DAV.Draft.IMAPHost)
	assert.Equal(t, 993, cfg.DAV.Draft.IMAPPort)
	assert.Equal(t, "mail.example.com", cfg.DAV.Draft.IMAPTLSServerName)
	assert.Equal(t, "/etc/ssl/certs/phpanel-mail.pem", cfg.DAV.Draft.IMAPRootCAFile)
	assert.Equal(t, "phpanel-webmail", cfg.DAV.Draft.IMAPMasterUser)
	assert.Equal(t, 7*time.Second, cfg.DAV.Draft.IMAPTimeout)
	assert.Equal(t, int64(1048576), cfg.DAV.Draft.MaxBodyBytes)
}

func TestValidateDAVRequiresListenerFields(t *testing.T) {
	cfg := validBaseConfig()
	cfg.DAV.Enabled = true
	cfg.DAV.Listen = ":8843"
	cfg.DAV.CertFile = "/etc/phpanel/certs/host.crt"
	cfg.DAV.KeyFile = "/etc/phpanel/certs/host.key"
	cfg.DAV.Listen = ""
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dav.listen")

	cfg = validBaseConfig()
	cfg.DAV.Enabled = true
	cfg.DAV.Listen = ":8843"
	cfg.DAV.CertFile = "/etc/phpanel/certs/host.crt"
	cfg.DAV.KeyFile = "/etc/phpanel/certs/host.key"
	cfg.DAV.CertFile = ""
	err = cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dav.cert_file")

	cfg = validBaseConfig()
	cfg.DAV.Enabled = true
	cfg.DAV.Listen = ":8843"
	cfg.DAV.CertFile = "/etc/phpanel/certs/host.crt"
	cfg.DAV.KeyFile = "/etc/phpanel/certs/host.key"
	cfg.DAV.KeyFile = ""
	err = cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dav.key_file")
}

func TestValidateDAVDraftRequiresDAVListener(t *testing.T) {
	cfg := validDAVDraftConfig()
	cfg.DAV.Enabled = false

	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dav.enabled")
}

func TestValidateDAVDraftRejectsInvalidRuntimeConfig(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*config.Config)
		wantErr string
	}{
		{
			name: "bad port",
			mutate: func(cfg *config.Config) {
				cfg.DAV.Draft.IMAPPort = 70000
			},
			wantErr: "dav.draft.imap_port",
		},
		{
			name: "bad master user",
			mutate: func(cfg *config.Config) {
				cfg.DAV.Draft.IMAPMasterUser = "bad*user"
			},
			wantErr: "dav.draft.imap_master_user",
		},
		{
			name: "unsupported master user",
			mutate: func(cfg *config.Config) {
				cfg.DAV.Draft.IMAPMasterUser = "custom-webmail"
			},
			wantErr: "phpanel-webmail",
		},
		{
			name: "timeout too small",
			mutate: func(cfg *config.Config) {
				cfg.DAV.Draft.IMAPTimeout = 500 * time.Millisecond
			},
			wantErr: "dav.draft.imap_timeout",
		},
		{
			name: "negative body cap",
			mutate: func(cfg *config.Config) {
				cfg.DAV.Draft.MaxBodyBytes = -1
			},
			wantErr: "dav.draft.max_body_bytes",
		},
		{
			name: "localhost without tls server name",
			mutate: func(cfg *config.Config) {
				cfg.DAV.Draft.IMAPHost = "localhost"
				cfg.DAV.Draft.IMAPTLSServerName = ""
			},
			wantErr: "dav.draft.imap_tls_server_name",
		},
		{
			name: "ip without tls server name",
			mutate: func(cfg *config.Config) {
				cfg.DAV.Draft.IMAPHost = "127.0.0.1"
				cfg.DAV.Draft.IMAPTLSServerName = ""
			},
			wantErr: "dav.draft.imap_tls_server_name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validDAVDraftConfig()
			tt.mutate(&cfg)
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestValidateDAVDraftAcceptsDefaultsForOptionalRuntimeConfig(t *testing.T) {
	cfg := validDAVDraftConfig()
	cfg.DAV.Draft.IMAPHost = "mail.example.com"
	cfg.DAV.Draft.IMAPPort = 0
	cfg.DAV.Draft.IMAPMasterUser = ""
	cfg.DAV.Draft.IMAPTimeout = 0
	cfg.DAV.Draft.MaxBodyBytes = 0

	assert.NoError(t, cfg.Validate())
}

func TestValidate_BootstrapRequiredWhenNotRegistered(t *testing.T) {
	cfg := &config.Config{
		CertsDir: "/etc/phpanel/certs",
		Server:   config.ServerConfig{Listen: ":9090"},
		State:    config.StateConfig{Path: "/tmp/test.state", KeyPath: "/etc/phpanel/state.key"},
		Metrics:  config.MetricsConfig{Listen: ":9100"},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for empty bootstrap.token")
	}
}

func TestValidate_BootstrapTokenSetPasses(t *testing.T) {
	cfg := &config.Config{
		Bootstrap: config.BootstrapConfig{
			Token:             "test-token",
			CoreCAFingerprint: "sha256:aa:bb",
		},
		CertsDir:       "/etc/phpanel/certs",
		Server:         config.ServerConfig{Listen: ":9090"},
		State:          config.StateConfig{Path: "/tmp/test.state", KeyPath: "/etc/phpanel/state.key", IdempotencyTTL: "24h"},
		Metrics:        config.MetricsConfig{Listen: ":9100"},
		Reconciliation: config.ReconciliationConfig{Interval: "30m"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidate_BootstrapSkippedWhenRegistered(t *testing.T) {
	cfg := &config.Config{
		CertsDir:       "/etc/phpanel/certs",
		Server:         config.ServerConfig{Listen: ":9090"},
		State:          config.StateConfig{Path: "/tmp/test.state", KeyPath: "/etc/phpanel/state.key", IdempotencyTTL: "24h"},
		Metrics:        config.MetricsConfig{Listen: ":9100"},
		Reconciliation: config.ReconciliationConfig{Interval: "30m"},
		Registered:     true,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRequiredFields(t *testing.T) {
	cfg := &config.Config{}
	assert.Error(t, cfg.Validate())

	cfg.Bootstrap.Token = "test-token"
	cfg.Bootstrap.CoreCAFingerprint = "sha256:aa:bb"
	cfg.CertsDir = "/etc/phpanel/certs"
	cfg.State.Path = "/var/lib/phpanel/agent.state"
	cfg.State.KeyPath = "/etc/phpanel/state.key"
	cfg.State.IdempotencyTTL = "24h"
	cfg.Server.Listen = ":9090"
	cfg.Metrics.Listen = ":9100"
	cfg.Reconciliation.Interval = "30m"
	assert.NoError(t, cfg.Validate())
}

func TestValidateRejectsUnsupportedProvisioners(t *testing.T) {
	cfg := &config.Config{
		Bootstrap: config.BootstrapConfig{
			Token:             "test-token",
			CoreCAFingerprint: "sha256:aa:bb",
		},
		CertsDir: "/etc/phpanel/certs",
		State:    config.StateConfig{Path: "/var/lib/phpanel/agent.state", KeyPath: "/etc/phpanel/state.key"},
		Server:   config.ServerConfig{Listen: ":9090"},
		Metrics:  config.MetricsConfig{Listen: ":9100"},
		Provisioners: config.ProvisionersConfig{
			Web: "apache",
			DNS: "bind",
			DB:  []string{"sqlite"},
			Mail: config.MailProvisionerConfig{
				SMTP: "exim",
				IMAP: "dovecot",
			},
		},
	}
	assert.Error(t, cfg.Validate())
}

func TestValidateRejectsPartialMailProviderConfig(t *testing.T) {
	cfg := &config.Config{
		Bootstrap: config.BootstrapConfig{
			Token:             "test-token",
			CoreCAFingerprint: "sha256:aa:bb",
		},
		CertsDir: "/etc/phpanel/certs",
		State:    config.StateConfig{Path: "/var/lib/phpanel/agent.state", KeyPath: "/etc/phpanel/state.key"},
		Server:   config.ServerConfig{Listen: ":9090"},
		Metrics:  config.MetricsConfig{Listen: ":9100"},
		Provisioners: config.ProvisionersConfig{
			Web: "nginx",
			Mail: config.MailProvisionerConfig{
				SMTP: "postfix",
			},
		},
	}
	assert.Error(t, cfg.Validate())
}

func validBaseConfig() config.Config {
	return config.Config{
		Registered: true, // skip bootstrap validation
		CertsDir:   "/etc/phpanel/certs",
		Server:     config.ServerConfig{Listen: ":9090"},
		Metrics:    config.MetricsConfig{Listen: ":9091"},
		State: config.StateConfig{
			Path:           "/var/lib/phpanel/agent.state",
			KeyPath:        "/etc/phpanel/state.key",
			IdempotencyTTL: "24h",
		},
		Reconciliation: config.ReconciliationConfig{Interval: "30m"},
	}
}

func validDAVDraftConfig() config.Config {
	cfg := validBaseConfig()
	cfg.DAV.Enabled = true
	cfg.DAV.Listen = ":8843"
	cfg.DAV.CertFile = "/etc/phpanel/certs/host.crt"
	cfg.DAV.KeyFile = "/etc/phpanel/certs/host.key"
	cfg.DAV.Draft = config.DAVDraftConfig{
		Enabled:           true,
		IMAPHost:          "mail.example.com",
		IMAPPort:          993,
		IMAPTLSServerName: "mail.example.com",
		IMAPMasterUser:    "phpanel-webmail",
		IMAPTimeout:       10 * time.Second,
		MaxBodyBytes:      50 << 20,
	}
	return cfg
}

// DNS clustering moved to the panel. A leftover dns_cluster block must stop
// the agent with a setup hint instead of being silently ignored.
func TestLoadRejectsDNSClusterKey(t *testing.T) {
	const want = "dns_cluster is no longer read by the agent; configure DNS clustering in the panel (Settings > Nameservers)"
	tests := []struct {
		name string
		yaml string
		env  map[string]string
	}{
		{name: "role block", yaml: "dns_cluster:\n  role: primary\n  notify_addrs: [\"192.0.2.10\"]\n"},
		{name: "standalone role", yaml: "dns_cluster:\n  role: standalone\n"},
		{name: "empty block", yaml: "dns_cluster: {}\n"},
		{name: "null value", yaml: "dns_cluster:\n"},
		{name: "environment", yaml: "{}", env: map[string]string{"PHPANEL_DNS_CLUSTER__ROLE": "secondary"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			path := filepath.Join(t.TempDir(), "agent.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tt.yaml), 0o600))
			cfg, err := config.Load(path)
			require.ErrorIs(t, err, config.ErrDNSClusterConfigRemoved)
			assert.EqualError(t, err, want)
			assert.Nil(t, cfg)
		})
	}
}

func TestLoadAcceptsConfigWithoutDNSCluster(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("provisioners:\n  dns: knot\ndb_cluster:\n  role: standalone\n"), 0o600))
	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "knot", cfg.Provisioners.DNS)
}

func TestConfigValidateWAFMode(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr string
	}{
		{name: "default"},
		{name: "modsecurity", value: "modsecurity"},
		{name: "normalized modsecurity", value: " ModSecurity "},
		{name: "off", value: "off"},
		{name: "normalized off", value: " OFF "},
		{name: "invalid", value: "bogus", wantErr: "unsupported provisioners.security.waf"},
		{name: "domain mode is not a host engine", value: "on", wantErr: "unsupported provisioners.security.waf"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.Provisioners.Security.WAF = tt.value
			err := cfg.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestLoadEnvOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0644))

	// Double underscore "__" is the nesting separator
	t.Setenv("PHPANEL_BOOTSTRAP__TOKEN", "env-token")
	// Single underscore is preserved for snake_case keys
	t.Setenv("PHPANEL_CERTS_DIR", "/custom/certs")

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "env-token", cfg.Bootstrap.Token)
	assert.Equal(t, "/custom/certs", cfg.CertsDir)
}

func TestValidate_MissingMetricsListen(t *testing.T) {
	cfg := &config.Config{
		Bootstrap: config.BootstrapConfig{
			Token:             "test-token",
			CoreCAFingerprint: "sha256:aa:bb",
		},
		CertsDir:       "/etc/phpanel/certs",
		State:          config.StateConfig{Path: "/var/lib/phpanel/agent.state", KeyPath: "/etc/phpanel/state.key", IdempotencyTTL: "24h"},
		Server:         config.ServerConfig{Listen: ":9090"},
		Reconciliation: config.ReconciliationConfig{Interval: "30m"},
	}
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "metrics.listen")
}

func TestValidate_MissingCoreCAFingerprint(t *testing.T) {
	cfg := &config.Config{
		Bootstrap: config.BootstrapConfig{
			Token: "test-token",
		},
		CertsDir: "/etc/phpanel/certs",
		State:    config.StateConfig{Path: "/var/lib/phpanel/agent.state", KeyPath: "/etc/phpanel/state.key"},
		Server:   config.ServerConfig{Listen: ":9090"},
		Metrics:  config.MetricsConfig{Listen: ":9100"},
	}
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "core_ca_fingerprint")
}

func TestValidate_ControlDisabledSkipsAllOtherFields(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Control = config.ControlConfig{Enabled: false}
	assert.NoError(t, cfg.Validate(),
		"an entirely empty Control section is valid when enabled=false")
}

func TestValidate_ControlEnabledRequiresEndpoint(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Control = config.ControlConfig{
		Enabled:           true,
		HeartbeatInterval: "15s",
		HeartbeatTimeout:  "5s",
		EventOutboxSize:   10000,
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "panel_endpoint")
}

func TestValidate_ControlEnabledAcceptsWellFormedConfig(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Control = config.ControlConfig{
		Enabled:           true,
		PanelEndpoint:     "panel.example.com:8443",
		HeartbeatInterval: "15s",
		HeartbeatTimeout:  "5s",
		EventOutboxSize:   10000,
	}
	assert.NoError(t, cfg.Validate())
}

func TestValidate_ControlRejectsInvalidDurations(t *testing.T) {
	cases := []struct {
		name     string
		interval string
		timeout  string
		wantIn   string
	}{
		{"bad interval", "not-a-duration", "5s", "heartbeat_interval"},
		{"bad timeout", "15s", "not-a-duration", "heartbeat_timeout"},
		{"zero interval", "0s", "5s", "heartbeat_interval"},
		{"zero timeout", "15s", "0s", "heartbeat_timeout"},
		{"negative interval", "-1s", "5s", "heartbeat_interval"},
		{"negative timeout", "15s", "-1s", "heartbeat_timeout"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.Control = config.ControlConfig{
				Enabled:           true,
				PanelEndpoint:     "panel.example.com:8443",
				HeartbeatInterval: tc.interval,
				HeartbeatTimeout:  tc.timeout,
				EventOutboxSize:   10000,
			}
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantIn)
		})
	}
}

func TestValidate_ControlRejectsNonPositiveOutboxSize(t *testing.T) {
	for _, size := range []int{0, -1, -1000} {
		size := size
		t.Run(fmt.Sprintf("%d", size), func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.Control = config.ControlConfig{
				Enabled:           true,
				PanelEndpoint:     "panel.example.com:8443",
				HeartbeatInterval: "15s",
				HeartbeatTimeout:  "5s",
				EventOutboxSize:   size,
			}
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "event_outbox_size")
		})
	}
}

func TestLoadDefaults_ControlEventOutboxSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, 10000, cfg.Control.EventOutboxSize,
		"event_outbox_size must have a sensible default so users only need to flip Enabled")
}

func TestValidate_ReconciliationIntervalInvalid(t *testing.T) {
	cases := []struct {
		name string
		val  string
	}{
		{"unparseable", "not-a-duration"},
		{"zero", "0s"},
		{"negative", "-5m"},
		{"empty", ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.Reconciliation.Interval = tc.val
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "reconciliation.interval")
		})
	}
}

func TestValidate_ControlRejectsTimeoutExceedingInterval(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Control = config.ControlConfig{
		Enabled:           true,
		PanelEndpoint:     "panel.example.com:8443",
		HeartbeatInterval: "5s",
		HeartbeatTimeout:  "10s",
		EventOutboxSize:   10000,
	}
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "heartbeat_timeout")
}

func TestValidate_StateIdempotencyTTLRequired(t *testing.T) {
	cfg := validBaseConfig()
	cfg.State.IdempotencyTTL = ""
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "idempotency_ttl")
}

func TestValidate_StateIdempotencyTTLInvalid(t *testing.T) {
	cases := []struct {
		name string
		val  string
	}{
		{"unparseable", "not-a-duration"},
		{"zero", "0s"},
		{"negative", "-1h"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.State.IdempotencyTTL = tc.val
			err := cfg.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "idempotency_ttl")
		})
	}
}

func TestValidate_StateIdempotencyTTLValid(t *testing.T) {
	cfg := validBaseConfig()
	cfg.State.IdempotencyTTL = "6h"
	assert.NoError(t, cfg.Validate())
}

func TestLoadDefaults_StateIdempotencyTTL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "24h", cfg.State.IdempotencyTTL)
}

func TestValidateObservabilityHealthCheckInterval(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Observability.HealthCheckInterval = "30s"
	assert.NoError(t, cfg.Validate())

	cfg.Observability.HealthCheckInterval = "not-a-duration"
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "observability.health_check_interval")

	cfg.Observability.HealthCheckInterval = "0s"
	err = cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "observability.health_check_interval")
}

func TestLoadDefaults_ControlDisabledByDefault(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.False(t, cfg.Control.Enabled,
		"control should default to disabled so existing deployments stay unchanged")
	assert.Equal(t, "15s", cfg.Control.HeartbeatInterval,
		"heartbeat_interval default exists so users only need to flip Enabled")
	assert.Equal(t, "5s", cfg.Control.HeartbeatTimeout)
}

func TestLoadCSMConfigSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
provisioners:
  security:
    csm: "csm"
    csm_config:
      webui_token: "webui"
      webhook_hmac: "webhook"
      upstream_token: "upstream"
      verdict_hmac: "verdict"
`), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)

	csm := cfg.Provisioners.Security.CSMConfig
	assert.Equal(t, "webui", csm.WebUIToken)
	assert.Equal(t, "webhook", csm.WebhookHMAC)
	assert.Equal(t, "upstream", csm.UpstreamToken)
	assert.Equal(t, "verdict", csm.VerdictHMAC)
}

func TestObservability_SlogLevel(t *testing.T) {
	cases := []struct {
		in    string
		want  slog.Level
		known bool
	}{
		{"debug", slog.LevelDebug, true},
		{"DEBUG", slog.LevelDebug, true},
		{" debug ", slog.LevelDebug, true},
		{"info", slog.LevelInfo, true},
		{"", slog.LevelInfo, true},
		{"warn", slog.LevelWarn, true},
		{"warning", slog.LevelWarn, true},
		{"error", slog.LevelError, true},
		{"verbose", slog.LevelInfo, false},
		{"trace", slog.LevelInfo, false},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			obs := config.ObservabilityConfig{LogLevel: tc.in}
			got, ok := obs.SlogLevel()
			assert.Equal(t, tc.want, got)
			assert.Equal(t, tc.known, ok,
				"ok must be false only when the operator typed something we cannot recognise — silent demotion to info would hide config typos")
		})
	}
}

func TestObservabilityOTLPConfigLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
observability:
  otlp_endpoint: "http://collector:4317"
  otlp_insecure: true
  service_name: "custom-agent"
`), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)

	assert.Equal(t, "http://collector:4317", cfg.Observability.OTLPEndpoint)
	assert.True(t, cfg.Observability.OTLPInsecure)
	assert.Equal(t, "custom-agent", cfg.Observability.ServiceName)
}

func TestValidateDBClusterRole(t *testing.T) {
	for _, role := range []string{"", "standalone"} {
		cfg := validBaseConfig()
		cfg.DBCluster = config.DBClusterConfig{Role: role}
		assert.NoErrorf(t, cfg.Validate(), "role %q should be accepted", role)
	}

	for _, role := range []string{"member", "MEMBER", " member "} {
		cfg := validBaseConfig()
		cfg.Provisioners.DB = []string{"postgresql"}
		cfg.DBCluster = config.DBClusterConfig{Role: role}
		assert.NoErrorf(t, cfg.Validate(), "role %q should be accepted with postgresql", role)
	}

	cfg := validBaseConfig()
	cfg.DBCluster = config.DBClusterConfig{Role: "leader"}
	assert.Error(t, cfg.Validate(), "unsupported db_cluster.role must be rejected")
}

func TestValidateDBClusterMemberRequiresPostgreSQLOnly(t *testing.T) {
	for _, tt := range []struct {
		name    string
		engines []string
		wantErr string
	}{
		{name: "missing db provisioner", engines: nil, wantErr: "requires provisioners.db"},
		{name: "mariadb only", engines: []string{"mariadb"}, wantErr: "requires provisioners.db"},
		{name: "mixed engines", engines: []string{"mariadb", "postgresql"}, wantErr: "requires provisioners.db"},
		{name: "postgresql only", engines: []string{"postgresql"}},
		{name: "postgresql casing", engines: []string{" PostgreSQL "}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.DBCluster = config.DBClusterConfig{Role: "member"}
			cfg.Provisioners.DB = tt.engines

			err := cfg.Validate()
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestDBClusterIsMember(t *testing.T) {
	assert.True(t, config.DBClusterConfig{Role: "member"}.IsMember())
	assert.True(t, config.DBClusterConfig{Role: " MEMBER "}.IsMember())
	assert.False(t, config.DBClusterConfig{Role: "standalone"}.IsMember())
	assert.False(t, config.DBClusterConfig{Role: ""}.IsMember())
}

func TestIsDNSOnly(t *testing.T) {
	dnsOnly := func() *config.Config {
		return &config.Config{Provisioners: config.ProvisionersConfig{System: "none", DNS: "knot"}}
	}
	cases := map[string]struct {
		edit func(*config.Config)
		want bool
	}{
		"dns only":          {func(*config.Config) {}, true},
		"system case":       {func(c *config.Config) { c.Provisioners.System = " None " }, true},
		"spam alone":        {func(c *config.Config) { c.Provisioners.Mail.Spam = "rspamd" }, true},
		"system linux":      {func(c *config.Config) { c.Provisioners.System = "linux" }, false},
		"system default":    {func(c *config.Config) { c.Provisioners.System = "" }, false},
		"no dns":            {func(c *config.Config) { c.Provisioners.DNS = "" }, false},
		"web":               {func(c *config.Config) { c.Provisioners.Web = "nginx" }, false},
		"db":                {func(c *config.Config) { c.Provisioners.DB = []string{"mariadb"} }, false},
		"smtp":              {func(c *config.Config) { c.Provisioners.Mail.SMTP = "postfix" }, false},
		"imap":              {func(c *config.Config) { c.Provisioners.Mail.IMAP = "dovecot" }, false},
		"db cluster member": {func(c *config.Config) { c.DBCluster.Role = "member" }, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := dnsOnly()
			tc.edit(c)
			assert.Equal(t, tc.want, c.IsDNSOnly())
		})
	}
}

// The provisioners block the panel installer renders for a dns_only node.
// web and mail are blanked explicitly because Load defaults them on.
func TestLoadPanelDNSOnlyProvisioners(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
bootstrap:
  token: "test-token"
  core_ca_fingerprint: "sha256:aa:bb"
provisioners:
  system: "none"
  web: ""
  dns: "knot"
  mail: { smtp: "", imap: "", spam: "" }
`), 0o600))
	cfg, err := config.Load(path)
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())
	assert.True(t, cfg.IsDNSOnly())

	// Omitting web and mail is not DNS-only: the defaults turn them on.
	require.NoError(t, os.WriteFile(path, []byte("provisioners:\n  system: \"none\"\n"), 0o600))
	cfg, err = config.Load(path)
	require.NoError(t, err)
	assert.False(t, cfg.IsDNSOnly())
}

func TestLoadUseCoreScheduling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
runtimes:
  use_core_scheduling: true
`), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.True(t, cfg.Runtimes.UseCoreScheduling)
}

func TestLoadUseCoreSchedulingDefaultsOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.False(t, cfg.Runtimes.UseCoreScheduling)
}

func TestLoadDefaults_StateKeyPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "/etc/phpanel/state.key", cfg.State.KeyPath)
}

func TestLoadStateKeyPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
state:
  key_path: "/srv/phpanel-keys/state.key"
`), 0644))

	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "/srv/phpanel-keys/state.key", cfg.State.KeyPath)
}

func TestValidateStateKeyPath(t *testing.T) {
	tests := []struct {
		name    string
		keyPath string
		wantErr string
	}{
		{name: "default layout", keyPath: "/etc/phpanel/state.key"},
		{name: "sibling of certs dir with shared prefix", keyPath: "/etc/phpanel/certs-keys/state.key"},
		{name: "empty", keyPath: "", wantErr: "state.key_path is required"},
		{name: "blank", keyPath: "  ", wantErr: "state.key_path is required"},
		{name: "inside certs dir", keyPath: "/etc/phpanel/certs/state.key", wantErr: "certs_dir"},
		{name: "nested inside certs dir", keyPath: "/etc/phpanel/certs/keys/state.key", wantErr: "certs_dir"},
		{name: "certs dir itself", keyPath: "/etc/phpanel/certs", wantErr: "certs_dir"},
		{name: "certs dir through dot segments", keyPath: "/etc/phpanel/x/../certs/state.key", wantErr: "certs_dir"},
		{name: "agent key", keyPath: "/etc/phpanel/certs/agent-key.pem", wantErr: "certs_dir"},
		{name: "state database", keyPath: "/tmp/test.state", wantErr: "state.path"},
		{name: "state snapshot", keyPath: "/tmp/test.state.snapshot", wantErr: "state.path"},
		{name: "preserved state", keyPath: "/tmp/test.state.replaced", wantErr: "state.path"},
		{name: "state before key reset", keyPath: "/tmp/test.state.pre-key-reset", wantErr: "state.path"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validStateConfig("")
			cfg.State.KeyPath = tc.keyPath
			err := cfg.Validate()
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestValidateStateKeyPathAliases(t *testing.T) {
	for _, kind := range []string{"relative certs", "relative key", "relative database", "certs symlink", "key directory symlink", "snapshot directory symlink", "symlink then dotdot", "missing child under symlink", "identity symlink", "identity hardlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			cfg := validStateConfig("")
			cfg.CertsDir = filepath.Join(dir, "certs")
			cfg.State.Path = filepath.Join(dir, "agent.state")
			cfg.State.KeyPath = filepath.Join(dir, "state.key")
			require.NoError(t, os.MkdirAll(filepath.Join(cfg.CertsDir, "child"), 0o700))
			wantErr := "certs_dir"
			switch kind {
			case "relative certs":
				cfg.CertsDir = "certs"
				cfg.State.KeyPath = filepath.Join(dir, "certs", "state.key")
			case "relative key":
				cfg.State.KeyPath = "certs/state.key"
			case "relative database":
				cfg.State.Path = "agent.state"
				cfg.State.KeyPath = filepath.Join(dir, "agent.state.snapshot")
				wantErr = "state.path"
			case "certs symlink":
				require.NoError(t, os.Symlink(cfg.CertsDir, "identity"))
				cfg.CertsDir = filepath.Join(dir, "identity")
				cfg.State.KeyPath = filepath.Join(dir, "certs", "state.key")
			case "key directory symlink", "missing child under symlink":
				require.NoError(t, os.Symlink(cfg.CertsDir, "keys"))
				cfg.State.KeyPath = filepath.Join(dir, "keys", "state.key")
				if kind == "missing child under symlink" {
					cfg.State.KeyPath = filepath.Join(dir, "keys", "missing", "state.key")
				}
			case "snapshot directory symlink":
				require.NoError(t, os.Symlink(dir, "keys"))
				cfg.State.KeyPath = filepath.Join(dir, "keys", "agent.state.snapshot")
				wantErr = "state.path"
			case "symlink then dotdot":
				require.NoError(t, os.Symlink(filepath.Join(cfg.CertsDir, "child"), "keys"))
				cfg.State.KeyPath = dir + "/keys/../state.key"
			case "identity symlink", "identity hardlink":
				require.NoError(t, os.WriteFile(cfg.State.KeyPath, make([]byte, 32), 0o600))
				identityKey := filepath.Join(cfg.CertsDir, "agent-key.pem")
				if kind == "identity symlink" {
					require.NoError(t, os.Symlink(cfg.State.KeyPath, identityKey))
				} else {
					require.NoError(t, os.Link(cfg.State.KeyPath, identityKey))
				}
			}
			err := cfg.Validate()
			require.ErrorContains(t, err, wantErr)
		})
	}
}

func TestValidateStateKeyPathAllowsIndependentAliases(t *testing.T) {
	dir := t.TempDir()
	cfg := validStateConfig("")
	cfg.CertsDir = filepath.Join(dir, "certs")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "data"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "data", "actual.state"), nil, 0o600))
	cfg.State.Path = filepath.Join(dir, "alias.state")
	require.NoError(t, os.Symlink(filepath.Join(dir, "data", "actual.state"), cfg.State.Path))
	// Snapshot writes go beside alias.state, not beside its symlink target.
	cfg.State.KeyPath = filepath.Join(dir, "data", "actual.state.snapshot")
	require.NoError(t, cfg.Validate())
}

func TestValidateACMEChallenge(t *testing.T) {
	for _, challenge := range []string{"", "http-01", "dns-01", " DNS-01 "} {
		cfg := validStateConfig("6h")
		cfg.SSL.ACME.Challenge = challenge
		require.NoError(t, cfg.Validate(), "challenge %q", challenge)
	}
	cfg := validStateConfig("6h")
	cfg.SSL.ACME.Challenge = "tls-alpn-01"
	require.ErrorContains(t, cfg.Validate(), "ssl.acme.challenge")
}

// Provider "custom" targets an operator-chosen ACME directory, such as a
// test CA. The panel can push the account email later, so the custom
// settings are checked even while no local email is set.
func TestValidateACMECustomProvider(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(bundle, []byte("pem"), 0o600))
	dir := t.TempDir()

	tests := []struct {
		name     string
		email    string
		provider string
		url      string
		bundle   string
		wantErr  string
	}{
		{name: "custom with url", provider: "custom", url: "https://ca.example.com/dir"},
		{name: "custom with url and bundle", provider: " Custom ", url: "https://192.0.2.10:14000/dir", bundle: bundle},
		{name: "custom with email", email: "admin@example.com", provider: "custom", url: "https://ca.example.com/dir"},
		{name: "custom without url", provider: "custom", wantErr: "ssl.acme.directory_url is required"},
		{name: "plain http", provider: "custom", url: "http://ca.example.com/dir", wantErr: "https"},
		{name: "no host", provider: "custom", url: "https:///dir", wantErr: "host"},
		{name: "userinfo", provider: "custom", url: "https://user:pw@ca.example.com/dir", wantErr: "credentials"},
		{name: "empty query", provider: "custom", url: "https://ca.example.com/dir?", wantErr: "query"},
		{name: "query", provider: "custom", url: "https://ca.example.com/dir?token=x", wantErr: "credentials"},
		{name: "unparsable", provider: "custom", url: "https://ca.example.com/%zz", wantErr: "ssl.acme.directory_url"},
		{name: "missing bundle", provider: "custom", url: "https://ca.example.com/dir", bundle: filepath.Join(dir, "absent.pem"), wantErr: "ssl.acme.ca_bundle"},
		{name: "bundle is a directory", provider: "custom", url: "https://ca.example.com/dir", bundle: dir, wantErr: "regular file"},
		{name: "url without custom", email: "admin@example.com", provider: "letsencrypt", url: "https://ca.example.com/dir", wantErr: "provider custom"},
		{name: "bundle without custom", provider: "", bundle: bundle, wantErr: "provider custom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validStateConfig("6h")
			cfg.SSL.ACME.Email = tt.email
			cfg.SSL.ACME.Provider = tt.provider
			cfg.SSL.ACME.DirectoryURL = tt.url
			cfg.SSL.ACME.CABundle = tt.bundle
			err := cfg.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
			assert.NotContains(t, err.Error(), "pw@", "the URL's credentials must not be echoed")
			assert.NotContains(t, err.Error(), "token=x", "the URL's query must not be echoed")
		})
	}
}

func TestLoadDefaultsACMEChallengeToHTTP01(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0644))
	cfg, err := config.Load(path)
	require.NoError(t, err)
	assert.Equal(t, "http-01", cfg.SSL.ACME.Challenge)
}

func TestStatePathIgnoresKeysLoadRefuses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	require.NoError(t, os.WriteFile(path, []byte("certs_dir: /etc/phpanel/certs\n"), 0o600))
	got, err := config.StatePath(path)
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/phpanel/agent.state", got, "the default applies")

	require.NoError(t, os.WriteFile(path, []byte("state:\n  path: /srv/agent.state\ndns_cluster:\n  enabled: true\n"), 0o600))
	got, err = config.StatePath(path)
	require.NoError(t, err)
	assert.Equal(t, "/srv/agent.state", got)

	t.Setenv("PHPANEL_STATE__PATH", "/srv/env.state")
	got, err = config.StatePath(path)
	require.NoError(t, err)
	assert.Equal(t, "/srv/env.state", got, "the environment overrides the file, as in Load")

	_, err = config.StatePath(filepath.Join(dir, "missing.yaml"))
	require.Error(t, err)
}
