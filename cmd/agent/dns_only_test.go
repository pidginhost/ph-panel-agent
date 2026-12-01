package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

func dnsOnlyStartupConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{
		Provisioners: config.ProvisionersConfig{System: "none", DNS: "knot"},
		Runtimes:     config.RuntimesConfig{DefinitionsDir: t.TempDir(), RequireNsjail: true},
	}
	// A hand-edited DNS-only config that still turns webmail DAV on.
	cfg.DAV.Enabled = true
	cfg.DAV.Draft.Enabled = true
	return cfg
}

// Host bootstrap skips nsjail on system "none". A DNS-only agent must
// therefore never reach runtime launcher selection, which fails without
// nsjail when require_nsjail is set, and must not start the DAV listener.
func TestDNSOnlyStartupSkipsRuntimesAndDAV(t *testing.T) {
	cfg := dnsOnlyStartupConfig(t)
	require.True(t, cfg.IsDNSOnly())

	applyDNSOnlyProfile(cfg)
	assert.False(t, cfg.DAV.Enabled, "dav.enabled")
	assert.False(t, cfg.DAV.Draft.Enabled, "dav.draft.enabled")
	// No definitions: no runtime packages in host bootstrap, and run()
	// builds no runtime provisioner, so selectRuntimeLauncher never runs.
	assert.Nil(t, runtimeDefinitions(cfg))
}

func TestHostingStartupKeepsRuntimesAndDAV(t *testing.T) {
	cfg := dnsOnlyStartupConfig(t)
	cfg.Provisioners.System = ""
	cfg.Provisioners.Web = "nginx"
	require.False(t, cfg.IsDNSOnly())

	applyDNSOnlyProfile(cfg)
	assert.True(t, cfg.DAV.Enabled)
	assert.True(t, cfg.DAV.Draft.Enabled)
	// The empty on-disk dir falls back to the embedded definitions.
	assert.NotEmpty(t, runtimeDefinitions(cfg))
}

func TestDNSOnlyStartupDisablesLeftoverMailSettings(t *testing.T) {
	for _, system := range []string{"none", " None "} {
		t.Run(system, func(t *testing.T) {
			cfg := dnsOnlyStartupConfig(t)
			cfg.Provisioners.System = system
			cfg.Provisioners.DNS = " Knot "
			cfg.Provisioners.Mail.Spam = "rspamd"
			applyDNSOnlyProfile(cfg)
			assert.Empty(t, cfg.Provisioners.Mail.Spam, "DNS-only bootstrap must not install rspamd")
			assert.Equal(t, "none", cfg.Provisioners.System, "host bootstrap uses the canonical system selector")
			assert.Equal(t, "knot", cfg.Provisioners.DNS, "host bootstrap must install and configure Knot")
		})
	}
}
