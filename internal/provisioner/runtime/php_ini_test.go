package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
)

func renderPHPPoolWithSettings(settings map[string]string) (*runtime.LaunchSpec, error) {
	def, version := phpPoolDefVersion()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3", Settings: settings},
	}
	return runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
}

// A php.ini override value lands verbatim after "php_admin_value[key] = " in
// the php-fpm pool file, so a newline starts a new pool or global directive
// and '[' opens a new section. Every such override must be refused, not
// dropped, so the tenant sees why its settings did not apply.
func TestRenderPHPPoolRejectsIniOverrideInjection(t *testing.T) {
	const injected = "pm.max_children = 500"
	tests := []struct {
		name     string
		settings map[string]string
	}{
		{name: "newline in value", settings: map[string]string{"date.timezone": "UTC\n" + injected}},
		{name: "carriage return in value", settings: map[string]string{"date.timezone": "UTC\r" + injected}},
		{name: "section in value", settings: map[string]string{"date.timezone": "UTC\n[www]\nlisten = /run/phpanel/bob/bob.sock"}},
		{name: "opening bracket in value", settings: map[string]string{"date.timezone": "[www]"}},
		{name: "closing bracket in value", settings: map[string]string{"date.timezone": "UTC]"}},
		{name: "comment in value", settings: map[string]string{"memory_limit": "256M ; " + injected}},
		{name: "semicolon in value", settings: map[string]string{"date.timezone": "UTC;"}},
		{name: "quote in value", settings: map[string]string{"date.timezone": `"UTC"`}},
		{name: "environment expansion in value", settings: map[string]string{"date.timezone": "${PHPANEL_SECRET}"}},
		{name: "equals in value", settings: map[string]string{"date.timezone": "UTC=x"}},
		{name: "NUL in value", settings: map[string]string{"date.timezone": "UTC\x00"}},
		{name: "space in value", settings: map[string]string{"date.timezone": "UTC x"}},
		{name: "expression in numeric value", settings: map[string]string{"error_reporting": "E_ALL & ~E_NOTICE"}},
		{name: "newline in key", settings: map[string]string{"memory_limit]\nlisten = /run/phpanel/bob/bob.sock\n[x": "1"}},
		{name: "bracket in key", settings: map[string]string{"memory_limit]": "256M"}},
		{name: "semicolon in key", settings: map[string]string{"memory_limit;": "256M"}},
		{name: "pool directive as key", settings: map[string]string{"pm.max_children": "500"}},
		{name: "agent-managed admin value", settings: map[string]string{"doc_root": "/"}},
		{name: "security directive", settings: map[string]string{"open_basedir": "/"}},
		{name: "unsupported directive", settings: map[string]string{"zlib.output_compression": "On"}},
		{name: "size that is not a size", settings: map[string]string{"memory_limit": "lots"}},
		{name: "integer that is not an integer", settings: map[string]string{"max_execution_time": "30s"}},
		{name: "boolean that is not a boolean", settings: map[string]string{"display_errors": "stderr"}},
		{name: "empty value", settings: map[string]string{"memory_limit": ""}},
		{name: "oversized value", settings: map[string]string{"date.timezone": strings.Repeat("A", 200)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := renderPHPPoolWithSettings(tt.settings)
			require.ErrorContains(t, err, "php.ini override")
			assert.Nil(t, spec)
			assert.NotContains(t, err.Error(), injected, "the rejected payload must not be echoed into logs and events")
			assert.NotContains(t, err.Error(), "\n")
		})
	}
}

func TestRenderPHPPoolWritesSupportedIniOverrides(t *testing.T) {
	settings := map[string]string{
		"memory_limit":           "256M",
		"post_max_size":          "64m",
		"upload_max_filesize":    "1073741824",
		"max_execution_time":     "120",
		"max_input_time":         "-1",
		"max_file_uploads":       "+20",
		"max_input_vars":         "5000",
		"error_reporting":        "32767",
		"default_socket_timeout": "60",
		"session.gc_maxlifetime": "1440",
		"display_errors":         "Off",
		"date.timezone":          "America/Argentina/Buenos_Aires",
		"workers":                "4",
	}
	spec, err := renderPHPPoolWithSettings(settings)
	require.NoError(t, err)
	require.Len(t, spec.GeneratedFiles, 1)
	config := string(spec.GeneratedFiles[0].Content)
	for key, value := range settings {
		if key == "workers" {
			assert.NotContains(t, config, "php_admin_value[workers]", "workers is the agent's own knob, not a php.ini directive")
			continue
		}
		assert.Contains(t, config, "php_admin_value["+key+"] = "+value+"\n")
	}
	for _, tz := range []string{"UTC", "Etc/GMT+5", "America/Port-au-Prince", "America/North_Dakota/New_Salem"} {
		_, err := renderPHPPoolWithSettings(map[string]string{"date.timezone": tz})
		assert.NoError(t, err, tz)
	}
}

func TestPHPProvisionRejectsUnsafeIniOverrideAndKeepsRunningPool(t *testing.T) {
	h := newMultiPoolHarness(t)
	tenant := multiPHPTenant(t, h.dir, provisioner.DomainInfo{Name: "a.com"})
	_, err := h.p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.Equal(t, 1, h.launcher.Launches())
	running := h.launcher.LastProcess()
	confPath := filepath.Join(h.dir, "runtime", "alice", "alice.conf")
	before, err := os.ReadFile(confPath)
	require.NoError(t, err)

	tenant.Runtime.Settings = map[string]string{"date.timezone": "UTC\npm.max_children = 500"}
	_, err = h.p.Provision(context.Background(), tenant)
	require.ErrorContains(t, err, "php.ini override")

	after, err := os.ReadFile(confPath)
	require.NoError(t, err)
	assert.Equal(t, before, after, "a rejected override must never reach the pool file")
	assert.NotContains(t, string(after), "pm.max_children = 500")
	assert.False(t, running.Killed(), "the last valid pool keeps serving until the override is fixed")
	assert.Equal(t, 1, h.launcher.Launches())
}
