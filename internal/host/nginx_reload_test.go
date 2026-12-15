package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
)

// TestHostReloadPutsBackMissingStaticRules proves the host certificate and
// MTA-STS reload checks nginx first, after a static site's missing rules
// file was put back, and reports the reload.
func TestHostReloadPutsBackMissingStaticRules(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	staticDir := filepath.Join(root, "static")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	rulesPath := filepath.Join(staticDir, "static.example.conf")
	include := "include " + rulesPath + ";"
	require.NoError(t, os.WriteFile(filepath.Join(configDir, "static.example.conf"),
		[]byte("server {\n    server_name static.example;\n    "+include+"\n}\n"), 0o644))
	web := nginx.NewProvisioner(configDir, "/run/phpanel", filepath.Join(root, "certs"), nil).WithStaticDir(staticDir)
	t.Cleanup(web.GuardStaticRules())

	validations, reloads := 0, 0
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
		validations++
		vhost, err := os.ReadFile(filepath.Join(configDir, "static.example.conf"))
		require.NoError(t, err)
		if _, statErr := os.Stat(rulesPath); strings.Contains(string(vhost), include) && os.IsNotExist(statErr) {
			return platform.CmdResult{ExitCode: 1, Stderr: "open() " + rulesPath + " failed"}, nil
		}
		return platform.CmdResult{}, nil
	})
	exec.RegisterFunc("systemctl", func([]string) (platform.CmdResult, error) {
		reloads++
		return platform.CmdResult{}, nil
	})
	require.NoError(t, reloadNginx(context.Background(), platform.NewDebianProvider("debian", "13", exec)))
	assert.FileExists(t, rulesPath)
	assert.Equal(t, 1, validations)
	assert.Equal(t, 1, reloads)
	assert.True(t, web.StaticStatus("static.example").Loaded)
}
