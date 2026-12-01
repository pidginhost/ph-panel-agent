package runtime_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
)

// PHP runs its session upload progress handler on any multipart POST that
// names the progress field, before any script runs (PHP2Shell). Every pool
// turns the handler off, and a tenant php.ini override cannot turn it on.
func TestRenderPHPPoolDisablesSessionUploadProgress(t *testing.T) {
	def, version := phpPoolDefVersion()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}

	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.NoError(t, err)
	require.Len(t, spec.GeneratedFiles, 1)
	assert.Contains(t, string(spec.GeneratedFiles[0].Content), "php_admin_flag[session.upload_progress.enabled] = off\n")

	tenant.Runtime.Settings = map[string]string{"session.upload_progress.enabled": "1"}
	_, err = runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")
	require.Error(t, err, "a tenant override must not re-enable the handler")
}
