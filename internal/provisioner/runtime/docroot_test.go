package runtime_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
)

// TestRenderPHPPoolRejectsUnsafeDocumentRoot proves the php-fpm pool never
// chdirs into, or sets doc_root to, a path outside the tenant home, and that
// a newline in the root cannot append pool directives.
func TestRenderPHPPoolRejectsUnsafeDocumentRoot(t *testing.T) {
	roots := map[string]string{
		"absolute outside home": "/etc",
		"traversal":             "../bob/public_html",
		"directive injection":   "public_html\nphp_admin_value[open_basedir] = /",
	}
	for name, root := range roots {
		t.Run(name, func(t *testing.T) {
			def, version := phpPoolDefVersion()
			tenant := &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  "/home/alice",
				Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
				Domains:  []provisioner.DomainInfo{{Name: "example.com", DocumentRoot: root}},
			}

			spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")

			require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot)
			assert.Nil(t, spec)
		})
	}
}

func TestRenderPHPPoolUsesResolvedDocumentRoot(t *testing.T) {
	def, version := phpPoolDefVersion()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
		Domains:  []provisioner.DomainInfo{{Name: "example.com", DocumentRoot: "/home/alice/public_html/site"}},
	}

	spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")

	require.NoError(t, err)
	require.Len(t, spec.GeneratedFiles, 1)
	pool := string(spec.GeneratedFiles[0].Content)
	assert.Contains(t, pool, "chdir = /home/alice/public_html/site\n")
	assert.Contains(t, pool, "php_admin_value[doc_root] = /home/alice/public_html/site\n")
}
