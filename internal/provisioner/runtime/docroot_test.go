package runtime_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
)

// TestRenderPHPPoolRejectsUnsafeDocumentRoot proves the php-fpm pool never
// chdirs into a path outside the tenant home, and that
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

// With doc_root set, PHP ignores the script path nginx sends and opens the
// script below doc_root, so every site of the pool would run the first one's.
func assertNoPoolDocRoot(t *testing.T, pool string) {
	t.Helper()
	assert.NotContains(t, pool, "doc_root")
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
	assertNoPoolDocRoot(t, pool)
}

// TestPHPPoolSkipsStaticDomains: a static site's document root is a link
// that changes with each version; the PHP pool keeps the directory it had.
func TestPHPPoolSkipsStaticDomains(t *testing.T) {
	static := provisioner.DomainInfo{
		Name:         "static.example",
		DocumentRoot: provisioner.StaticDocumentRoot("static.example"),
		StaticSite:   &provisioner.StaticSiteInfo{Site: "static.example"},
	}
	for name, tc := range map[string]struct {
		domains []provisioner.DomainInfo
		want    string
	}{
		"next PHP domain": {
			domains: []provisioner.DomainInfo{static, {Name: "php.example", DocumentRoot: "sites/php"}},
			want:    "/home/alice/sites/php",
		},
		"default": {
			domains: []provisioner.DomainInfo{static},
			want:    "/home/alice/public_html",
		},
	} {
		t.Run(name, func(t *testing.T) {
			def, version := phpPoolDefVersion()
			tenant := &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  "/home/alice",
				Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.3"},
				Domains:  tc.domains,
			}

			spec, err := runtime.RenderLaunchSpec(tenant, def, version, "/run/phpanel", "/etc/phpanel/runtime")

			require.NoError(t, err)
			require.Len(t, spec.GeneratedFiles, 1)
			pool := string(spec.GeneratedFiles[0].Content)
			assert.Contains(t, pool, "chdir = "+tc.want+"\n")
			assertNoPoolDocRoot(t, pool)
		})
	}
}
