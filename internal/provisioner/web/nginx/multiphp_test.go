package nginx

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func multiPHPWebTenant() *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		ID:       "t1",
		Username: "alice",
		HomeDir:  "/home/alice",
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{
			{Name: "main.example", DocumentRoot: "public_html"},
			{Name: "legacy.example", DocumentRoot: "public_html/legacy", PHPVersion: "8.3"},
		},
	}
}

func TestRenderVHostRoutesDomainToItsPool(t *testing.T) {
	tenant := multiPHPWebTenant()

	inherit, err := RenderVHost(tenant, tenant.Domains[0], "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, inherit, "fastcgi_pass unix:/run/phpanel/alice/alice.sock;")

	override, err := RenderVHost(tenant, tenant.Domains[1], "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, override, "fastcgi_pass unix:/run/phpanel/alice/alice.php-8.3.sock;")
	assert.NotContains(t, override, "fastcgi_pass unix:/run/phpanel/alice/alice.sock;")
}

func TestRenderVHostRejectsMalformedPHPOverride(t *testing.T) {
	tenant := multiPHPWebTenant()
	bad := provisioner.DomainInfo{Name: "evil.example", PHPVersion: "../escape"}

	_, err := RenderVHost(tenant, bad, "/run/phpanel", t.TempDir())
	require.ErrorContains(t, err, "evil.example")
}

func TestRenderVHostLegacyEmptyTenantVersionKeepsSocket(t *testing.T) {
	tenant := multiPHPWebTenant()
	tenant.Runtime.Version = ""
	tenant.Domains[0].PHPVersion = ""

	vhost, err := RenderVHost(tenant, tenant.Domains[0], "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, vhost, "fastcgi_pass unix:/run/phpanel/alice/alice.sock;")
}

func TestRenderVHostNonPHPRuntimeKeepsTenantSocket(t *testing.T) {
	tenant := multiPHPWebTenant()
	tenant.Runtime = provisioner.RuntimeInfo{Runtime: "python", Version: "3.12"}

	vhost, err := RenderVHost(tenant, tenant.Domains[1], "/run/phpanel", t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, vhost, "proxy_pass http://unix:/run/phpanel/alice/alice.sock;")
}

func TestSubdomainVHostInheritsParentPool(t *testing.T) {
	tenant := multiPHPWebTenant()
	tenant.Subdomains = []provisioner.SubdomainInfo{
		{Name: "shop.legacy.example", DocumentRoot: "public_html/shop"},
		{Name: "www.main.example"},
	}

	shop, err := renderSubdomainVHost(tenant, tenant.Subdomains[0], "/run/phpanel", t.TempDir(), DefaultModsecDir, t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, shop, "fastcgi_pass unix:/run/phpanel/alice/alice.php-8.3.sock;")

	www, err := renderSubdomainVHost(tenant, tenant.Subdomains[1], "/run/phpanel", t.TempDir(), DefaultModsecDir, t.TempDir())
	require.NoError(t, err)
	assert.Contains(t, www, "fastcgi_pass unix:/run/phpanel/alice/alice.sock;")
}

func TestProvisionRoutesPHPVHostsToEffectivePools(t *testing.T) {
	tenant := multiPHPWebTenant()
	tenant.HomeDir = t.TempDir()
	tenant.Subdomains = []provisioner.SubdomainInfo{
		{Name: "shop.legacy.example", DocumentRoot: "public_html/shop"},
		{Name: "www.main.example"},
	}
	configDir := t.TempDir()
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	tests := []struct {
		name       string
		wantSocket string
	}{
		{name: "main.example", wantSocket: "alice.sock"},
		{name: "legacy.example", wantSocket: "alice.php-8.3.sock"},
		{name: "shop.legacy.example", wantSocket: "alice.php-8.3.sock"},
		{name: "www.main.example", wantSocket: "alice.sock"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(configDir, tt.name+".conf"))
			require.NoError(t, err)
			assert.Contains(t, string(data), "fastcgi_pass unix:/run/phpanel/alice/"+tt.wantSocket+";")
		})
	}
}
