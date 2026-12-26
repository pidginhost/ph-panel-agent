package nginx

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// The web server must take every upload the account's PHP settings take, and
// "0m" would lift the limit instead of lowering it.
func TestVHostBodyLimitFollowsPHPSettings(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		runtime, postMaxSize string
		quota                uint64
		want                 string
	}{
		{"php", "", 0, "10m"},
		{"php", "8M", 0, "10m"},
		{"php", "512M", 0, "512m"},
		{"php", "64m", 0, "64m"},
		{"php", "65536K", 0, "64m"},
		{"php", "67108864", 0, "64m"},
		{"php", "10485761", 0, "11m"},
		{"php", "2G", 0, "512m"},
		{"php", "0", 0, "512m"}, // PHP reads 0 as no limit
		{"php", "99999999999999999999G", 0, "512m"},
		{"php", "8796093022209M", 0, "512m"},
		{"php", "bad", 0, "10m"},
		{"node", "512M", 0, "10m"},
		{"php", "512M", 100 * mib, "100m"},
		{"php", "", 5 * mib, "5m"},
		{"php", "", mib / 2, "524288"},
		{"php", "64M", 11*mib + 1, "11534337"},
	} {
		tenant := goldenTenant(tc.runtime, "8.4")
		tenant.Runtime.Settings = map[string]string{"post_max_size": tc.postMaxSize}
		tenant.Limits.DiskQuotaBytes = tc.quota
		assert.Equal(t, tc.want, maxBodySize(tenant, provisioner.WAFModeOff), "%+v", tc)
	}

	d := siteRulesDomain()
	tenant := goldenTenant("php", "8.4", d)
	tenant.Runtime.Settings = map[string]string{"post_max_size": "128M"}
	vhost, err := RenderVHostWithDirs(tenant, d, staticDirs(t))
	require.NoError(t, err)
	assert.Contains(t, vhost, "client_max_body_size 128m;")
}

// ModSecurity holds a request body in memory several times over, so a site it
// protects takes at most what the rules file lets ModSecurity read. Detection
// refuses nothing and keeps the site's own limit.
func TestVHostBodyLimitOnProtectedSites(t *testing.T) {
	for _, tc := range []struct{ mode, postMaxSize, want string }{
		{"", "512M", "512m"},
		{"detect", "512M", "512m"},
		{"on", "512M", "64m"},
		{"on", "0", "64m"},
		{"on", "64M", "64m"},
		{"on", "32M", "32m"},
		{"on", "", "10m"},
	} {
		tenant := goldenTenant("php", "8.4")
		tenant.Runtime.Settings = map[string]string{"post_max_size": tc.postMaxSize}
		domain := provisioner.DomainInfo{Name: "shop.example.com", WAFMode: tc.mode}
		vhost, err := RenderVHost(tenant, domain, "/run/phpanel", t.TempDir())
		require.NoError(t, err)
		assert.Contains(t, vhost, "client_max_body_size "+tc.want+";", "%+v", tc)
	}
}

// The limits must agree: ModSecurity answers a longer body with 403 only after
// it read all of it.
func TestWAFRulesTakeEveryBodyNginxPassesOn(t *testing.T) {
	on, err := renderWAFRulesFile("on", DefaultModsecDir, "shop.example.com")
	require.NoError(t, err)
	base := strings.Index(on, "Include "+DefaultModsecDir+"/modsecurity.conf\n")
	require.GreaterOrEqual(t, base, 0)
	limit := strings.Index(on, "SecRequestBodyLimit 67108864\n")
	assert.Greater(t, limit, base, "it must override the distribution's limit")
	assert.Equal(t, 1, strings.Count(on, "SecRequestBodyLimit "))

	detect, err := renderWAFRulesFile("detect", DefaultModsecDir, "shop.example.com")
	require.NoError(t, err)
	assert.NotContains(t, detect, "SecRequestBodyLimit")
}

func TestSubdomainUploadLimitFollowsClosestParent(t *testing.T) {
	tenant := goldenTenant("php", "8.4",
		provisioner.DomainInfo{Name: "example.com", WAFMode: "on"},
		provisioner.DomainInfo{Name: "shop.example.com", WAFMode: " Detect "},
	)
	tenant.Runtime.Settings = map[string]string{"post_max_size": "128M"}
	for _, tc := range []struct {
		name  string
		quota uint64
		want  string
	}{
		{"blog.example.com", 0, "64m"},
		{"blog.example.com", 64<<20 - 1, "67108863"},
		{"blog.example.com", 64<<20 + 1, "64m"},
		{"cdn.shop.example.com", 0, "128m"},
		{"cdn.shop.example.com", 64<<20 + 1, "67108865"},
	} {
		tenant.Limits.DiskQuotaBytes = tc.quota
		sub := provisioner.SubdomainInfo{Name: tc.name}
		conf, err := renderSubdomainVHost(tenant, sub, "/run/phpanel", t.TempDir(), DefaultModsecDir, t.TempDir())
		require.NoError(t, err)
		assert.Contains(t, conf, "client_max_body_size "+tc.want+";", "%+v", tc)
	}
}
