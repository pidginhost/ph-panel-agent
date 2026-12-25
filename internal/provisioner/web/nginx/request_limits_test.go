package nginx

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		assert.Equal(t, tc.want, maxBodySize(tenant), "%+v", tc)
	}

	d := siteRulesDomain()
	tenant := goldenTenant("php", "8.4", d)
	tenant.Runtime.Settings = map[string]string{"post_max_size": "128M"}
	vhost, err := RenderVHostWithDirs(tenant, d, staticDirs(t))
	require.NoError(t, err)
	assert.Contains(t, vhost, "client_max_body_size 128m;")
}
