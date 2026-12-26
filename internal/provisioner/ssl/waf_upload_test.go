package ssl_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestTLSRewriteAfterWAFUploadLimitUpgrade(t *testing.T) {
	forEachTLSPath(t, func(t *testing.T, viaACME bool) {
		r := newTLSReconcile(t, viaACME)
		modsecDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(modsecDir, ".ready"), []byte("phpanel-waf-v1\n"), 0o644))
		for _, name := range []string{"modsecurity.conf", "crs.conf", "csm-pack.conf"} {
			require.NoError(t, os.WriteFile(filepath.Join(modsecDir, name), []byte("present\n"), 0o644))
		}
		r.web.WithModsecDir(modsecDir).WithPageCacheDir(t.TempDir())
		r.tls.WithModsecDir(modsecDir)
		r.tenant.Runtime.Settings = map[string]string{"post_max_size": "128M"}
		r.tenant.Domains[0].WAFMode = " ON "
		r.tenant.Subdomains = []provisioner.SubdomainInfo{{Name: "shop.site.example"}}

		_, err := r.web.Provision(t.Context(), r.tenant)
		require.NoError(t, err)
		const limit = "SecRequestBodyLimit 67108864\n"
		names := []string{"site.example.conf", "shop.site.example.conf"}
		// The previous rules had the same engine mode but no body override.
		for _, name := range names {
			path := filepath.Join(modsecDir, "domains", name)
			rules, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Contains(t, string(rules), limit)
			old := strings.Replace(string(rules), limit, "", 1)
			require.NoError(t, os.WriteFile(path, []byte(old), 0o644))
		}
		before := r.conf(t)
		_, err = r.tls.Provision(t.Context(), r.tenant)
		require.ErrorContains(t, err, "do not match the requested mode")
		require.Equal(t, before, r.conf(t))

		webChanged, _ := r.pass(t)
		assert.Equal(t, 2, webChanged, "both rules files needed repair even with unchanged vhosts")
		require.Contains(t, r.conf(t), "listen 443 ssl;")
		for _, name := range names {
			vhost, err := os.ReadFile(filepath.Join(r.nginxDir, name))
			require.NoError(t, err)
			assert.Contains(t, string(vhost), "client_max_body_size 64m;")
			path := filepath.Join(modsecDir, "domains", name)
			assert.Contains(t, string(vhost), "modsecurity_rules_file "+path+";")
			rules, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Contains(t, string(rules), limit)
		}
		reloads := *r.reloads
		r.pass(t)
		assert.Equal(t, reloads, *r.reloads)
	})
}
