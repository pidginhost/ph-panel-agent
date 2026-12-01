package nginx_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestLocationConflictsLeaveActiveSiteFilesUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name     string
		conflict func(*provisioner.DomainInfo)
		wantErr  string
	}{
		{"duplicate redirect", func(d *provisioner.DomainInfo) {
			r := provisioner.HTTPRedirectInfo{SourcePath: "/old", TargetURL: "https://target.example"}
			d.Redirects = []provisioner.HTTPRedirectInfo{r, r}
		}, "location = /old"},
		{"redirect and protected directory", func(d *provisioner.DomainInfo) {
			d.Redirects = []provisioner.HTTPRedirectInfo{{SourcePath: "/admin", TargetURL: "https://target.example"}}
		}, "location = /admin"},
		{"redirect and directory index", func(d *provisioner.DomainInfo) {
			d.Redirects = []provisioner.HTTPRedirectInfo{{SourcePath: "/files/", TargetURL: "https://target.example", PreservePath: true}}
			d.DirectoryIndexRules = []provisioner.DirectoryIndexRuleInfo{{Path: "/files", Mode: "enabled"}}
		}, "location /files/"},
		{"reserved redirect", func(d *provisioner.DomainInfo) {
			d.Redirects = []provisioner.HTTPRedirectInfo{{SourcePath: "/__phpanel_errors/404.html", TargetURL: "https://target.example"}}
		}, "reserved"},
		{"reserved protected directory", func(d *provisioner.DomainInfo) {
			rule := d.ProtectedDirs[0]
			rule.Path = "/.well-known/acme-challenge"
			d.ProtectedDirs = append(d.ProtectedDirs, rule)
		}, "reserved"},
		{"duplicate root protection", func(d *provisioner.DomainInfo) {
			rule := d.ProtectedDirs[0]
			rule.Path = "/"
			d.ProtectedDirs = append(d.ProtectedDirs, rule, rule)
		}, "duplicate protected directory /"},
		{"disabled authentication realm", func(d *provisioner.DomainInfo) {
			d.ProtectedDirs[0].Realm = "off"
		}, "realm"},
		{"realm with leading control", func(d *provisioner.DomainInfo) {
			d.ProtectedDirs[0].Realm = "\nMembers"
		}, "realm"},
		{"oversized realm", func(d *provisioner.DomainInfo) {
			d.ProtectedDirs[0].Realm = strings.Repeat("a", 4095)
		}, "realm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			configDir := filepath.Join(root, "nginx", "sites-enabled")
			require.NoError(t, os.MkdirAll(configDir, 0o755))
			require.NoError(t, os.MkdirAll(filepath.Join(root, "logrotate"), 0o755))
			plat := &recordingPlatform{webUser: "www-data"}
			web := newTestProvisioner(configDir, "/run/phpanel", filepath.Join(root, "certs"), plat).
				WithLogrotateDir(filepath.Join(root, "logrotate")).WithDomlogsDir(filepath.Join(root, "domlogs"))
			tenant := siteFilesTenant(filepath.Join(root, "home", "alice"))
			other := tenant.Domains[0]
			other.Name = "other.example"
			tenant.Domains = append(tenant.Domains, other)
			_, err := web.Provision(context.Background(), tenant)
			require.NoError(t, err)
			before := snapshotConfigTree(t, root)
			checks, reloads := plat.configValidateCalls, plat.serviceReloadCalls

			// Existing workers read these files without waiting for a reload.
			for i := range tenant.Domains {
				tenant.Domains[i].ProtectedDirs = []provisioner.ProtectedDirectoryInfo{{
					Path: "/admin", Realm: "Changed members",
					Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "replacement", PasswordHash: "test-hash"}},
				}}
				tenant.Domains[i].ErrorPages = []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "changed page"}}
			}
			tc.conflict(&tenant.Domains[1])
			_, err = web.Provision(context.Background(), tenant)
			require.ErrorContains(t, err, tc.wantErr)
			assert.Equal(t, before, snapshotConfigTree(t, root))
			assert.Equal(t, checks, plat.configValidateCalls)
			assert.Equal(t, reloads, plat.serviceReloadCalls)

			tenant.Domains[1] = tenant.Domains[0]
			tenant.Domains[1].Name = "other.example"
			_, err = web.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Greater(t, plat.serviceReloadCalls, reloads)
			conf, err := os.ReadFile(filepath.Join(configDir, "other.example.conf"))
			require.NoError(t, err)
			assert.Contains(t, string(conf), `auth_basic "Changed members";`)
		})
	}
}
