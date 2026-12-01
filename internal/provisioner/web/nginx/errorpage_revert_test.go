package nginx_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func TestRejectedVhostKeepsReferencedErrorPages(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pages []provisioner.ErrorPageInfo
	}{
		{name: "remove all"},
		{name: "remove one", pages: []provisioner.ErrorPageInfo{{StatusCode: 500, Content: "server error"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configDir := filepath.Join(t.TempDir(), "sites-enabled")
			require.NoError(t, os.MkdirAll(configDir, 0o755))
			plat, calls := poisonedNginx(t, "rejected.example", configDir)
			p := newTestProvisioner(configDir, "/run/phpanel", t.TempDir(), plat).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
			tenant := &provisioner.TenantInfo{
				Username: "alice", HomeDir: t.TempDir(), UID: 1001, GID: testTenantGID(),
				Domains: []provisioner.DomainInfo{{Name: "alice.example", ErrorPages: []provisioner.ErrorPageInfo{
					{StatusCode: 404, Content: "not found"}, {StatusCode: 500, Content: "server error"},
				}}},
			}
			_, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			confPath := filepath.Join(configDir, "alice.example.conf")
			original, err := os.ReadFile(confPath)
			require.NoError(t, err)
			var pageDir string
			require.NoError(t, filepath.WalkDir(configDir, func(path string, entry fs.DirEntry, err error) error {
				if err == nil && entry.Name() == "404.html" {
					pageDir = filepath.Dir(path)
				}
				return err
			}))
			require.NotEmpty(t, pageDir)

			tenant.Domains[0].Aliases = []string{"rejected.example"}
			tenant.Domains[0].ErrorPages = tc.pages
			_, err = p.Provision(context.Background(), tenant)
			require.ErrorIs(t, err, nginx.ErrConfigReverted)
			current, err := os.ReadFile(confPath)
			require.NoError(t, err)
			assert.Equal(t, original, current)
			for _, page := range []string{"404.html", "500.html"} {
				assert.FileExists(t, filepath.Join(pageDir, page), "the restored vhost still references this page")
			}
			assert.Equal(t, 1, calls("systemctl"))

			tenant.Domains[0].Aliases = nil
			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.NoFileExists(t, filepath.Join(pageDir, "404.html"))
			if len(tc.pages) == 0 {
				assert.NoDirExists(t, pageDir)
			} else {
				assert.FileExists(t, filepath.Join(pageDir, "500.html"))
			}
			assert.Equal(t, 2, calls("systemctl"))
		})
	}
}
