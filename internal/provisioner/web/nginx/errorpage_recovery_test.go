package nginx

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestErrorPageRepairsNonRegularFile(t *testing.T) {
	for _, kind := range []string{"directory", "symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			p := NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil)
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
			domain := provisioner.DomainInfo{
				Name: "site.example",
				ErrorPages: []provisioner.ErrorPageInfo{
					{StatusCode: 404, Content: "not found"},
					{StatusCode: 500, Content: "server error"},
				},
			}
			dir, _, err := p.writeErrorPageFiles(tenant, domain)
			require.NoError(t, err)
			path := filepath.Join(dir, "404.html")
			require.NoError(t, os.Remove(path))
			outside := filepath.Join(t.TempDir(), "keep.html")
			require.NoError(t, os.WriteFile(outside, []byte("outside"), 0o600))
			switch kind {
			case "directory":
				require.NoError(t, os.Mkdir(path, 0o755))
				require.NoError(t, os.Symlink(outside, filepath.Join(path, "link")))
			case "symlink":
				require.NoError(t, os.Symlink(outside, path))
			case "fifo":
				require.NoError(t, syscall.Mkfifo(path, 0o600))
			}

			_, _, err = p.writeErrorPageFiles(tenant, domain)
			require.NoError(t, err, "one reconcile must repair the managed page")
			info, err := os.Lstat(path)
			require.NoError(t, err)
			assert.True(t, info.Mode().IsRegular())
			assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
			body, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, "not found", string(body))
			body, err = os.ReadFile(outside)
			require.NoError(t, err)
			assert.Equal(t, "outside", string(body), "repair must not follow nested links")
		})
	}
}
