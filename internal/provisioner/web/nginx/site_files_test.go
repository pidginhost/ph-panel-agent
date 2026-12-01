package nginx_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func siteFilesTenant(homeDir string) *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{{
			Name:       "site.example",
			SSLEnabled: true,
			ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
				Path:  "/admin",
				Realm: "Members",
				Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "editor", PasswordHash: "$2y$10$abcdefghijklmnopqrstuv"}},
			}},
			ErrorPages: []provisioner.ErrorPageInfo{
				{StatusCode: 404, Content: "<h1>gone</h1>"},
				{StatusCode: 500, Content: "<h1>boom</h1>"},
			},
		}},
	}
}

type treeEntry struct {
	mode  fs.FileMode
	size  int64
	mtime time.Time
	inode uint64
}

func snapshotConfigTree(t *testing.T, root string) map[string]treeEntry {
	t.Helper()
	out := make(map[string]treeEntry)
	require.NoError(t, filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		out[path] = treeEntry{mode: info.Mode(), size: info.Size(), mtime: info.ModTime(), inode: uint64(st.Ino)}
		return nil
	}))
	return out
}

// TestRenderVHostWithDirsMatchesWebProvision pins the one render path the
// SSL provisioner uses for TLS rewrites to the vhost the web provisioner
// writes, protected directories and custom error pages included.
func TestRenderVHostWithDirsMatchesWebProvision(t *testing.T) {
	root := t.TempDir()
	dirs := nginx.VHostDirs{
		ConfigDir:  filepath.Join(root, "nginx", "sites-enabled"),
		SocketDir:  "/run/phpanel",
		CertDir:    filepath.Join(root, "certs"),
		ModsecDir:  nginx.DefaultModsecDir,
		DomlogsDir: filepath.Join(root, "domlogs"),
	}
	require.NoError(t, os.MkdirAll(dirs.ConfigDir, 0o755))
	certDir := filepath.Join(dirs.CertDir, "site.example")
	require.NoError(t, os.MkdirAll(certDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(certDir, "cert.pem"), []byte("cert"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(certDir, "key.pem"), []byte("key"), 0o600))
	tenant := siteFilesTenant(filepath.Join(root, "home", "alice"))

	web := nginx.NewProvisioner(dirs.ConfigDir, dirs.SocketDir, dirs.CertDir, nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(dirs.DomlogsDir)
	_, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)
	written, err := os.ReadFile(filepath.Join(dirs.ConfigDir, "site.example.conf"))
	require.NoError(t, err)

	rendered, err := nginx.RenderVHostWithDirs(tenant, tenant.Domains[0], dirs)
	require.NoError(t, err)
	assert.Equal(t, string(written), rendered)
	assert.Contains(t, rendered, "listen 443 ssl;")
	assert.Contains(t, rendered, `auth_basic "Members";`)
	assert.Contains(t, rendered, "error_page 404 /__phpanel_errors/404.html;")
	assert.Contains(t, rendered, "error_page 500 /__phpanel_errors/500.html;")
}

// TestWebProvisionLeavesUnchangedSiteFilesAlone proves a web pass with no
// drift rewrites neither the vhost nor the htpasswd and error page files it
// renders from, so nginx never sees them missing or half written.
func TestWebProvisionLeavesUnchangedSiteFilesAlone(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "nginx", "sites-enabled")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	tenant := siteFilesTenant(filepath.Join(root, "home", "alice"))
	web := nginx.NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(filepath.Join(root, "domlogs"))

	_, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)
	before := snapshotConfigTree(t, filepath.Dir(configDir))
	require.NotEmpty(t, before)

	result, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Zero(t, result.Changed)
	assert.Equal(t, before, snapshotConfigTree(t, filepath.Dir(configDir)))
}

// TestWebProvisionReplacesChangedSiteFiles proves the change-aware writes
// still converge: changed users and page content are rewritten, a cleared
// code's page is removed, and the vhost drops its error_page line.
func TestWebProvisionReplacesChangedSiteFiles(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "nginx", "sites-enabled")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	tenant := siteFilesTenant(filepath.Join(root, "home", "alice"))
	web := nginx.NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(filepath.Join(root, "domlogs"))
	_, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)

	authFiles, err := filepath.Glob(filepath.Join(configDir, ".auth", "alice", "*.htpasswd"))
	require.NoError(t, err)
	require.Len(t, authFiles, 1)
	pageDirs, err := filepath.Glob(filepath.Join(configDir, ".errorpages", "alice", "*"))
	require.NoError(t, err)
	require.Len(t, pageDirs, 1)

	tenant.Domains[0].ProtectedDirs[0].Users = []provisioner.ProtectedDirectoryUserInfo{{Username: "owner", PasswordHash: "$2y$10$zyxwvutsrqponmlkjihgfe"}}
	tenant.Domains[0].ErrorPages = []provisioner.ErrorPageInfo{
		{StatusCode: 404, Content: "<h1>moved</h1>"},
		{StatusCode: 500, Content: "  "},
	}
	_, err = web.Provision(context.Background(), tenant)
	require.NoError(t, err)

	users, err := os.ReadFile(authFiles[0])
	require.NoError(t, err)
	assert.Equal(t, "owner:$2y$10$zyxwvutsrqponmlkjihgfe\n", string(users))
	page, err := os.ReadFile(filepath.Join(pageDirs[0], "404.html"))
	require.NoError(t, err)
	assert.Equal(t, "<h1>moved</h1>", string(page))
	assert.NoFileExists(t, filepath.Join(pageDirs[0], "500.html"))
	conf, err := os.ReadFile(filepath.Join(configDir, "site.example.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(conf), "error_page 404 /__phpanel_errors/404.html;")
	assert.NotContains(t, string(conf), "error_page 500")
}

// TestWebProvisionReplacesLinkedErrorPageDir proves a link at the error
// page directory is replaced by a real directory, never written through.
func TestWebProvisionReplacesLinkedErrorPageDir(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "nginx", "sites-enabled")
	require.NoError(t, os.MkdirAll(configDir, 0o755))
	tenant := siteFilesTenant(filepath.Join(root, "home", "alice"))
	web := nginx.NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).
		WithDomlogsDir(filepath.Join(root, "domlogs"))
	_, err := web.Provision(context.Background(), tenant)
	require.NoError(t, err)
	pageDirs, err := filepath.Glob(filepath.Join(configDir, ".errorpages", "alice", "*"))
	require.NoError(t, err)
	require.Len(t, pageDirs, 1)

	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "404.html"), []byte("outside"), 0o600))
	require.NoError(t, os.RemoveAll(pageDirs[0]))
	require.NoError(t, os.Symlink(outside, pageDirs[0]))

	_, err = web.Provision(context.Background(), tenant)
	require.NoError(t, err)

	info, err := os.Lstat(pageDirs[0])
	require.NoError(t, err)
	assert.True(t, info.IsDir(), "the link must be replaced by a real directory")
	body, err := os.ReadFile(filepath.Join(outside, "404.html"))
	require.NoError(t, err)
	assert.Equal(t, "outside", string(body))
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Len(t, entries, 1)
	page, err := os.ReadFile(filepath.Join(pageDirs[0], "404.html"))
	require.NoError(t, err)
	assert.Equal(t, "<h1>gone</h1>", string(page))
}
