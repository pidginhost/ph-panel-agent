package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestProtectedDirectoryAuthFilesAndTemplate(t *testing.T) {
	configDir := t.TempDir()
	p := NewProvisioner(configDir, t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"}}
	domain := provisioner.DomainInfo{
		Name:         "example.com",
		DocumentRoot: "public_html",
		ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
			Path:  "/admin",
			Realm: "Members",
			Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "alice", PasswordHash: "$2y$hash"}},
		}},
	}

	protected, err := p.writeProtectedDirectoryFiles(context.Background(), tenant, domain)
	require.NoError(t, err)
	require.Len(t, protected, 1)
	body, err := os.ReadFile(protected[0].UserFile)
	require.NoError(t, err)
	require.Equal(t, "alice:$2y$hash\n", string(body))

	vhost, err := RenderVHostWithAuth(tenant, domain, t.TempDir(), t.TempDir(), protected, nil, "")
	require.NoError(t, err)
	require.Contains(t, vhost, "location = /admin")
	require.Contains(t, vhost, "auth_basic \"Members\";")
	require.Contains(t, vhost, protected[0].UserFile)
}

// htpasswd hashes are readable only by root and the tenant's group, which
// holds the web server user (ensureWebServerTenantGroup) and no other tenant.
// Files and directories an earlier agent left world-readable are tightened.
func TestProtectedDirectoryAuthFilesUseTenantGroup(t *testing.T) {
	configDir := t.TempDir()
	p := NewProvisioner(configDir, t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	gid := otherGroupID(t, configDir)
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: gid}
	domain := provisioner.DomainInfo{
		Name:         "example.com",
		DocumentRoot: "public_html",
		ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
			Path:  "/admin",
			Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "editor", PasswordHash: "$2y$hash"}},
		}},
	}
	dir := filepath.Join(configDir, ".auth", "alice")

	protected, err := p.writeProtectedDirectoryFiles(context.Background(), tenant, domain)
	require.NoError(t, err)
	require.Len(t, protected, 1)
	shared, err := os.Stat(filepath.Dir(dir))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o755), shared.Mode().Perm(), "workers traverse every tenant's auth dir")
	requireModeAndGroup(t, dir, os.ModeDir|0o750, gid)
	requireModeAndGroup(t, protected[0].UserFile, 0o640, gid)

	require.NoError(t, os.Chmod(dir, 0o755))
	require.NoError(t, os.Chmod(protected[0].UserFile, 0o644))
	_, err = p.writeProtectedDirectoryFiles(context.Background(), tenant, domain)
	require.NoError(t, err)
	requireModeAndGroup(t, dir, os.ModeDir|0o750, gid)
	requireModeAndGroup(t, protected[0].UserFile, 0o640, gid)
}

// otherGroupID returns a group, other than the one new files under dir get,
// that this process may give a file. Root can use any id.
func otherGroupID(t *testing.T, dir string) int {
	t.Helper()
	info, err := os.Stat(dir)
	require.NoError(t, err)
	current := int(info.Sys().(*syscall.Stat_t).Gid)
	if os.Geteuid() == 0 {
		return 4242
	}
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, g := range groups {
		if g > 0 && g != current && g != os.Getegid() {
			return g
		}
	}
	t.Skip("needs membership in a second group to observe a group change")
	return 0
}

func requireModeAndGroup(t *testing.T, path string, mode os.FileMode, gid int) {
	t.Helper()
	info, err := os.Lstat(path)
	require.NoError(t, err)
	require.Equal(t, mode, info.Mode()&(os.ModeType|os.ModePerm), path)
	require.Equal(t, uint32(gid), info.Sys().(*syscall.Stat_t).Gid, path)
}

func TestProtectedDirectoryRejectsTraversal(t *testing.T) {
	p := NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	domain := provisioner.DomainInfo{
		Name:         "example.com",
		DocumentRoot: "public_html",
		ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
			Path:  "/../secret",
			Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "alice", PasswordHash: "hash"}},
		}},
	}

	_, err := p.writeProtectedDirectoryFiles(context.Background(), tenant, domain)
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "invalid path") || strings.Contains(err.Error(), "escapes"))
	require.NoFileExists(t, filepath.Join(p.configDir, ".auth", tenant.Username, "example.com.htpasswd"))
}

func TestProtectedDirectoryPreservesRequestHandlers(t *testing.T) {
	for _, runtime := range []string{"php", "static", "python"} {
		t.Run(runtime, func(t *testing.T) {
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", Runtime: provisioner.RuntimeInfo{Runtime: runtime}}
			domain := provisioner.DomainInfo{
				Name:              "site.example",
				ProtectedDirs:     []provisioner.ProtectedDirectoryInfo{{Path: "/admin", Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "editor", PasswordHash: "hash"}}}},
				HotlinkProtection: &provisioner.HotlinkProtectionInfo{Enabled: true, ProtectedExtensions: []string{"jpg"}},
				ErrorPages:        []provisioner.ErrorPageInfo{{StatusCode: 500, Content: "error"}},
			}
			vhost, err := RenderVHostWithDirs(tenant, domain, VHostDirs{ConfigDir: t.TempDir(), CertDir: t.TempDir(), SocketDir: "/run/phpanel", DomlogsDir: t.TempDir()})
			require.NoError(t, err)
			start := strings.Index(vhost, "location ^~ /admin/ {")
			require.NotEqual(t, -1, start)
			end := strings.Index(vhost[start:], "\n    }\n")
			require.NotEqual(t, -1, end)
			prefix := vhost[start : start+end]
			require.Contains(t, prefix, "auth_basic_user_file ")
			require.Contains(t, prefix, `location ~* \.(jpg)$ {`, "hotlink handling must remain inside the authenticated prefix")
			if runtime == "php" {
				require.Contains(t, prefix, `location ~ /\. {`, "hidden files must stay blocked")
				require.Contains(t, prefix, `location ~ \.php(?:$|/) {`, "PHP must keep executing instead of being served as source")
				require.Contains(t, prefix, "fastcgi_intercept_errors on;")
			} else {
				require.NotContains(t, prefix, "fastcgi_pass")
			}
		})
	}
}

func TestDirectoryIndexRuleRejectsProtectedDirectoryOverlap(t *testing.T) {
	cases := []struct {
		name string
		rule provisioner.DirectoryIndexRuleInfo
	}{
		{
			name: "same prefix",
			rule: provisioner.DirectoryIndexRuleInfo{Path: "/private", Mode: "enabled"},
		},
		{
			name: "child prefix",
			rule: provisioner.DirectoryIndexRuleInfo{Path: "/private/downloads", Mode: "enabled"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
			domain := provisioner.DomainInfo{
				Name:         "example.com",
				DocumentRoot: "public_html",
				ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
					Path:  "/private",
					Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "alice", PasswordHash: "hash"}},
				}},
				DirectoryIndexRules: []provisioner.DirectoryIndexRuleInfo{tc.rule},
			}

			protected, err := p.writeProtectedDirectoryFiles(context.Background(), tenant, domain)
			require.NoError(t, err)
			_, err = RenderVHostWithAuth(tenant, domain, t.TempDir(), t.TempDir(), protected, nil, "")
			require.Error(t, err)
			require.Contains(t, err.Error(), "overlaps protected directory")
		})
	}
}

func TestProtectedDirectoryAuthTree(t *testing.T) {
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	domain := provisioner.DomainInfo{
		Name: "example.com", DocumentRoot: "public_html",
		ProtectedDirs: []provisioner.ProtectedDirectoryInfo{{
			Path: "/private", Users: []provisioner.ProtectedDirectoryUserInfo{{Username: "editor", PasswordHash: "hash"}},
		}},
	}
	for _, tc := range []struct {
		name string
		link string
	}{
		{"restrictive shared directory", ""},
		{"shared link", ".auth"},
		{"tenant link", ".auth/alice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := t.TempDir()
			p := NewProvisioner(config, t.TempDir(), t.TempDir(), nil)
			shared := filepath.Join(config, ".auth")
			if tc.link == "" {
				require.NoError(t, os.Mkdir(shared, 0o700))
				_, err := p.writeProtectedDirectoryFiles(t.Context(), tenant, domain)
				require.NoError(t, err)
				info, err := os.Stat(shared)
				require.NoError(t, err)
				require.Equal(t, os.FileMode(0o755), info.Mode().Perm())
				return
			}
			target := t.TempDir()
			link := filepath.Join(config, tc.link)
			require.NoError(t, os.MkdirAll(filepath.Dir(link), 0o755))
			require.NoError(t, os.Symlink(target, link))
			outside := filepath.Join(target, "keep.htpasswd")
			if tc.link == ".auth" {
				require.NoError(t, os.Mkdir(filepath.Join(target, tenant.Username), 0o700))
				outside = filepath.Join(target, tenant.Username, "keep.htpasswd")
			}
			require.NoError(t, os.WriteFile(outside, nil, 0o600))
			_, err := p.writeProtectedDirectoryFiles(t.Context(), tenant, domain)
			require.Error(t, err)
			require.Error(t, p.cleanupProtectedDirectoryFiles(tenant, nil))
			require.FileExists(t, outside)
			entries, err := os.ReadDir(filepath.Dir(outside))
			require.NoError(t, err)
			require.Len(t, entries, 1)
		})
	}
}

func TestPasswordFileNameFitsLongDomains(t *testing.T) {
	label := strings.Repeat("a", 60)
	long := strings.Join([]string{label, label, label, strings.Repeat("b", 52), "com"}, ".")
	one, two := authFileName("x"+long, "/a"), authFileName("y"+long, "/a")
	assert.LessOrEqual(t, len(one), maxFileNameLen)
	assert.NotEqual(t, one, two)
	assert.NotEqual(t, one, authFileName("x"+long, "/b"))
	assert.Regexp(t, `^example-com-[0-9a-f]{16}\.htpasswd$`, authFileName("example.com", "/a"), "existing names stay")
}
