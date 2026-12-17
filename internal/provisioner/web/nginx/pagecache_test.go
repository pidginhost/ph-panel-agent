package nginx

import (
	"context"
	"crypto/md5" // #nosec G501 -- nginx names cache files by the MD5 of the key; not used for security
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func pageCacheTenant(root string, quota uint64, domains ...provisioner.DomainInfo) *provisioner.TenantInfo {
	return &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  filepath.Join(root, "home"),
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Limits:   provisioner.ResourceLimits{PageCacheMaxBytes: quota},
		Domains:  domains,
		Subdomains: []provisioner.SubdomainInfo{
			{Name: "blog.example.com", DocumentRoot: "blog"},
		},
	}
}

// The zone is declared only while a vhost uses it, and turning the cache
// off removes the declaration and the cached pages.
func TestPageCacheZoneLifecycle(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	require.NoError(t, os.Mkdir(configDir, 0o755))
	cacheBase := filepath.Join(root, "cache", "phpanel")
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).WithPageCacheDir(cacheBase)
	zonePath := filepath.Join(confDPath(configDir), "phpanel-pagecache-alice.conf")

	cached := provisioner.DomainInfo{Name: "example.com", DocumentRoot: "public_html", PageCache: true}
	tenant := pageCacheTenant(root, 64<<20, cached)
	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	zone, err := os.ReadFile(zonePath)
	require.NoError(t, err)
	assert.Contains(t, string(zone), "fastcgi_cache_path "+filepath.Join(cacheBase, "alice")+
		" levels=1:2 keys_zone=ph_alice:1m max_size=67108864 inactive=60m use_temp_path=off;")
	info, err := os.Stat(cacheBase)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o711), info.Mode().Perm(), "workers traverse the base, nobody lists it")

	shared, err := os.ReadFile(filepath.Join(confDPath(configDir), pageCacheHTTPFile))
	require.NoError(t, err)
	assert.Contains(t, string(shared), "$ph_cache_skip")

	vhost, err := os.ReadFile(filepath.Join(configDir, "example.com.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(vhost), "fastcgi_cache ph_alice;")
	sub, err := os.ReadFile(filepath.Join(configDir, "blog.example.com.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(sub), "fastcgi_cache ph_alice;", "a subdomain follows its parent")

	// Pages nginx stored meanwhile.
	leaf := filepath.Join(cacheBase, "alice", "c", "29")
	require.NoError(t, os.MkdirAll(leaf, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(leaf, strings.Repeat("a", 29)+"29c"), []byte("x"), 0o600))

	for name, off := range map[string]*provisioner.TenantInfo{
		"quota removed":  pageCacheTenant(root, 0, cached),
		"domain toggled": pageCacheTenant(root, 64<<20, provisioner.DomainInfo{Name: "example.com", DocumentRoot: "public_html"}),
	} {
		_, err := p.Provision(context.Background(), tenant)
		require.NoError(t, err, name)
		require.NoError(t, os.MkdirAll(leaf, 0o700))

		_, err = p.Provision(context.Background(), off)
		require.NoError(t, err, name)
		assert.NoFileExists(t, zonePath, name)
		assert.NoDirExists(t, filepath.Join(cacheBase, "alice"), name)
		vhost, err := os.ReadFile(filepath.Join(configDir, "example.com.conf"))
		require.NoError(t, err)
		assert.NotContains(t, string(vhost), "fastcgi_cache", name)
	}

	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(leaf, 0o700))
	_, err = p.Deprovision(context.Background(), tenant)
	require.NoError(t, err)
	assert.NoFileExists(t, zonePath)
	assert.NoDirExists(t, filepath.Join(cacheBase, "alice"))
}

// A static site or a non-PHP runtime never renders the cache directives.
func TestPageCacheSkipsStaticSitesAndOtherRuntimes(t *testing.T) {
	dirs := VHostDirs{ConfigDir: t.TempDir(), SocketDir: "/run/phpanel", CertDir: t.TempDir(),
		ModsecDir: DefaultModsecDir, DomlogsDir: "/var/log/phpanel/domlogs"}
	static := provisioner.DomainInfo{Name: "example.com", DocumentRoot: provisioner.StaticDocumentRoot("example.com"),
		PageCache: true, StaticSite: &provisioner.StaticSiteInfo{Site: "example.com", Placeholder: true}}
	tenant := pageCacheTenant(t.TempDir(), 64<<20, static)
	vhost, err := RenderVHostWithDirs(tenant, static, dirs)
	require.NoError(t, err)
	assert.NotContains(t, vhost, "fastcgi_cache")
	assert.False(t, provisioner.TenantPageCache(tenant))

	node := pageCacheTenant(t.TempDir(), 64<<20, provisioner.DomainInfo{Name: "example.com", DocumentRoot: "public_html", PageCache: true})
	node.Runtime = provisioner.RuntimeInfo{Runtime: "node", Version: "22"}
	vhost, err = RenderVHostWithDirs(node, node.Domains[0], dirs)
	require.NoError(t, err)
	assert.NotContains(t, vhost, "fastcgi_cache")
}

// pageCacheFileName is the levels=1:2 path nginx stores a key at.
func pageCacheFileName(key string) string {
	sum := md5.Sum([]byte(key)) // #nosec G401 -- nginx's cache file naming, not a security use
	return hex.EncodeToString(sum[:])
}

func writeCacheEntry(t *testing.T, dir, key string) string {
	t.Helper()
	name := pageCacheFileName(key)
	sub := filepath.Join(dir, name[31:], name[29:31])
	require.NoError(t, os.MkdirAll(sub, 0o700))
	// nginx's binary header, then the key line and the response.
	body := append(make([]byte, 336), []byte("\nKEY: "+key+"\nHTTP/1.1 200 OK\r\n\r\n<html>")...)
	path := filepath.Join(sub, name)
	require.NoError(t, os.WriteFile(path, body, 0o600))
	return path
}

func TestPurgePageCache(t *testing.T) {
	setup := func(t *testing.T) (*Provisioner, map[string]string) {
		base := t.TempDir()
		p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).WithPageCacheDir(base)
		dir := filepath.Join(base, "alice")
		entries := map[string]string{}
		for _, key := range []string{
			"https|GET|example.com|/",
			"http|HEAD|example.com|/about/?x=1",
			"https|GET|www.example.com|/shop/",
			"https|GET|example.org|/",
			"https|GET|notexample.com|/",
		} {
			entries[key] = writeCacheEntry(t, dir, key)
		}
		// An entry nginx is still writing.
		temp := filepath.Join(dir, "0", "00", strings.Repeat("0", 32)+".0000000001")
		require.NoError(t, os.MkdirAll(filepath.Dir(temp), 0o700))
		require.NoError(t, os.WriteFile(temp, nil, 0o600))
		entries["temp"] = temp
		return p, entries
	}
	exists := func(path string) bool {
		_, err := os.Lstat(path)
		return err == nil
	}

	t.Run("domain and the names below it", func(t *testing.T) {
		p, entries := setup(t)
		removed, err := p.PurgePageCache(t.Context(), "alice", []string{"Example.COM."}, nil)
		require.NoError(t, err)
		assert.Equal(t, 3, removed)
		assert.False(t, exists(entries["https|GET|example.com|/"]))
		assert.False(t, exists(entries["http|HEAD|example.com|/about/?x=1"]))
		assert.False(t, exists(entries["https|GET|www.example.com|/shop/"]))
		assert.True(t, exists(entries["https|GET|example.org|/"]))
		assert.True(t, exists(entries["https|GET|notexample.com|/"]))
		assert.True(t, exists(entries["temp"]))
	})

	t.Run("single URL for every scheme and method", func(t *testing.T) {
		p, entries := setup(t)
		removed, err := p.PurgePageCache(t.Context(), "alice", nil, []string{"https://EXAMPLE.com/about/?x=1"})
		require.NoError(t, err)
		assert.Equal(t, 1, removed)
		assert.False(t, exists(entries["http|HEAD|example.com|/about/?x=1"]))
		assert.True(t, exists(entries["https|GET|example.com|/"]))
	})

	t.Run("everything", func(t *testing.T) {
		p, entries := setup(t)
		removed, err := p.PurgePageCache(t.Context(), "alice", nil, nil)
		require.NoError(t, err)
		assert.Equal(t, 5, removed)
		assert.True(t, exists(entries["temp"]), "files nginx is writing stay")
	})

	t.Run("links are not followed", func(t *testing.T) {
		p, entries := setup(t)
		outside := t.TempDir()
		victim := writeCacheEntry(t, outside, "https|GET|example.com|/secret")
		require.NoError(t, os.Symlink(filepath.Dir(victim), filepath.Join(p.PageCacheDir(), "alice", "link")))
		require.NoError(t, os.Symlink(victim, filepath.Join(p.PageCacheDir(), "alice", pageCacheFileName("x"))))
		_, err := p.PurgePageCache(t.Context(), "alice", nil, nil)
		require.NoError(t, err)
		assert.True(t, exists(victim))
		assert.False(t, exists(entries["https|GET|example.com|/"]))
	})

	t.Run("no cache yet", func(t *testing.T) {
		p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).WithPageCacheDir(t.TempDir())
		removed, err := p.PurgePageCache(t.Context(), "alice", nil, nil)
		require.NoError(t, err)
		assert.Zero(t, removed)
	})

	t.Run("invalid input", func(t *testing.T) {
		p, _ := setup(t)
		for _, tt := range []struct {
			user    string
			domains []string
			urls    []string
		}{
			{user: "../bob"},
			{user: "alice", domains: []string{"bad domain"}},
			{user: "alice", urls: []string{"ftp://example.com/"}},
			{user: "alice", urls: []string{"/relative"}},
			{user: "alice", urls: []string{"https://user@example.com/"}},
		} {
			_, err := p.PurgePageCache(t.Context(), tt.user, tt.domains, tt.urls)
			assert.Error(t, err, "%+v", tt)
		}
	})
}

func TestPageCacheKeyHost(t *testing.T) {
	assert.Equal(t, "example.com", pageCacheKeyHost([]byte("\x00\x01\nKEY: https|GET|example.com|/a|b\nHTTP")))
	assert.Empty(t, pageCacheKeyHost([]byte("no key line")))
	assert.Empty(t, pageCacheKeyHost([]byte("\nKEY: legacy-key\n")))
}
