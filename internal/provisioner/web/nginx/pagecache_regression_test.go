package nginx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestPageCacheWithdrawal(t *testing.T) {
	for _, action := range []string{"suspend", "failed rewrite"} {
		t.Run(action, func(t *testing.T) {
			root := t.TempDir()
			p := NewProvisioner(filepath.Join(root, "sites-enabled"), "/run/phpanel", t.TempDir(), nil).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir()).WithSuspendedDir(t.TempDir()).WithPageCacheDir(t.TempDir())
			require.NoError(t, os.Mkdir(p.configDir, 0o755))
			tenant := pageCacheTenant(root, 1<<20, provisioner.DomainInfo{Name: "example.com", PageCache: true})
			_, err := p.Provision(t.Context(), tenant)
			require.NoError(t, err)
			zone := pageCacheConfigPath(p.configDir, tenant.Username)
			page := writeCacheEntry(t, filepath.Join(p.pageCacheDir, "alice"), "https|GET|example.com|/")
			if action == "suspend" {
				_, err = p.Suspend(t.Context(), tenant)
				require.NoError(t, err)
				assert.NoFileExists(t, zone)
				assert.NoFileExists(t, page)
				_, err = p.Resume(t.Context(), tenant)
				require.NoError(t, err)
				assert.FileExists(t, zone)
				return
			}
			// A new vhost fails before the existing cached vhost is rewritten.
			tenant.Limits.PageCacheMaxBytes = 0
			tenant.Domains = append([]provisioner.DomainInfo{{Name: "new.example"}}, tenant.Domains...)
			require.NoError(t, os.Mkdir(filepath.Join(p.configDir, "new.example.conf"), 0o755))
			_, err = p.Provision(t.Context(), tenant)
			require.Error(t, err)
			body, err := os.ReadFile(filepath.Join(p.configDir, "example.com.conf"))
			require.NoError(t, err)
			require.Contains(t, string(body), "fastcgi_cache ph_alice;")
			assert.FileExists(t, zone)
			assert.FileExists(t, page)
		})
	}
}

func TestPageCacheRefusesLinkedDirectories(t *testing.T) {
	for _, component := range []string{"base", "tenant"} {
		t.Run(component, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "cache")
			outside := t.TempDir()
			leaf := outside
			if component == "base" {
				require.NoError(t, os.Symlink(outside, base))
				leaf = filepath.Join(outside, "alice")
			} else {
				require.NoError(t, os.Mkdir(base, 0o711))
				require.NoError(t, os.Symlink(outside, filepath.Join(base, "alice")))
			}
			page := writeCacheEntry(t, leaf, "https|GET|example.com|/")
			p := NewProvisioner(filepath.Join(t.TempDir(), "sites-enabled"), "", "", nil).WithPageCacheDir(base)
			_, err := EnsureSharedHTTPConfig(nil, p.configDir, false)
			require.NoError(t, err)
			tenant := pageCacheTenant(t.TempDir(), 1<<20, provisioner.DomainInfo{Name: "example.com", PageCache: true})
			_, err = p.writeTenantPageCacheConfig(nil, tenant)
			assert.Error(t, err)
			_, err = p.PurgePageCache(t.Context(), "alice", nil, nil)
			assert.Error(t, err)
			assert.FileExists(t, page)
			if component == "base" {
				assert.Error(t, p.removeTenantPageCache("alice"))
				assert.FileExists(t, page)
			}
		})
	}
}

func TestPurgePageCacheVariants(t *testing.T) {
	base := t.TempDir()
	p := NewProvisioner(t.TempDir(), "", "", nil).WithPageCacheDir(base)
	dir := filepath.Join(base, "alice")
	key := "https|GET|example.com|/" + strings.Repeat("x", 5000)
	main := writeCacheEntry(t, dir, key)
	// nginx stores the same KEY line under a different hash for Vary.
	variant := writeCacheEntry(t, dir, "alternate")
	body, err := os.ReadFile(main)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(variant, body, 0o600))
	other := writeCacheEntry(t, dir, key+"y")
	removed, err := p.PurgePageCache(t.Context(), "alice", nil, []string{"http://example.com/" + strings.Repeat("x", 5000)})
	require.NoError(t, err)
	assert.Equal(t, 2, removed)
	assert.NoFileExists(t, variant)
	assert.FileExists(t, other)
}

func TestPurgePageCacheInvalidTargets(t *testing.T) {
	p := NewProvisioner(t.TempDir(), "", "", nil).WithPageCacheDir(t.TempDir())
	for _, raw := range []string{"https://example.com../", "https://example.com:65536/", "https://example.com:bad/", "https://invalid@example.com/"} {
		_, err := p.PurgePageCache(t.Context(), "alice", nil, []string{raw})
		require.ErrorIs(t, err, ErrInvalidPurge)
		assert.NotContains(t, err.Error(), raw)
	}
	_, err := p.PurgePageCache(t.Context(), "alice", []string{"example.com.."}, nil)
	assert.ErrorIs(t, err, ErrInvalidPurge)
}

func TestPageCacheSeparatesDocumentRoots(t *testing.T) {
	// A site can move between roots while its account's zone stays active.
	require.Contains(t, pageCacheKey, "$document_root ")
	base := t.TempDir()
	p := NewProvisioner(t.TempDir(), "", "", nil).WithPageCacheDir(base)
	dir := filepath.Join(base, "alice")
	for _, root := range []string{"old", "new"} {
		writeCacheEntry(t, dir, "/home/alice/"+root+" https|GET|example.com|/a")
		writeCacheEntry(t, dir, "/home/alice/"+root+" http|HEAD|example.com|/b")
	}
	removed, err := p.PurgePageCache(t.Context(), "alice", nil, []string{"https://example.com/a"})
	require.NoError(t, err)
	assert.Equal(t, 2, removed)
	removed, err = p.PurgePageCache(t.Context(), "alice", []string{"example.com"}, nil)
	require.NoError(t, err)
	assert.Equal(t, 2, removed)
}
