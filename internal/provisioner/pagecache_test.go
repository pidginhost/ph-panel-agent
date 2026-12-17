package provisioner

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPageCache(t *testing.T) {
	tenant := func(runtime string, quota uint64, domains ...DomainInfo) *TenantInfo {
		return &TenantInfo{
			Username: "alice",
			Runtime:  RuntimeInfo{Runtime: runtime, Version: "8.4"},
			Limits:   ResourceLimits{PageCacheMaxBytes: quota},
			Domains:  domains,
		}
	}
	on := DomainInfo{Name: "Example.com.", PageCache: true}
	off := DomainInfo{Name: "other.test"}
	static := DomainInfo{Name: "static.test", PageCache: true, StaticSite: &StaticSiteInfo{Site: "static.test"}}

	php := tenant("php", 1<<20, on, off, static)
	assert.True(t, DomainPageCache(php, on))
	assert.False(t, DomainPageCache(php, off))
	assert.False(t, DomainPageCache(php, static), "static sites are never cached")
	assert.True(t, TenantPageCache(php))
	assert.Equal(t, "ph_alice", PageCacheZone("alice"))

	// Subdomains follow their closest parent.
	assert.True(t, SubdomainPageCache(php, "blog.example.com"))
	assert.False(t, SubdomainPageCache(php, "blog.other.test"))
	assert.False(t, SubdomainPageCache(php, "example.com.evil.test"))
	assert.False(t, SubdomainPageCache(tenant("php", 1<<20, on, DomainInfo{Name: "blog.example.com"}), "www.blog.example.com"))

	for name, tt := range map[string]*TenantInfo{
		"no quota":      tenant("php", 0, on),
		"python":        tenant("python", 1<<20, on),
		"only static":   tenant("php", 1<<20, static),
		"no php domain": tenant("php", 1<<20, off),
	} {
		assert.False(t, TenantPageCache(tt), name)
		assert.False(t, SubdomainPageCache(tt, "www.example.com"), name)
	}
	assert.False(t, DomainPageCache(tenant("php", 0, on), on))
	assert.False(t, TenantPageCache(nil))
}
