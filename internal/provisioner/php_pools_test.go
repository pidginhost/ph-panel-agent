package provisioner

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func phpTenant(version string, domains ...DomainInfo) *TenantInfo {
	return &TenantInfo{
		ID:       "t1",
		Username: "alice",
		Runtime:  RuntimeInfo{Runtime: "php", Version: version},
		Domains:  domains,
	}
}

func TestValidPHPVersionRef(t *testing.T) {
	tests := []struct {
		name  string
		ref   string
		valid bool
	}{
		{"plain", "8.4", true},
		{"prerelease", "8.5-rc1", true},
		{"underscore", "8_4", true},
		{"empty", "", false},
		{"slash", "8/4", false},
		{"traversal", "../8.4", false},
		{"space", "8 4", false},
		{"shell", "8.4;rm", false},
		{"too long", "12345678901234567890123456789012345", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.valid, ValidPHPVersionRef(tt.ref))
		})
	}
}

func TestEffectivePHPVersion(t *testing.T) {
	tests := []struct {
		name     string
		runtime  RuntimeInfo
		override string
		want     string
		wantErr  string
	}{
		{"inherit default", RuntimeInfo{Runtime: "php", Version: "8.4"}, "", "8.4", ""},
		{"override", RuntimeInfo{Runtime: "php", Version: "8.4"}, "8.3", "8.3", ""},
		{"override equals default", RuntimeInfo{Runtime: "php", Version: "8.4"}, "8.4", "8.4", ""},
		{"python tenant ignores override", RuntimeInfo{Runtime: "python", Version: "3.12"}, "8.3", "", ""},
		{"static tenant", RuntimeInfo{Runtime: "static", Version: "1"}, "8.3", "", ""},
		{"empty runtime", RuntimeInfo{}, "8.3", "", ""},
		{"invalid override is rejected", RuntimeInfo{Runtime: "php", Version: "8.4"}, "8.3/evil", "", "invalid PHP version override"},
		{"invalid default is rejected", RuntimeInfo{Runtime: "php", Version: "../8.4"}, "", "", "invalid tenant PHP version"},
		{"invalid default with override is rejected", RuntimeInfo{Runtime: "php", Version: "../8.4"}, "8.3", "", "invalid tenant PHP version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tenant := &TenantInfo{Runtime: tt.runtime}
			got, err := EffectivePHPVersion(tenant, tt.override)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("nil tenant is rejected", func(t *testing.T) {
		got, err := EffectivePHPVersion(nil, "8.3")
		require.Error(t, err)
		assert.Empty(t, got)
	})

	t.Run("oversized override is not reflected in the error", func(t *testing.T) {
		override := strings.Repeat("private-value", 1000)
		got, err := EffectivePHPVersion(phpTenant("8.4"), override)
		require.Error(t, err)
		assert.Empty(t, got)
		assert.NotContains(t, err.Error(), override)
		assert.Less(t, len(err.Error()), 256)
	})
}

func TestSubdomainPHPVersion(t *testing.T) {
	tenant := phpTenant("8.4",
		DomainInfo{Name: "example.com", PHPVersion: "8.3"},
		DomainInfo{Name: "blog.example.com", PHPVersion: "8.5"},
		DomainInfo{Name: "other.net"},
	)

	tests := []struct {
		name string
		sub  string
		want string
	}{
		{"direct parent", "shop.example.com", "8.3"},
		{"longest suffix wins", "x.blog.example.com", "8.5"},
		{"parent without override inherits", "www.other.net", "8.4"},
		{"no parent falls back to default", "sub.unrelated.org", "8.4"},
		{"label boundary required", "notexample.com", "8.4"},
		{"DNS names are case insensitive", "SHOP.EXAMPLE.COM", "8.3"},
		{"absolute FQDN trailing dot", "shop.example.com.", "8.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SubdomainPHPVersion(tenant, tt.sub)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("non-php tenant returns empty", func(t *testing.T) {
		py := &TenantInfo{Runtime: RuntimeInfo{Runtime: "python", Version: "3.12"}}
		got, err := SubdomainPHPVersion(py, "a.b.com")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("invalid parent override is rejected", func(t *testing.T) {
		invalid := phpTenant("8.4", DomainInfo{Name: "example.com", PHPVersion: "../../8.3"})
		got, err := SubdomainPHPVersion(invalid, "shop.example.com")
		require.ErrorContains(t, err, "invalid PHP version override")
		assert.Empty(t, got)
	})

	t.Run("nil tenant is rejected", func(t *testing.T) {
		got, err := SubdomainPHPVersion(nil, "shop.example.com")
		require.Error(t, err)
		assert.Empty(t, got)
	})
}

func TestPHPPoolVersions(t *testing.T) {
	t.Run("no vhosts keeps default pool", func(t *testing.T) {
		got, err := PHPPoolVersions(phpTenant("8.4"))
		require.NoError(t, err)
		assert.Equal(t, []string{"8.4"}, got)
	})

	t.Run("all inherit collapses to one pool", func(t *testing.T) {
		tenant := phpTenant("8.4",
			DomainInfo{Name: "a.com"},
			DomainInfo{Name: "b.com"},
		)
		got, err := PHPPoolVersions(tenant)
		require.NoError(t, err)
		assert.Equal(t, []string{"8.4"}, got)
	})

	t.Run("override adds a pool", func(t *testing.T) {
		tenant := phpTenant("8.4",
			DomainInfo{Name: "a.com"},
			DomainInfo{Name: "b.com", PHPVersion: "8.3"},
		)
		got, err := PHPPoolVersions(tenant)
		require.NoError(t, err)
		assert.Equal(t, []string{"8.4", "8.3"}, got)
	})

	t.Run("override equal to default dedupes", func(t *testing.T) {
		tenant := phpTenant("8.4",
			DomainInfo{Name: "a.com", PHPVersion: "8.4"},
		)
		got, err := PHPPoolVersions(tenant)
		require.NoError(t, err)
		assert.Equal(t, []string{"8.4"}, got)
	})

	t.Run("all overridden drops unused default", func(t *testing.T) {
		tenant := phpTenant("8.4",
			DomainInfo{Name: "a.com", PHPVersion: "8.3"},
		)
		got, err := PHPPoolVersions(tenant)
		require.NoError(t, err)
		assert.Equal(t, []string{"8.3"}, got)
	})

	t.Run("subdomain follows parent pool", func(t *testing.T) {
		tenant := phpTenant("8.4",
			DomainInfo{Name: "a.com", PHPVersion: "8.3"},
		)
		tenant.Subdomains = []SubdomainInfo{{Name: "www.a.com"}}
		got, err := PHPPoolVersions(tenant)
		require.NoError(t, err)
		assert.Equal(t, []string{"8.3"}, got)
	})

	t.Run("orphan subdomain keeps default pool", func(t *testing.T) {
		tenant := phpTenant("8.4",
			DomainInfo{Name: "a.com", PHPVersion: "8.3"},
		)
		tenant.Subdomains = []SubdomainInfo{{Name: "www.b.com"}}
		got, err := PHPPoolVersions(tenant)
		require.NoError(t, err)
		assert.Equal(t, []string{"8.3", "8.4"}, got)
	})

	t.Run("non-php tenant has no pools", func(t *testing.T) {
		py := &TenantInfo{Runtime: RuntimeInfo{Runtime: "python", Version: "3.12"}}
		got, err := PHPPoolVersions(py)
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("invalid override fails without a partial pool list", func(t *testing.T) {
		domainName := strings.Repeat("unsafe", 1000)
		tenant := phpTenant("8.4",
			DomainInfo{Name: "safe.example"},
			DomainInfo{Name: domainName, PHPVersion: "8.3/../../escape"},
		)
		got, err := PHPPoolVersions(tenant)
		require.ErrorContains(t, err, "domain at index 1")
		assert.NotContains(t, err.Error(), domainName)
		assert.Nil(t, got)
	})

	t.Run("nil tenant is rejected", func(t *testing.T) {
		got, err := PHPPoolVersions(nil)
		require.Error(t, err)
		assert.Nil(t, got)
	})
}

func TestPHPSocketName(t *testing.T) {
	tests := []struct {
		name          string
		username      string
		tenantVersion string
		effective     string
		want          string
		wantErr       string
	}{
		{"default pool keeps legacy name", "alice", "8.4", "8.4", "alice.sock", ""},
		{"override pool is unambiguously suffixed", "alice", "8.4", "8.3", "alice.php-8.3.sock", ""},
		{"invalid username", "../alice", "8.4", "8.3", "", "invalid tenant username"},
		{"invalid tenant version", "alice", "../8.4", "8.3", "", "invalid tenant PHP version"},
		{"invalid effective version", "alice", "8.4", "../8.3", "", "invalid effective PHP version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := PHPSocketName(tt.username, tt.tenantVersion, tt.effective)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("override cannot collide with another tenant default", func(t *testing.T) {
		overrideSocket, err := PHPSocketName("alice", "8.4", "8_3")
		require.NoError(t, err)
		defaultSocket, err := PHPSocketName("alice-php8_3", "8.4", "8.4")
		require.NoError(t, err)
		assert.NotEqual(t, defaultSocket, overrideSocket)
	})

	t.Run("oversized username is not reflected in the error", func(t *testing.T) {
		username := strings.Repeat("private", 1000)
		got, err := PHPSocketName(username, "8.4", "8.3")
		require.Error(t, err)
		assert.Empty(t, got)
		assert.NotContains(t, err.Error(), username)
		assert.Less(t, len(err.Error()), 256)
	})
}
