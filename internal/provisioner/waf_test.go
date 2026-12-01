package provisioner

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeWAFMode(t *testing.T) {
	tests := []struct {
		name    string
		mode    string
		want    string
		wantErr bool
	}{
		{"empty is off", "", WAFModeOff, false},
		{"off", "off", WAFModeOff, false},
		{"on", "on", WAFModeOn, false},
		{"detect", "detect", WAFModeDetect, false},
		{"case folded", "On", WAFModeOn, false},
		{"whitespace trimmed", " detect ", WAFModeDetect, false},
		{"unknown rejected", "block", "", true},
		{"injection rejected", "on; include /etc/passwd", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeWAFMode(tt.mode)
			if tt.wantErr {
				require.EqualError(t, err, "invalid WAF mode")
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSubdomainWAFMode(t *testing.T) {
	tenant := &TenantInfo{
		Username: "alice",
		Runtime:  RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []DomainInfo{
			{Name: "example.com", WAFMode: "on"},
			{Name: "blog.example.com", WAFMode: "detect"},
			{Name: "plain.net"},
		},
	}

	tests := []struct {
		name string
		sub  string
		want string
	}{
		{"direct parent", "shop.example.com", WAFModeOn},
		{"longest suffix wins", "x.blog.example.com", WAFModeDetect},
		{"parent without mode is off", "www.plain.net", WAFModeOff},
		{"no parent is off", "sub.unrelated.org", WAFModeOff},
		{"label boundary required", "notexample.com", WAFModeOff},
		{"case insensitive", "SHOP.EXAMPLE.COM", WAFModeOn},
		{"absolute FQDN trailing dot", "shop.example.com.", WAFModeOn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SubdomainWAFMode(tenant, tt.sub)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("absolute parent FQDN trailing dot", func(t *testing.T) {
		absolute := &TenantInfo{
			Domains: []DomainInfo{{Name: "example.org.", WAFMode: "detect"}},
		}
		got, err := SubdomainWAFMode(absolute, "shop.example.org")
		require.NoError(t, err)
		assert.Equal(t, WAFModeDetect, got)
	})

	t.Run("invalid parent mode is rejected without reflection", func(t *testing.T) {
		mode := "private-" + strings.Repeat("value", 1000)
		bad := &TenantInfo{
			Username: "alice",
			Domains:  []DomainInfo{{Name: "example.com", WAFMode: mode}},
		}
		got, err := SubdomainWAFMode(bad, "shop.example.com")
		require.EqualError(t, err, "invalid WAF mode")
		assert.Empty(t, got)
		assert.NotContains(t, err.Error(), mode)
	})

	t.Run("nil tenant is rejected", func(t *testing.T) {
		_, err := SubdomainWAFMode(nil, "a.b.com")
		require.Error(t, err)
	})
}

func TestTenantWantsWAF(t *testing.T) {
	tests := []struct {
		name    string
		tenant  *TenantInfo
		want    bool
		wantErr string
	}{
		{name: "nil tenant", wantErr: "resolve tenant WAF demand: tenant is nil"},
		{name: "no domains", tenant: &TenantInfo{Username: "alice"}},
		{
			name:   "all off",
			tenant: &TenantInfo{Domains: []DomainInfo{{Name: "a.com"}, {Name: "b.com", WAFMode: "off"}}},
		},
		{
			name:   "one enabled",
			tenant: &TenantInfo{Domains: []DomainInfo{{Name: "a.com"}, {Name: "b.com", WAFMode: "detect"}}},
			want:   true,
		},
		{
			name:    "invalid mode is rejected",
			tenant:  &TenantInfo{Domains: []DomainInfo{{Name: "a.com", WAFMode: "nope"}}},
			wantErr: "domain at index 0: invalid WAF mode",
		},
		{
			name: "enabled mode does not hide later invalid mode",
			tenant: &TenantInfo{Domains: []DomainInfo{
				{Name: "enabled.com", WAFMode: "on"},
				{Name: "invalid.com", WAFMode: "nope"},
			}},
			wantErr: "domain at index 1: invalid WAF mode",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TenantWantsWAF(tt.tenant)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
				assert.False(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
