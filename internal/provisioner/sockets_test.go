package provisioner

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTenantSocketDir(t *testing.T) {
	tests := []struct {
		name      string
		socketDir string
		username  string
		want      string
		wantErr   string
	}{
		{name: "per-tenant subdirectory", socketDir: "/run/phpanel", username: "alice", want: "/run/phpanel/alice"},
		{name: "empty socket dir", socketDir: "", username: "alice", wantErr: "socket dir"},
		{name: "relative socket dir", socketDir: "run/phpanel", username: "alice", wantErr: "socket dir"},
		{name: "unclean socket dir", socketDir: "/run/phpanel/", username: "alice", wantErr: "socket dir"},
		{name: "filesystem root", socketDir: "/", username: "alice", wantErr: "socket dir"},
		{name: "traversal username", socketDir: "/run/phpanel", username: "../alice", wantErr: "invalid tenant username"},
		{name: "dotted username", socketDir: "/run/phpanel", username: "alice.sock", wantErr: "invalid tenant username"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TenantSocketDir(tt.socketDir, tt.username)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestTenantSocketPath(t *testing.T) {
	php := &TenantInfo{Username: "alice", Runtime: RuntimeInfo{Runtime: "php", Version: "8.4"}}
	python := &TenantInfo{Username: "bob", Runtime: RuntimeInfo{Runtime: "python", Version: "3.12"}}

	tests := []struct {
		name      string
		tenant    *TenantInfo
		effective string
		want      string
		wantErr   string
	}{
		{name: "php default pool", tenant: php, effective: "8.4", want: "/run/phpanel/alice/alice.sock"},
		{name: "php override pool", tenant: php, effective: "8.3", want: "/run/phpanel/alice/alice.php-8.3.sock"},
		{name: "single-process runtime", tenant: python, want: "/run/phpanel/bob/bob.sock"},
		{name: "invalid override", tenant: php, effective: "../8.3", wantErr: "invalid effective PHP version"},
		{name: "nil tenant", tenant: nil, wantErr: "tenant is nil"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := TenantSocketPath("/run/phpanel", tt.tenant, tt.effective)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLegacyTenantSocketGlobs(t *testing.T) {
	globs, err := LegacyTenantSocketGlobs("/run/phpanel", "alice")
	require.NoError(t, err)
	assert.Equal(t, []string{"/run/phpanel/alice.sock", "/run/phpanel/alice.php-*.sock"}, globs)

	_, err = LegacyTenantSocketGlobs("/run/phpanel", "al*ce")
	require.ErrorContains(t, err, "invalid tenant username", "a glob metacharacter must never reach filepath.Glob")
}
