package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestProvisionReportsIncludedConfigDrift(t *testing.T) {
	tests := []struct {
		name string
		path func(configDir, username string) string
	}{
		{
			name: "shared HTTP config",
			path: func(configDir, _ string) string {
				return filepath.Join(confDPath(configDir), "phpanel-limit-conn.conf")
			},
		},
		{
			name: "shared static sites config",
			path: func(configDir, _ string) string {
				return filepath.Join(confDPath(configDir), "phpanel-static-sites.conf")
			},
		},
		{
			name: "shared page cache config",
			path: func(configDir, _ string) string {
				return filepath.Join(confDPath(configDir), "phpanel-page-cache.conf")
			},
		},
		{
			name: "tenant rate-limit zone",
			path: func(configDir, username string) string {
				return filepath.Join(confDPath(configDir), "phpanel-zone-"+username+".conf")
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			configDir := filepath.Join(root, "sites-enabled")
			require.NoError(t, os.Mkdir(configDir, 0o755))
			tenant := &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  filepath.Join(root, "home"),
				Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
			}
			p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
				WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

			first, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Positive(t, first.Changed, "a new tenant must report changes")
			second, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Zero(t, second.Changed, "a converged tenant must be quiet")

			path := tt.path(configDir, tenant.Username)
			require.NoError(t, os.WriteFile(path, []byte("partial"), 0o644))
			repaired, err := p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Positive(t, repaired.Changed,
				"repairing an included nginx config must trigger drift reporting and reload")
			body, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.NotEqual(t, "partial", string(body))
		})
	}
}

func TestProvisionRepairsPartiallyWrittenVHost(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	require.NoError(t, os.Mkdir(configDir, 0o755))
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  filepath.Join(root, "home"),
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	first, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, first.Changed, "a new tenant must report changes")
	vhostPath := filepath.Join(configDir, "example.com.conf")
	want, err := os.ReadFile(vhostPath)
	require.NoError(t, err)
	require.Greater(t, len(want), 1)
	require.NoError(t, os.WriteFile(vhostPath, want[:len(want)/2], 0o644))

	repaired, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, repaired.Changed)
	got, err := os.ReadFile(vhostPath)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestSuspendReportsMissingPageRecovery(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	suspendedDir := filepath.Join(root, "suspended")
	require.NoError(t, os.Mkdir(configDir, 0o755))
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  filepath.Join(root, "home"),
		Domains:  []provisioner.DomainInfo{{Name: "example.com"}},
	}
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).
		WithSuspendedDir(suspendedDir).
		WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	first, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, first.Changed)
	pagePath := filepath.Join(suspendedDir, "example.com", "index.html")
	require.NoError(t, os.Remove(pagePath))

	repaired, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.Positive(t, repaired.Changed,
		"recovering a missing page after a partial suspend must report the change")
	assert.FileExists(t, pagePath)
}

func TestSuspendMigratesEveryLegacyVhost(t *testing.T) {
	for _, tls := range []bool{false, true} {
		t.Run(map[bool]string{false: "http", true: "https"}[tls], func(t *testing.T) {
			root := t.TempDir()
			configDir := filepath.Join(root, "sites-enabled")
			require.NoError(t, os.Mkdir(configDir, 0755))
			certDir := t.TempDir()
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: filepath.Join(root, "home"),
				Domains:    []provisioner.DomainInfo{{Name: "example.com", SSLEnabled: tls}},
				Subdomains: []provisioner.SubdomainInfo{{Name: "sub.example.com", SSLEnabled: tls}},
			}
			for _, name := range []string{"example.com", "sub.example.com"} {
				require.NoError(t, os.WriteFile(filepath.Join(configDir, name+".conf"), []byte("server { access_log "+tenant.HomeDir+"/logs/"+name+"-access.log; }\n"), 0644))
				if tls {
					require.NoError(t, os.MkdirAll(filepath.Join(certDir, name), 0755))
					require.NoError(t, os.WriteFile(filepath.Join(certDir, name, "cert.pem"), []byte("cert"), 0600))
					require.NoError(t, os.WriteFile(filepath.Join(certDir, name, "key.pem"), []byte("key"), 0600))
				}
			}
			p := NewProvisioner(configDir, "/run/phpanel", certDir, nil).WithDomlogsDir(filepath.Join(root, "domlogs")).WithLogrotateDir(t.TempDir()).WithSuspendedDir(t.TempDir())
			_, err := p.Suspend(context.Background(), tenant)
			require.NoError(t, err)
			for _, name := range []string{"example.com", "sub.example.com"} {
				data, err := os.ReadFile(filepath.Join(configDir, name+".conf"))
				require.NoError(t, err)
				assert.NotContains(t, string(data), tenant.HomeDir+"/logs/")
				assert.Contains(t, string(data), "return 503;")
				assert.Equal(t, tls, strings.Contains(string(data), "listen 443 ssl;"))
			}
		})
	}
}
