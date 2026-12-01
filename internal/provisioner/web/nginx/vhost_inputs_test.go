package nginx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

const lastKnownGoodVHost = "# last known good vhost\n"

// TestProvisionRejectsUnsafeVHostInputsBeforeMutation proves a bad document
// root or server alias stops the whole provision before anything changes:
// no vhost is written or replaced (not even for the tenant's valid domain),
// the tenant log dir is not created, and no chcon or nginx reload runs.
func TestProvisionRejectsUnsafeVHostInputsBeforeMutation(t *testing.T) {
	tests := []struct {
		name       string
		domain     provisioner.DomainInfo
		subdomain  *provisioner.SubdomainInfo
		wantDocErr bool
		wantErr    string
	}{
		{
			name:       "absolute root outside home",
			domain:     provisioner.DomainInfo{Name: "bad.example.com", DocumentRoot: "/etc"},
			wantDocErr: true,
		},
		{
			name:       "relative traversal",
			domain:     provisioner.DomainInfo{Name: "bad.example.com", DocumentRoot: "../bob/public_html"},
			wantDocErr: true,
		},
		{
			name:       "directive injection",
			domain:     provisioner.DomainInfo{Name: "bad.example.com", DocumentRoot: "public_html;\n}\nserver {\n    root /etc"},
			wantDocErr: true,
		},
		{
			name:       "whitespace",
			domain:     provisioner.DomainInfo{Name: "bad.example.com", DocumentRoot: "public html"},
			wantDocErr: true,
		},
		{
			name:       "subdomain root outside home",
			domain:     provisioner.DomainInfo{Name: "bad.example.com", DocumentRoot: "public_html"},
			subdomain:  &provisioner.SubdomainInfo{Name: "blog.bad.example.com", DocumentRoot: "/root"},
			wantDocErr: true,
		},
		{
			name:    "alias with directive injection",
			domain:  provisioner.DomainInfo{Name: "bad.example.com", Aliases: []string{"www.bad.example.com;"}},
			wantErr: "server alias",
		},
		{
			name:    "alias carrying a second name",
			domain:  provisioner.DomainInfo{Name: "bad.example.com", Aliases: []string{"a.example.com b.example.com"}},
			wantErr: "server alias",
		},
		{
			name:    "wildcard alias",
			domain:  provisioner.DomainInfo{Name: "bad.example.com", Aliases: []string{"*.bad.example.com"}},
			wantErr: "server alias",
		},
		{
			name:    "empty alias",
			domain:  provisioner.DomainInfo{Name: "bad.example.com", Aliases: []string{""}},
			wantErr: "server alias",
		},
		{
			name:    "alias with newline",
			domain:  provisioner.DomainInfo{Name: "bad.example.com", Aliases: []string{"www.bad.example.com\n"}},
			wantErr: "server alias",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configDir := t.TempDir()
			homeDir := t.TempDir()
			goodConf := filepath.Join(configDir, "good.example.com.conf")
			require.NoError(t, os.WriteFile(goodConf, []byte(lastKnownGoodVHost), 0o644))

			var trace []string
			restore := stubSELinuxCommandOutput(t, func(_ context.Context, _ []*os.File, name string, args ...string) ([]byte, error) {
				trace = append(trace, strings.Join(append([]string{name}, args...), " "))
				return nil, nil
			})
			defer restore()

			tenant := &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  homeDir,
				Domains: []provisioner.DomainInfo{
					{Name: "good.example.com", DocumentRoot: "public_html"},
					tt.domain,
				},
			}
			if tt.subdomain != nil {
				tenant.Subdomains = []provisioner.SubdomainInfo{*tt.subdomain}
			}
			plat := &selinuxTestPlatform{id: "rhel", webUser: "nginx", trace: &trace}
			p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), plat).WithLogrotateDir(t.TempDir())

			_, err := p.Provision(context.Background(), tenant)
			require.Error(t, err)
			if tt.wantDocErr {
				require.ErrorIs(t, err, provisioner.ErrUnsafeDocumentRoot)
			} else {
				require.ErrorContains(t, err, tt.wantErr)
			}

			entries, readErr := os.ReadDir(configDir)
			require.NoError(t, readErr)
			var names []string
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			assert.Equal(t, []string{"good.example.com.conf"}, names, "no vhost may be written on a failed preflight")
			conf, readErr := os.ReadFile(goodConf)
			require.NoError(t, readErr)
			assert.Equal(t, lastKnownGoodVHost, string(conf), "the last known good vhost must survive")
			assert.NoDirExists(t, filepath.Join(homeDir, "logs"))
			assert.Empty(t, trace, "no chcon, validate or reload may run on a failed preflight")
		})
	}
}

func TestProvisionRendersAcceptedDocumentRootForms(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Domains: []provisioner.DomainInfo{
			{Name: "default.example.com"},
			{Name: "relative.example.com", DocumentRoot: "sites/relative"},
			{Name: "absolute.example.com", DocumentRoot: filepath.Join(homeDir, "public_html", "absolute")},
			{Name: "aliased.example.com", DocumentRoot: "public_html", Aliases: []string{"www.aliased.example.com", "aliased.example.net"}},
		},
		Subdomains: []provisioner.SubdomainInfo{
			{Name: "blog.default.example.com", DocumentRoot: "public_html/blog"},
		},
	}
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	wantRoots := map[string]string{
		"default.example.com":      filepath.Join(homeDir, "public_html"),
		"relative.example.com":     filepath.Join(homeDir, "sites", "relative"),
		"absolute.example.com":     filepath.Join(homeDir, "public_html", "absolute"),
		"aliased.example.com":      filepath.Join(homeDir, "public_html"),
		"blog.default.example.com": filepath.Join(homeDir, "public_html", "blog"),
	}
	for name, root := range wantRoots {
		conf, err := os.ReadFile(filepath.Join(configDir, name+".conf"))
		require.NoError(t, err, name)
		assert.Contains(t, string(conf), "    root "+root+";\n", name)
	}
	aliased, err := os.ReadFile(filepath.Join(configDir, "aliased.example.com.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(aliased), "server_name aliased.example.com www.aliased.example.com aliased.example.net;")
}

func TestRenderVHostRejectsUnsafeInputs(t *testing.T) {
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	tests := []struct {
		name   string
		domain provisioner.DomainInfo
	}{
		{name: "document root outside home", domain: provisioner.DomainInfo{Name: "example.com", DocumentRoot: "/var/www"}},
		{name: "document root injection", domain: provisioner.DomainInfo{Name: "example.com", DocumentRoot: "x; include /etc/passwd"}},
		{name: "server name injection", domain: provisioner.DomainInfo{Name: "example.com;", DocumentRoot: "public_html"}},
		{name: "alias injection", domain: provisioner.DomainInfo{Name: "example.com", Aliases: []string{"www.example.com { }"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vhost, err := RenderVHost(tenant, tt.domain, "/run/phpanel", t.TempDir())
			require.Error(t, err)
			assert.Empty(t, vhost)
		})
	}
}

func TestValidateVHostInputsWrapsDocumentRootError(t *testing.T) {
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	err := ValidateVHostInputs(tenant, provisioner.DomainInfo{Name: "example.com", DocumentRoot: "/tmp"})
	require.True(t, errors.Is(err, provisioner.ErrUnsafeDocumentRoot), "got %v", err)
	require.NoError(t, ValidateVHostInputs(tenant, provisioner.DomainInfo{
		Name: "example.com", DocumentRoot: "/home/alice/public_html", Aliases: []string{"www.example.com"},
	}))
}

func TestRenderVHostAliasUsesDNSLengthLimit(t *testing.T) {
	longName := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	for _, tt := range []struct {
		name    string
		alias   string
		wantErr bool
	}{
		{name: "253 byte hostname", alias: longName},
		{name: "254 byte absolute hostname", alias: longName + "."},
		{name: "hostname too long", alias: longName + "d", wantErr: true},
		{name: "label too long", alias: strings.Repeat("a", 64) + ".com", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
			vhost, err := RenderVHost(tenant, provisioner.DomainInfo{
				Name: "example.com", Aliases: []string{tt.alias},
			}, "/run/phpanel", t.TempDir())
			if tt.wantErr {
				require.ErrorContains(t, err, "server alias")
				assert.Empty(t, vhost)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, vhost, "server_name example.com "+tt.alias+";")
		})
	}
}
