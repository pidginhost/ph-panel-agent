package nginx

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

func TestErrorPageFilesAndTemplate(t *testing.T) {
	configDir := t.TempDir()
	p := NewProvisioner(configDir, t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"}}
	domain := provisioner.DomainInfo{
		Name:         "example.com",
		DocumentRoot: "public_html",
		ErrorPages: []provisioner.ErrorPageInfo{
			{StatusCode: 404, Content: "<h1>gone</h1>"},
			{StatusCode: 500, Content: "<h1>boom</h1>"},
		},
	}

	dir, pages, err := p.writeErrorPageFiles(tenant, domain)
	require.NoError(t, err)
	require.Len(t, pages, 2)

	body, err := os.ReadFile(filepath.Join(dir, "404.html"))
	require.NoError(t, err)
	require.Equal(t, "<h1>gone</h1>", string(body))
	body, err = os.ReadFile(filepath.Join(dir, "500.html"))
	require.NoError(t, err)
	require.Equal(t, "<h1>boom</h1>", string(body))

	vhost, err := RenderVHostWithAuth(tenant, domain, t.TempDir(), t.TempDir(), nil, pages, dir)
	require.NoError(t, err)
	require.Contains(t, vhost, "error_page 404 /__phpanel_errors/404.html;")
	require.Contains(t, vhost, "error_page 500 /__phpanel_errors/500.html;")
	require.Contains(t, vhost, "location ^~ /__phpanel_errors/ {")
	require.Contains(t, vhost, "internal;")
	require.Contains(t, vhost, "alias "+dir+"/;")
	// PHP backend must intercept upstream errors so a 500 from php-fpm
	// is replaced by the custom page.
	require.Contains(t, vhost, "fastcgi_intercept_errors on;")
}

func TestErrorPageRejectsBadStatusCode(t *testing.T) {
	p := NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	domain := provisioner.DomainInfo{
		Name:         "example.com",
		DocumentRoot: "public_html",
		ErrorPages:   []provisioner.ErrorPageInfo{{StatusCode: 418, Content: "<h1>teapot</h1>"}},
	}

	_, _, err := p.writeErrorPageFiles(tenant, domain)
	require.Error(t, err)
}

func TestErrorPageContentValidation(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr bool
	}{
		{
			name:    "exactly 64KiB accepted",
			content: strings.Repeat("x", 64*1024),
			wantErr: false,
		},
		{
			name:    "over 64KiB rejected",
			content: strings.Repeat("x", 64*1024+1),
			wantErr: true,
		},
		{
			name:    "invalid utf8 rejected",
			content: string([]byte{0xff, 0xfe}),
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
			tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
			domain := provisioner.DomainInfo{
				Name:         "example.com",
				DocumentRoot: "public_html",
				ErrorPages:   []provisioner.ErrorPageInfo{{StatusCode: 404, Content: tt.content}},
			}

			_, _, err := p.writeErrorPageFiles(tenant, domain)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestErrorPageRejectsBadStatusCodeWithoutDeletingCurrentFiles(t *testing.T) {
	p := NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	current := provisioner.DomainInfo{
		Name:         "example.com",
		DocumentRoot: "public_html",
		ErrorPages:   []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<h1>current</h1>"}},
	}

	dir, _, err := p.writeErrorPageFiles(tenant, current)
	require.NoError(t, err)

	next := current
	next.ErrorPages = []provisioner.ErrorPageInfo{{StatusCode: 418, Content: "<h1>teapot</h1>"}}
	_, _, err = p.writeErrorPageFiles(tenant, next)
	require.Error(t, err)

	body, err := os.ReadFile(filepath.Join(dir, "404.html"))
	require.NoError(t, err)
	require.Equal(t, "<h1>current</h1>", string(body))
}

func TestErrorPageDirsDoNotCollideForDomainsWithSameSafeStem(t *testing.T) {
	p := NewProvisioner(t.TempDir(), t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice"}
	domains := []provisioner.DomainInfo{
		{
			Name:         "example.com",
			DocumentRoot: "public_html",
			ErrorPages:   []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<h1>dot</h1>"}},
		},
		{
			Name:         "example-com",
			DocumentRoot: "public_html",
			ErrorPages:   []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<h1>dash</h1>"}},
		},
	}

	firstDir, _, err := p.writeErrorPageFiles(tenant, domains[0])
	require.NoError(t, err)
	secondDir, _, err := p.writeErrorPageFiles(tenant, domains[1])
	require.NoError(t, err)

	require.NotEqual(t, firstDir, secondDir)
	body, err := os.ReadFile(filepath.Join(firstDir, "404.html"))
	require.NoError(t, err)
	require.Equal(t, "<h1>dot</h1>", string(body))
	body, err = os.ReadFile(filepath.Join(secondDir, "404.html"))
	require.NoError(t, err)
	require.Equal(t, "<h1>dash</h1>", string(body))
}

func TestErrorPageDirNameFitsValidMaxLengthDomain(t *testing.T) {
	domain := strings.Join([]string{
		strings.Repeat("a", 63),
		strings.Repeat("b", 63),
		strings.Repeat("c", 63),
		strings.Repeat("d", 61),
	}, ".")
	require.Len(t, domain, 253)

	require.LessOrEqual(t, len(errorPageDirName(domain)), 255)
}

func TestErrorPageRejectsTenantPathEscape(t *testing.T) {
	parent := t.TempDir()
	configDir := filepath.Join(parent, "nginx")
	require.NoError(t, os.Mkdir(configDir, 0755))
	p := NewProvisioner(configDir, t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: filepath.Join("..", "escaped"), HomeDir: "/home/alice"}
	domain := provisioner.DomainInfo{
		Name:         "example.com",
		DocumentRoot: "public_html",
		ErrorPages:   []provisioner.ErrorPageInfo{{StatusCode: 404, Content: "<h1>gone</h1>"}},
	}

	_, _, err := p.writeErrorPageFiles(tenant, domain)
	require.Error(t, err)
	require.NoDirExists(t, filepath.Join(parent, "escaped"))
}

func TestErrorPageEmptyContentClearsAndNoDirectives(t *testing.T) {
	configDir := t.TempDir()
	p := NewProvisioner(configDir, t.TempDir(), t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: "alice", HomeDir: "/home/alice", Runtime: provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"}}
	domain := provisioner.DomainInfo{Name: "example.com", DocumentRoot: "public_html"}

	dir, pages, err := p.writeErrorPageFiles(tenant, domain)
	require.NoError(t, err)
	require.Empty(t, pages)

	vhost, err := RenderVHostWithAuth(tenant, domain, t.TempDir(), t.TempDir(), nil, pages, dir)
	require.NoError(t, err)
	require.NotContains(t, vhost, "/__phpanel_errors/")
	require.NotContains(t, vhost, "fastcgi_intercept_errors")
}

func TestProvisionWritesErrorPagesAndCleansStale(t *testing.T) {
	configDir := t.TempDir()
	homeDir := t.TempDir()
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{
		Username: "alice",
		HomeDir:  homeDir,
		Runtime:  provisioner.RuntimeInfo{Runtime: "php", Version: "8.4"},
		Domains: []provisioner.DomainInfo{{
			Name:         "example.com",
			DocumentRoot: filepath.Join(homeDir, "public_html"),
			ErrorPages:   []provisioner.ErrorPageInfo{{StatusCode: 403, Content: "<h1>nope</h1>"}},
		}},
	}

	_, err := p.Provision(context.Background(), tenant)
	require.NoError(t, err)

	conf, err := os.ReadFile(filepath.Join(configDir, "example.com.conf"))
	require.NoError(t, err)
	require.Contains(t, string(conf), "error_page 403 /__phpanel_errors/403.html;")

	dir, err := p.errorPageDir(tenant, "example.com")
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(dir, "403.html"))

	// Re-provision with the override removed; stale file must go.
	tenant.Domains[0].ErrorPages = nil
	_, err = p.Provision(context.Background(), tenant)
	require.NoError(t, err)
	require.NoFileExists(t, filepath.Join(dir, "403.html"))
	conf, err = os.ReadFile(filepath.Join(configDir, "example.com.conf"))
	require.NoError(t, err)
	require.NotContains(t, string(conf), "/__phpanel_errors/")
}
