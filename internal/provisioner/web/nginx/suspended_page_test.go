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

func TestRenderSuspendedPage_BrandedFields(t *testing.T) {
	b := &provisioner.TenantBranding{
		BrandName:    "Acme Hosting",
		LogoURL:      "https://cdn.example.com/logo.png",
		PrimaryColor: "#ff8800",
		ContactEmail: "help@acme.example",
		ContactURL:   "https://acme.example",
	}

	out, err := renderUnavailablePage(b, "example.org", false, false)
	require.NoError(t, err)
	page := string(out)

	assert.Contains(t, page, "Acme Hosting", "brand name must appear")
	assert.Contains(t, page, "#ff8800", "valid primary color must be injected into --brand")
	assert.Contains(t, page, "https://cdn.example.com/logo.png", "logo url must appear when set")
	assert.NotContains(t, page, "help@acme.example")
	assert.Contains(t, page, `<footer>Powered by <a href="https://acme.example">Acme Hosting</a></footer>`)
	assert.Equal(t, 1, strings.Count(page, "<a "))
	// The fixed generic message is always present.
	assert.Contains(t, page, "sign in to your hosting account")
}

func TestRenderSuspendedPage_InvalidPrimaryColorFallsBack(t *testing.T) {
	b := &provisioner.TenantBranding{
		BrandName: "Acme",
		// CSS-injection attempt: must be rejected and replaced by the default.
		PrimaryColor: "red; } body { display:none }",
	}

	out, err := renderUnavailablePage(b, "example.org", false, false)
	require.NoError(t, err)
	page := string(out)

	assert.Contains(t, page, defaultSuspendedPrimaryColor, "invalid color must fall back to the default")
	assert.NotContains(t, page, "display:none", "injected CSS must never reach the output")
}

func TestRenderSuspendedPage_ValidRGBAccepted(t *testing.T) {
	b := &provisioner.TenantBranding{PrimaryColor: "rgb(12, 34, 56)"}
	out, err := renderUnavailablePage(b, "example.org", false, false)
	require.NoError(t, err)
	assert.Contains(t, string(out), "rgb(12, 34, 56)")
}

func TestRenderSuspendedPage_EmptyContactsHideButtons(t *testing.T) {
	b := &provisioner.TenantBranding{BrandName: "Acme", PrimaryColor: "#123abc"}

	out, err := renderUnavailablePage(b, "example.org", false, false)
	require.NoError(t, err)
	page := string(out)

	assert.NotContains(t, page, "mailto:", "empty contact email must not produce a mailto button")
	assert.NotContains(t, page, "Contact support", "contact button must be hidden with no email")
	assert.NotContains(t, page, `href=""`, "no empty hrefs may be emitted")
	// Footer degrades to plain brand text (no link) when no contact URL.
	assert.Contains(t, page, "Powered by")
	assert.Contains(t, page, "Acme")
}

func TestRenderSuspendedPage_NilBrandingGeneric(t *testing.T) {
	out, err := renderUnavailablePage(nil, "example.org", false, false)
	require.NoError(t, err)
	page := string(out)

	assert.Contains(t, page, "example.org")
	assert.NotContains(t, page, "Powered by")
	assert.Contains(t, page, defaultSuspendedPrimaryColor, "nil branding must use the default accent color")
	assert.NotContains(t, page, "mailto:", "nil branding must not render contact buttons")
	assert.NotContains(t, page, "<img", "nil branding must not render a logo img")
}

func TestRenderSuspendedPage_EmptyLogoOmitsImg(t *testing.T) {
	b := &provisioner.TenantBranding{BrandName: "Acme", PrimaryColor: "#123abc"}
	out, err := renderUnavailablePage(b, "example.org", false, false)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "<img", "empty logo must omit the img tag (no empty src)")
}

// TestNginxSuspendServesBrandedPage proves Suspend writes a branded
// index.html and emits the error_page-based vhost that returns the HTML
// body under a 503 status (not a bare `return 503;` with no body).
func TestNginxSuspendServesBrandedPage(t *testing.T) {
	configDir := t.TempDir()
	suspendedDir := t.TempDir()
	homeDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "dave",
		HomeDir:  homeDir,
		Branding: &provisioner.TenantBranding{
			BrandName:    "Dave Hosting",
			PrimaryColor: "#0a84ff",
			ContactEmail: "support@dave.example",
		},
		Domains: []provisioner.DomainInfo{
			{Name: "dave.example.com", DocumentRoot: filepath.Join(homeDir, "public_html")},
		},
	}

	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithSuspendedDir(suspendedDir).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	result, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, result.Changed)

	// The rendered placeholder carries the tenant's branding.
	indexPath := filepath.Join(suspendedDir, "dave.example.com", "index.html")
	pageBytes, err := os.ReadFile(indexPath)
	require.NoError(t, err, "suspended index.html must be written per domain")
	page := string(pageBytes)
	assert.Contains(t, page, "Dave Hosting")
	assert.Contains(t, page, "#0a84ff")
	assert.NotContains(t, page, "support@dave.example")
	assert.NotContains(t, page, "<a ")

	// The vhost uses the error_page pattern so the 503 carries the body.
	confPath := filepath.Join(configDir, "dave.example.com.conf")
	confBytes, err := os.ReadFile(confPath)
	require.NoError(t, err)
	conf := string(confBytes)
	assert.Contains(t, conf, "error_page 503 /__phpanel_errors/unavailable;", "must intercept 503 to serve the page")
	assert.Contains(t, conf, "location = /__phpanel_errors/unavailable {\n        internal;", "internal location gates the served file")
	assert.Contains(t, conf, "return 503;", "requests must still error with 503")
	assert.Contains(t, conf, "root "+filepath.Join(suspendedDir, "dave.example.com"), "vhost must root at the per-domain suspended docroot")
}

// TestNginxSuspendGenericPageWhenNoBranding proves a nil branding yields
// the generic placeholder while still using the error_page vhost shape.
func TestNginxSuspendGenericPageWhenNoBranding(t *testing.T) {
	configDir := t.TempDir()
	suspendedDir := t.TempDir()

	tenant := &provisioner.TenantInfo{
		Username: "erin",
		HomeDir:  t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "erin.example.com"},
		},
	}

	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithSuspendedDir(suspendedDir).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	_, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)

	page, err := os.ReadFile(filepath.Join(suspendedDir, "erin.example.com", "index.html"))
	require.NoError(t, err)
	assert.Contains(t, string(page), "erin.example.com")
	assert.Contains(t, string(page), defaultSuspendedPrimaryColor)

	conf, err := os.ReadFile(filepath.Join(configDir, "erin.example.com.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(conf), "error_page 503 /__phpanel_errors/unavailable;")
}

// An alias, which a canonical name gives any site, stays on the suspension
// page; dropping it would send its requests to the default vhost.
func TestNginxSuspendKeepsAliasesOfEverySite(t *testing.T) {
	configDir := t.TempDir()
	tenant := &provisioner.TenantInfo{
		Username: "fay",
		HomeDir:  t.TempDir(),
		Domains: []provisioner.DomainInfo{
			{Name: "fay.example.com", Aliases: []string{"www.fay.example.com"}, CanonicalName: "www.fay.example.com"},
		},
	}
	p := NewProvisioner(configDir, "/run/phpanel", t.TempDir(), nil).WithSuspendedDir(t.TempDir()).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	_, err := p.Suspend(context.Background(), tenant)
	require.NoError(t, err)
	conf, err := os.ReadFile(filepath.Join(configDir, "fay.example.com.conf"))
	require.NoError(t, err)
	assert.Contains(t, string(conf), "server_name fay.example.com www.fay.example.com;")
}

func TestSuspendChecksAllAliasesBeforeWriting(t *testing.T) {
	for _, alias := range []string{"bad name.example", "*.example"} {
		t.Run(alias, func(t *testing.T) {
			config, pages := t.TempDir(), t.TempDir()
			tenant := &provisioner.TenantInfo{
				Username: "alice",
				HomeDir:  t.TempDir(),
				Domains: []provisioner.DomainInfo{
					{Name: "first.example"},
					{Name: "second.example", Aliases: []string{alias}},
				},
			}
			p := NewProvisioner(config, "/run/phpanel", t.TempDir(), nil).
				WithSuspendedDir(pages).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
			_, err := p.Suspend(t.Context(), tenant)
			require.ErrorContains(t, err, "alias")
			for _, dir := range []string{config, pages} {
				entries, err := os.ReadDir(dir)
				require.NoError(t, err)
				assert.Empty(t, entries, dir)
			}
		})
	}
}

func TestSuspendedPagesProtectAccountDetails(t *testing.T) {
	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).WithSuspendedDir(t.TempDir()).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	tenant := &provisioner.TenantInfo{Username: "dave", HomeDir: t.TempDir(), Domains: []provisioner.DomainInfo{{Name: "one.example"}, {Name: "two.example"}}, Branding: &provisioner.TenantBranding{BrandName: "North & West", ContactURL: "https://help.example.org", ContactEmail: "help@example.org"}}
	_, err := p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	for _, domain := range tenant.Domains {
		for _, file := range []string{"index.html", "ro-index.html"} {
			b, err := os.ReadFile(filepath.Join(p.suspendedDir, domain.Name, file))
			require.NoError(t, err)
			page := string(b)
			assert.Contains(t, page, domain.Name)
			assert.Contains(t, page, "North &amp; West")
			assert.Equal(t, 1, strings.Count(page, "<a "))
			for _, word := range []string{"<nav", "mailto:", "help@example.org", "Contact support", "Contactați", "Asistență online", "Support website", "paused", "suspend", "billing", "plată", "factur", "dave"} {
				assert.NotContains(t, page, word)
			}
			if file == "ro-index.html" {
				assert.Contains(t, page, `<footer>Găzduire oferită de <a href="https://help.example.org">North &amp; West</a></footer>`)
				assert.NotContains(t, page, "Powered by")
			}
		}
	}
}

func TestUnavailableFooterOnlyLinksNamedProviders(t *testing.T) {
	for _, tc := range []struct{ name, link string }{
		{"", "https://example.org"},
		{"Brand", "javascript:alert(1)"},
		{"Brand", "https://user:pass@example.org"},
	} {
		b := &provisioner.TenantBranding{BrandName: tc.name, ContactURL: tc.link, ContactEmail: "hidden@example.org"}
		page, err := renderUnavailablePage(b, "example.org", false, false)
		require.NoError(t, err)
		assert.NotContains(t, string(page), "<a ")
		assert.NotContains(t, string(page), "hidden@example.org")
	}
}

func TestTrafficPauseWhiteLabel(t *testing.T) {
	dir := t.TempDir()
	tenant := &provisioner.TenantInfo{Username: "dave", HomeDir: t.TempDir(), Status: "suspended", TrafficPaused: true,
		Branding: &provisioner.TenantBranding{BrandName: "Acme Hosting", PrimaryColor: "#123456", ContactURL: "https://acme.example", ContactEmail: "secret@acme.example"},
		Domains:  []provisioner.DomainInfo{{Name: "first.example", StaticSite: &provisioner.StaticSiteInfo{}}, {Name: "second.example", StaticSite: &provisioner.StaticSiteInfo{}}}}
	p := NewProvisioner(t.TempDir(), "/run/phpanel", t.TempDir(), nil).WithSuspendedDir(dir).WithLogrotateDir(t.TempDir()).WithDomlogsDir(t.TempDir())
	_, err := p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	for _, domain := range tenant.Domains {
		for filename, title := range map[string]string{"index.html": "This website is taking a break", "ro-index.html": "Acest site ia o pauză"} {
			b, err := os.ReadFile(filepath.Join(dir, domain.Name, filename))
			require.NoError(t, err)
			page := string(b)
			require.Contains(t, page, title)
			require.Contains(t, page, domain.Name)
			require.Contains(t, page, "#123456")
			require.Contains(t, page, `<a href="https://acme.example">Acme Hosting</a>`)
			require.Equal(t, 1, strings.Count(page, "<a "))
			require.Less(t, len(b), 4096)
			for _, private := range []string{"suspended", "suspendat", "bandwidth", "quota", "billing", "secret@", "<script"} {
				require.NotContains(t, strings.ToLower(page), private)
			}
		}
	}
	tenant.TrafficPaused = false
	_, err = p.Suspend(t.Context(), tenant)
	require.NoError(t, err)
	b, err := os.ReadFile(filepath.Join(dir, "first.example", "index.html"))
	require.NoError(t, err)
	require.Contains(t, string(b), "currently unavailable")
	require.NotContains(t, string(b), "taking a break")
}
