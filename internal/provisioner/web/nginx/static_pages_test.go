package nginx

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

func TestStaticPageDefaults(t *testing.T) {
	for _, tc := range []struct {
		name         string
		branding     *provisioner.TenantBranding
		want, reject []string
	}{
		{"neutral", nil, []string{"Page not found", "docs.example"}, []string{"PidginHost", "PH Panel", "mailto:", "<img"}},
		{"branded", &provisioner.TenantBranding{BrandName: "Acme & Co", LogoURL: "https://cdn.example/brand.svg", PrimaryColor: "#277652", ContactURL: "https://help.example/contact", ContactEmail: "help@example.com"}, []string{"Acme &amp; Co", "#277652", "https://cdn.example/brand.svg", "https://help.example/contact", "mailto:help@example.com"}, nil},
		{"unsafe", &provisioner.TenantBranding{BrandName: "<script>alert(1)</script>", LogoURL: "javascript:alert(2)", PrimaryColor: "#888;}body{color:red", ContactURL: "data:text/html,test", ContactEmail: "x@example.org?bcc=other"}, []string{"&lt;script&gt;"}, []string{"<script>", "javascript:", "data:text", "body{color:red", "mailto:", "ZgotmplZ"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := staticDomain("docs.example", "docs.example")
			tenant := goldenTenant("static", "", d)
			tenant.Branding = tc.branding
			dirs := staticDirs(t)
			_, pages, err := planErrorPages(dirs.ConfigDir, tenant, d)
			require.NoError(t, err)
			bodies := map[string]string{}
			for _, page := range pages {
				bodies[page.FileName] = string(page.body)
			}
			require.Len(t, bodies, 8)
			for file, title := range map[string]string{"static-403.html": "Acces interzis", "static-404.html": "Pagina nu a fost găsită", "static-500.html": "Eroare de server", "static-503.html": "Site indisponibil temporar"} {
				ro := bodies["ro-"+file]
				assert.Contains(t, ro, `<html lang="ro">`)
				assert.Contains(t, ro, title)
				assert.NotContains(t, bodies[file], title)
				assert.NotContains(t, ro, "Contact support")
				if tc.name == "branded" {
					assert.Contains(t, ro, "Contactați echipa de asistență")
					assert.Contains(t, ro, "Acme &amp; Co")
				}
			}
			assert.Contains(t, bodies["ro-static-404.html"], "Înapoi la pagina principală")
			assert.NotContains(t, bodies["ro-static-404.html"], "Back to home")
			for file, title := range map[string]string{"static-403.html": "Access denied", "static-404.html": "Page not found", "static-500.html": "Server error", "static-503.html": "Temporarily unavailable"} {
				assert.Contains(t, bodies[file], title)
			}
			for _, value := range tc.want {
				assert.Contains(t, bodies["static-404.html"], value)
			}
			for _, value := range tc.reject {
				assert.NotContains(t, bodies["static-404.html"], value)
			}
			vhost, err := RenderVHostWithDirs(tenant, d, dirs)
			require.NoError(t, err)
			assert.NotContains(t, vhost, "help.example")
			assert.NotContains(t, vhost, "<script>")
		})
	}
}

func TestManagedPageBudget(t *testing.T) {
	brand := &provisioner.TenantBranding{BrandName: "Example Hosting"}
	check := func(name string, b []byte) {
		t.Helper()
		assert.LessOrEqual(t, len(b), 4096, "%s uncompressed", name)
		for _, asset := range []string{"<script", "<link", "<animate", "@import", "@font-face", "@keyframes", "onerror=", "<img"} {
			assert.NotContains(t, string(b), asset, name)
		}
	}
	d := staticDomain("docs.example", "docs.example")
	for _, placeholder := range []bool{false, true} {
		d.StaticSite.Placeholder = placeholder
		pages, err := staticDefaults(brand, d, nil)
		require.NoError(t, err)
		require.NotEmpty(t, pages)
		for _, page := range pages {
			check(page.FileName, page.body)
		}
	}
	for _, ro := range []bool{false, true} {
		page, err := renderUnavailablePage(brand, d.Name, ro, false)
		require.NoError(t, err)
		check("unavailable", page)
	}
}

func TestManagedPageLogo(t *testing.T) {
	b := &provisioner.TenantBranding{BrandName: "Acme", LogoURL: "https://cdn.example/brand.svg"}
	check := func(body []byte) {
		t.Helper()
		page := string(body)
		assert.Contains(t, page, `src="https://cdn.example/brand.svg"`)
		assert.Contains(t, page, `decoding="async"`)
		assert.Contains(t, page, `content="no-referrer"`)
		assert.Contains(t, page, "background:#fff")
		assert.Contains(t, page, "object-fit:contain")
		assert.NotContains(t, page, "onerror=")
	}
	pages, err := staticDefaults(b, staticDomain("a.example", "a.example"), nil)
	require.NoError(t, err)
	for _, page := range pages {
		check(page.body)
	}
	for _, ro := range []bool{false, true} {
		page, err := renderUnavailablePage(b, "a.example", ro, false)
		require.NoError(t, err)
		check(page)
	}
}
