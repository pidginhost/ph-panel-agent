package nginx

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"regexp"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

const defaultSuspendedPrimaryColor = "#4f46e5"

// primaryColorRe validates the whitelabel primary color before it is
// injected into the page's <style> block as template.CSS (which bypasses
// html/template's CSS sanitizer). It accepts hex colors (#rgb, #rgba,
// #rrggbb, #rrggbbaa) and fully-formed rgb()/rgba() functions only —
// both are anchored end-to-end so no trailing "; } <injected css>" can
// slip through. Anything else falls back to defaultSuspendedPrimaryColor.
var primaryColorRe = regexp.MustCompile(`^#[0-9A-Fa-f]{3,8}$|^rgba?\([0-9.,%/\s]+\)$`)

// suspendedPageData is the template model. PrimaryColor is template.CSS
// so html/template emits it verbatim inside <style>; it is validated by
// primaryColorRe before construction. All other fields flow through the
// normal HTML/attribute/URL auto-escaping contexts.
type suspendedPageData struct {
	Domain         string
	Romanian       bool
	TrafficPaused  bool
	BrandName      string
	LogoURL        string
	PrimaryColor   template.CSS
	Title, Message string
	BrandURL       string
}

//go:embed suspended_page.html
var suspendedPageHTML string

var suspendedTemplate = template.Must(template.New("suspended").Parse(suspendedPageHTML))

// Only the public domain and optional white-label settings belong on this
// page. The signed-in control panel explains why the site is unavailable.
func renderUnavailablePage(b *provisioner.TenantBranding, domain string, romanian, trafficPaused bool) ([]byte, error) {
	data := suspendedPageData{
		TrafficPaused: trafficPaused,
		Domain:        domain,
		Romanian:      romanian,
		PrimaryColor:  defaultSuspendedPrimaryColor,
		Title:         "This website is currently unavailable",
		Message:       "If you manage this site, sign in to your hosting account for details.",
	}
	if romanian {
		data.Title = "Acest site nu este disponibil momentan"
		data.Message = "Dacă administrați acest site, autentificați-vă în contul de găzduire pentru detalii."
	}

	if trafficPaused {
		data.Title = "This website is taking a break"
		data.Message = "Please try again later. If you manage this site, sign in to your hosting account to review usage."
		if romanian {
			data.Title = "Acest site ia o pauză"
			data.Message = "Reveniți mai târziu. Dacă administrați acest site, verificați consumul în contul de găzduire."
		}
	}
	if b != nil {
		if name := strings.TrimSpace(b.BrandName); name != "" {
			data.BrandName = name
		}
		data.LogoURL = staticPublicURL(b.LogoURL)
		data.BrandURL = staticPublicURL(b.ContactURL)
		if color := strings.TrimSpace(b.PrimaryColor); primaryColorRe.MatchString(color) {
			// #nosec G203 -- color is validated against the anchored
			// primaryColorRe (hex or rgb()/rgba() only) before this cast, so
			// it cannot carry CSS/HTML that would break out of the --brand
			// property; all other branding fields use html/template escaping.
			data.PrimaryColor = template.CSS(color)
		}
	}

	var buf bytes.Buffer
	if err := suspendedTemplate.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute suspended page template: %w", err)
	}
	return buf.Bytes(), nil
}
