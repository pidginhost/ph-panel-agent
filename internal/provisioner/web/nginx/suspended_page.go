package nginx

import (
	"bytes"
	"fmt"
	"html/template"
	"regexp"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// suspendedMessage is the fixed, generic body shown on every suspended
// page. Whitelabel settings carry no free-form message field, so the
// copy is intentionally provider-neutral.
const suspendedMessage = "The owner of this website has temporarily paused it. If you're the owner, please contact your hosting provider to restore service."

// Defaults applied when a branding field is empty or invalid.
const (
	defaultSuspendedBrandName    = "this site"
	defaultSuspendedPrimaryColor = "#4f46e5"
)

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
	BrandName    string
	LogoURL      string
	PrimaryColor template.CSS
	Message      string
	ContactEmail string
	ContactURL   string
}

// suspendedTemplate is the branded, light/dark, responsive placeholder
// rendered for suspended tenants. Converted from the approved design;
// its placeholders became html/template actions. Optional fields degrade
// gracefully: the logo <img> is omitted when no URL is set (its onerror
// still hides broken non-empty URLs), and each contact button is hidden
// when its value is empty.
var suspendedTemplate = template.Must(template.New("suspended").Parse(suspendedPageHTML))

const suspendedPageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex, nofollow">
<title>Temporarily unavailable · {{ .BrandName }}</title>
<style>
  /* --- Brand + light/dark tokens ---------------------------------------
     PrimaryColor from whitelabel drives the accent. Light is default;
     prefers-color-scheme: dark flips the surface/ink tokens. No JS. */
  :root {
    --brand: {{ .PrimaryColor }};
    --brand-soft: color-mix(in srgb, var(--brand) 14%, transparent);
    --brand-ring: color-mix(in srgb, var(--brand) 30%, transparent);
    --bg-1: #f5f7fb;
    --bg-2: #eef1f8;
    --surface: #ffffff;
    --ink: #0f172a;
    --ink-soft: #52607a;
    --border: color-mix(in srgb, var(--ink) 10%, transparent);
    --shadow: 0 20px 60px -20px color-mix(in srgb, var(--ink) 28%, transparent);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg-1: #0b1020;
      --bg-2: #0e1428;
      --surface: #131a2e;
      --ink: #eef2fb;
      --ink-soft: #9aa7c2;
      --border: color-mix(in srgb, #ffffff 12%, transparent);
      --shadow: 0 24px 70px -20px rgba(0,0,0,.6);
    }
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    margin: 0;
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    color: var(--ink);
    background:
      radial-gradient(1200px 600px at 50% -10%, var(--brand-soft), transparent 60%),
      linear-gradient(160deg, var(--bg-1), var(--bg-2));
    display: grid;
    place-items: center;
    padding: clamp(16px, 4vw, 48px);
    -webkit-font-smoothing: antialiased;
  }
  .card {
    width: min(560px, 100%);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 20px;
    box-shadow: var(--shadow);
    padding: clamp(28px, 6vw, 52px);
    text-align: center;
    animation: rise .6s cubic-bezier(.2,.7,.2,1) both;
  }
  @keyframes rise { from { opacity: 0; transform: translateY(12px); } to { opacity: 1; transform: none; } }

  .brand { display: flex; align-items: center; justify-content: center; gap: 10px; margin-bottom: clamp(18px, 5vw, 30px); }
  .brand img { max-height: 34px; max-width: 60%; object-fit: contain; }
  .brand .name { font-weight: 700; font-size: 1.05rem; letter-spacing: .2px; }

  /* --- Responsive animated SVG (scales with the card, no fixed px) --- */
  .art { width: clamp(120px, 40vw, 180px); height: auto; margin: 0 auto clamp(18px, 5vw, 28px); display: block; }

  h1 { font-size: clamp(1.35rem, 5vw, 1.7rem); margin: 0 0 10px; letter-spacing: -0.01em; }
  p { color: var(--ink-soft); font-size: clamp(.95rem, 3.6vw, 1.02rem); line-height: 1.6; margin: 0 auto; max-width: 42ch; }
  .actions { margin-top: clamp(20px, 5vw, 28px); display: flex; flex-wrap: wrap; gap: 10px; justify-content: center; }
  .btn {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 11px 18px; border-radius: 12px; text-decoration: none; font-weight: 600; font-size: .95rem;
    background: var(--brand); color: #fff;
    box-shadow: 0 8px 20px -8px var(--brand);
    transition: transform .15s ease, filter .15s ease;
  }
  .btn.secondary { background: transparent; color: var(--ink); border: 1px solid var(--border); box-shadow: none; }
  .btn:hover { transform: translateY(-1px); filter: brightness(1.05); }
  .foot { margin-top: clamp(20px, 5vw, 30px); font-size: .82rem; color: var(--ink-soft); }
  .foot a { color: var(--brand); text-decoration: none; }

  /* SVG coloring MUST be via CSS — CSS custom properties are not valid in
     SVG presentation attributes (stroke="var(...)" would be ignored). */
  .art .halo, .art .orbit { fill: none; stroke: var(--brand-ring); }
  .art .core { fill: url(#g); }
  .art .glyph { fill: #fff; }
  .art .stop1 { stop-color: var(--brand); }
  .art .stop2 { stop-color: var(--brand); stop-opacity: .55; }
  @media (prefers-reduced-motion: reduce) { *, .art * { animation: none !important; } }
</style>
</head>
<body>
  <main class="card" role="main">
    <div class="brand">
      {{- if .LogoURL }}
      <!-- logo_url shown when set; brand name always present as text fallback -->
      <img src="{{ .LogoURL }}" alt="" onerror="this.style.display='none'">
      {{- end }}
      <span class="name">{{ .BrandName }}</span>
    </div>

    <svg class="art" viewBox="0 0 200 200" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" role="img" preserveAspectRatio="xMidYMid meet">
      <defs>
        <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
          <stop class="stop1" offset="0"/>
          <stop class="stop2" offset="1"/>
        </linearGradient>
      </defs>
      <!-- pulsing halo rings -->
      <circle class="halo" cx="100" cy="100" r="46" stroke-width="2">
        <animate attributeName="r" values="46;74;46" dur="3.2s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0.9;0;0.9" dur="3.2s" repeatCount="indefinite"/>
      </circle>
      <circle class="halo" cx="100" cy="100" r="46" stroke-width="2">
        <animate attributeName="r" values="46;74;46" dur="3.2s" begin="1.6s" repeatCount="indefinite"/>
        <animate attributeName="opacity" values="0.9;0;0.9" dur="3.2s" begin="1.6s" repeatCount="indefinite"/>
      </circle>
      <!-- rotating dashed orbit -->
      <circle class="orbit" cx="100" cy="100" r="58" stroke-width="2" stroke-dasharray="6 12" stroke-linecap="round">
        <animateTransform attributeName="transform" type="rotate" from="0 100 100" to="360 100 100" dur="14s" repeatCount="indefinite"/>
      </circle>
      <!-- core disc with gentle breathing -->
      <circle class="core" cx="100" cy="100" r="42">
        <animate attributeName="r" values="42;44;42" dur="2.4s" repeatCount="indefinite"/>
      </circle>
      <!-- pause glyph -->
      <g class="glyph">
        <rect x="88" y="84" width="8" height="32" rx="4"/>
        <rect x="104" y="84" width="8" height="32" rx="4"/>
      </g>
    </svg>

    <h1>This site is temporarily unavailable</h1>
    <p>{{ .Message }}</p>

    {{- if or .ContactEmail .ContactURL }}
    <div class="actions">
      {{- if .ContactEmail }}
      <a class="btn" href="mailto:{{ .ContactEmail }}">Contact support</a>
      {{- end }}
      {{- if .ContactURL }}
      <a class="btn secondary" href="{{ .ContactURL }}">Visit {{ .BrandName }}</a>
      {{- end }}
    </div>
    {{- end }}

    <div class="foot">Powered by {{ if .ContactURL }}<a href="{{ .ContactURL }}">{{ .BrandName }}</a>{{ else }}{{ .BrandName }}{{ end }}</div>
  </main>
</body>
</html>
`

// renderSuspendedPage produces the branded suspended-account HTML for the
// given branding. A nil branding (or any empty/invalid field) degrades to
// sane defaults: a neutral brand name, the default accent color, no logo,
// and hidden contact buttons.
func renderSuspendedPage(b *provisioner.TenantBranding) ([]byte, error) {
	data := suspendedPageData{
		BrandName: defaultSuspendedBrandName,
		// #nosec G203 -- constant, developer-controlled default accent color.
		PrimaryColor: template.CSS(defaultSuspendedPrimaryColor),
		Message:      suspendedMessage,
	}

	if b != nil {
		if name := strings.TrimSpace(b.BrandName); name != "" {
			data.BrandName = name
		}
		data.LogoURL = strings.TrimSpace(b.LogoURL)
		data.ContactEmail = strings.TrimSpace(b.ContactEmail)
		data.ContactURL = strings.TrimSpace(b.ContactURL)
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
