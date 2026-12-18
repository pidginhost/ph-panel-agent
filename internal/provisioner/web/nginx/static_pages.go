package nginx

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"net/mail"
	"net/url"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

//go:embed static_page.html
var staticPageHTML string

var staticPageTemplate = template.Must(template.New("static").Parse(staticPageHTML))

type staticMessage struct {
	Code                    uint32
	Title, Detail, Romanian string
}

var staticMessages = []staticMessage{
	{403, "Access denied", "You don’t have permission to view this page.", "Nu aveți permisiunea de a accesa această pagină."},
	{404, "Page not found", "The page may have moved. Check the address or start from the home page.", "Pagina nu a fost găsită. Verificați adresa sau reveniți la pagina principală."},
	{500, "Server error", "We couldn’t load this page. Please try again in a few minutes.", "Pagina nu a putut fi încărcată. Încercați din nou peste câteva minute."},
	{503, "Temporarily unavailable", "This site is taking a short break. Please try again in a few minutes.", "Site-ul este temporar indisponibil. Încercați din nou peste câteva minute."},
}

type staticPage struct {
	staticMessage
	Domain, Brand, Logo, Contact, Email string
	Color                               template.CSS
	Unpublished                         bool
}

func staticPublicURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return u.String()
}

func staticDefaults(b *provisioner.TenantBranding, d provisioner.DomainInfo, pages []errorPageFile) ([]errorPageFile, error) {
	data := staticPage{Domain: d.Name, Unpublished: d.StaticSite.Placeholder, Color: defaultSuspendedPrimaryColor}
	if b != nil {
		data.Brand = strings.TrimSpace(b.BrandName)
		data.Logo = staticPublicURL(b.LogoURL)
		data.Contact = staticPublicURL(b.ContactURL)
		email := strings.TrimSpace(b.ContactEmail)
		if addr, err := mail.ParseAddress(email); err == nil && addr.Address == email && !strings.ContainsAny(email, "?#%&") {
			data.Email = email
		}
		if color := strings.TrimSpace(b.PrimaryColor); primaryColorRe.MatchString(color) {
			data.Color = template.CSS(color) // #nosec G203 -- restricted to hex or numeric rgb/rgba by the anchored color pattern.
		}
	}
	messages := staticMessages
	if data.Unpublished {
		pages = nil
		messages = []staticMessage{{404, "Site not published", "Nothing has been published here yet.", "Nu a fost publicat încă nimic aici."}}
	}
	for _, msg := range messages {
		if hasPageFor(pages, msg.Code) {
			continue
		}
		data.staticMessage = msg
		var buf bytes.Buffer
		if err := staticPageTemplate.Execute(&buf, data); err != nil {
			return nil, fmt.Errorf("render static %d page: %w", msg.Code, err)
		}
		file := fmt.Sprintf("static-%d.html", msg.Code)
		if data.Unpublished {
			file = "unpublished.html"
		}
		pages = append(pages, errorPageFile{errorPageData: errorPageData{StatusCode: msg.Code, FileName: file, TryRelease: !data.Unpublished}, body: buf.Bytes()})
	}
	return pages, nil
}

func hasPageFor(pages []errorPageFile, code uint32) bool {
	for _, page := range pages {
		if page.StatusCode == code {
			return true
		}
	}
	return false
}
