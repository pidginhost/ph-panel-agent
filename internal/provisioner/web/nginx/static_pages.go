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

type staticText struct {
	Title, Detail string
}

type staticMessage struct {
	Code              uint32
	English, Romanian staticText
}

var staticMessages = []staticMessage{
	{403, staticText{"Access denied", "You don’t have permission to view this page."},
		staticText{"Acces interzis", "Nu aveți permisiunea de a accesa această pagină."}},
	{404, staticText{"Page not found", "The page may have moved. Check the address or start from the home page."},
		staticText{"Pagina nu a fost găsită", "Verificați adresa sau reveniți la pagina principală."}},
	{500, staticText{"Server error", "We couldn’t load this page. Please try again in a few minutes."},
		staticText{"Eroare de server", "Pagina nu a putut fi încărcată. Încercați din nou peste câteva minute."}},
	{503, staticText{"Temporarily unavailable", "This site is taking a short break. Please try again in a few minutes."},
		staticText{"Site indisponibil temporar", "Încercați din nou peste câteva minute."}},
}

type staticPage struct {
	staticText
	Code                                uint32
	Language, HomeLabel, ContactLabel   string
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

func publicContactEmail(raw string) string {
	email := strings.TrimSpace(raw)
	if addr, err := mail.ParseAddress(email); err == nil && addr.Address == email && !strings.ContainsAny(email, "?#%&") {
		return email
	}
	return ""
}

func staticDefaults(b *provisioner.TenantBranding, d provisioner.DomainInfo, pages []errorPageFile) ([]errorPageFile, error) {
	data := staticPage{Domain: d.Name, Unpublished: d.StaticSite.Placeholder, Color: defaultSuspendedPrimaryColor}
	if b != nil {
		data.Brand = strings.TrimSpace(b.BrandName)
		data.Logo = staticPublicURL(b.LogoURL)
		data.Contact = staticPublicURL(b.ContactURL)
		data.Email = publicContactEmail(b.ContactEmail)
		if color := strings.TrimSpace(b.PrimaryColor); primaryColorRe.MatchString(color) {
			data.Color = template.CSS(color) // #nosec G203 -- restricted to hex or numeric rgb/rgba by the anchored color pattern.
		}
	}
	messages := staticMessages
	if data.Unpublished {
		pages = nil
		messages = []staticMessage{{404,
			staticText{"Site not published", "Nothing has been published here yet."},
			staticText{"Site nepublicat", "Nu a fost publicat încă nimic aici."},
		}}
	}
	for _, msg := range messages {
		if hasPageFor(pages, msg.Code) {
			continue
		}
		file := fmt.Sprintf("static-%d.html", msg.Code)
		if data.Unpublished {
			file = "unpublished.html"
		}
		data.Code = msg.Code
		for _, locale := range []struct {
			language, prefix, home, contact string
			text                            staticText
		}{
			{"en", "", "Back to home", "Contact support", msg.English},
			{"ro", "ro-", "Înapoi la pagina principală", "Contactați echipa de asistență", msg.Romanian},
		} {
			data.staticText = locale.text
			data.Language, data.HomeLabel, data.ContactLabel = locale.language, locale.home, locale.contact
			var buf bytes.Buffer
			if err := staticPageTemplate.Execute(&buf, data); err != nil {
				return nil, fmt.Errorf("render static %d page in %s: %w", msg.Code, locale.language, err)
			}
			pages = append(pages, errorPageFile{
				errorPageData: errorPageData{
					StatusCode: msg.Code, FileName: locale.prefix + file,
					TryRelease: !data.Unpublished, Variant: locale.prefix != "",
				},
				body: buf.Bytes(),
			})
		}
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
