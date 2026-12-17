package siteconfig

// Mode is the panel's choice for client-side routing.
type Mode string

// Panel modes. The empty Mode is ModeAuto.
const (
	ModeAuto Mode = "auto"
	ModeOn   Mode = "on"
	ModeOff  Mode = "off"
)

// Source tells who decided a setting.
type Source string

// Sources of a setting, in order of precedence.
const (
	SourceFile  Source = "file"
	SourcePanel Source = "panel"
	SourceAuto  Source = "auto"
)

// Effective is what is in force for a version: the file's rules and the
// client-side routing decision with its source.
type Effective struct {
	SPA       bool
	SPASource Source
	NotFound  string
	Redirects []Redirect
	Headers   []HeaderRule
}

// Resolve decides the settings in force. The file wins over the panel; in
// automatic mode a version with exactly one HTML file is a single-page
// application. c is nil when the version has no settings file. A mode other
// than on or off counts as automatic.
func Resolve(c *Config, panel Mode, htmlFiles int) Effective {
	var e Effective
	switch {
	case c != nil && c.SPA != nil:
		e.SPA, e.SPASource = *c.SPA, SourceFile
	case panel == ModeOn:
		e.SPA, e.SPASource = true, SourcePanel
	case panel == ModeOff:
		e.SPA, e.SPASource = false, SourcePanel
	default:
		e.SPA, e.SPASource = htmlFiles == 1, SourceAuto
	}
	if c != nil {
		e.NotFound = c.NotFound
		e.Redirects = c.Redirects
		e.Headers = c.Headers
	}
	return e
}
