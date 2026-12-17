// Package siteconfig parses and checks pidgin.toml, the optional settings file
// of a static site, and decides which settings are in force. It does no I/O.
//
// Everything a customer writes here later reaches nginx configuration, so the
// checks accept only what the renderer can write safely and refuse the rest
// with the line and a message meant for the customer.
package siteconfig

import "fmt"

// Limits of one settings file. Paths are counted after percent-encoding.
const (
	maxFileBytes      = 64 << 10
	maxRedirects      = 500
	maxHeaderRules    = 100
	maxHeadersPerRule = 20
	maxHeaderNames    = 50
	maxExcludes       = 100
	maxPathLen        = 512
	maxValueLen       = 2000
)

// Config is a checked pidgin.toml. Unset keys keep their zero value.
type Config struct {
	// Publish is the folder of the archive that becomes the site, relative
	// and without a final slash; empty means the top.
	Publish string
	// SPA is nil when the file does not set it.
	SPA *bool
	// NotFound is the page for a 404, relative to the published folder.
	NotFound string
	// Exclude holds the patterns as written; see Excludes.
	Exclude   []string
	Redirects []Redirect
	Headers   []HeaderRule

	publishLine  int
	notFoundLine int
}

// Redirect is one rule of [[redirects]], in file order.
type Redirect struct {
	// From is a path as written, ending in "/*" when it has a wildcard.
	From string
	// To is percent-encoded: non-ASCII bytes, "$" and other characters that
	// may not stand in an address are escapes, so it holds printable ASCII
	// only. ":splat" stands for what "*" matched.
	To     string
	Status int
	// Line is where the rule starts.
	Line int
}

// HeaderRule is one rule of [[headers]], in file order.
type HeaderRule struct {
	For string
	// Values is sorted by name.
	Values []Header
	Line   int
}

// Header is one header name with its text.
type Header struct {
	Name, Value string
}

// Error is a mistake in the settings file, for the customer.
type Error struct {
	// Line is 1-based; 0 when the mistake has no place in the file.
	Line    int
	Message string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Message)
	}
	return e.Message
}

// LineOf returns the line of "publish" or "not_found", or 0 when the file does
// not set it, so a later check of the archive can point at the setting.
func (c *Config) LineOf(key string) int {
	switch key {
	case "publish":
		return c.publishLine
	case "not_found":
		return c.notFoundLine
	}
	return 0
}
