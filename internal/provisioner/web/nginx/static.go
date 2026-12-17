package nginx

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// staticSitesHTTPFile is the conf.d file shared by the rules of every static
// site on the node.
const staticSitesHTTPFile = "phpanel-static-sites.conf"

// staticSitesHTTPConfig holds what static sites share at http level. nginx
// gives every request a slot for each variable defined anywhere, so the
// rules files reuse the same names on every domain instead of adding a map
// per domain.
//
// $ph_uri, $ph_hashed and $ph_cc_file are declared here so the file loads on
// a node without static sites; a static vhost and its rules file set them.
// The default also keeps nginx from warning when a static vhost tests $ph_uri
// before it sets it; a set still overrides it.
// A content-hashed name is cached for a year only when it was found:
// immutable on a 404 during a deploy would keep the error for a year.
const staticSitesHTTPConfig = `# Managed by phpanel-agent. Included in nginx http {} context.
geo $ph_uri {
    default "";
}
geo $ph_dollar {
    default "$";
}
geo $ph_hashed {
    default "";
}
geo $ph_cc_file {
    default "";
}
# Only cache files served directly without authentication. A missing asset can reach PHP or
# another application, whose answer may be private.
map "$status:$upstream_addr:$remote_user:$uri" $ph_site_cc {
    default "";
    "~*^(?:200|206|304):::/.*\.(?:` + staticAssetExtensions + `)\z" "` + assetCacheControl + `";
}
map "$status:$ph_hashed" $ph_cc_auto {
    default "no-cache";
    "~^(?:200|206|304):1$" "public, max-age=31536000, immutable";
}
map $ph_cc_file $ph_cc {
    "" $ph_cc_auto;
    default $ph_cc_file;
}
`

const (
	// maxStaticToken keeps a rendered token below nginx's 4,096-byte limit
	// for one token of its configuration.
	maxStaticToken = 4000
	// maxStaticHeaders is the number of $ph_hN variables: each header name
	// is an add_header every response of the site evaluates.
	maxStaticHeaders = 50
)

// renderStaticRules writes the rules of a static site as nginx directives
// for its server block. Header rules match $ph_uri, the decoded path of the
// original request, which the vhost sets before the include; redirects match
// the raw $request_uri, so :splat goes out as the client sent it, without a
// line break. A failure is a *siteconfig.Error with the rule's line.
func renderStaticRules(e siteconfig.Effective) ([]byte, error) {
	names, slots, err := headerSlots(e.Headers, "pidgin.toml")
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString("# Managed by phpanel-agent from the site's pidgin.toml. Included in its server {} block.\n")
	// Every request starts from no header of the file; the vhost's default
	// Cache-Control applies unless a rule sets one.
	for i := range names {
		fmt.Fprintf(&b, "set $ph_h%d \"\";\n", i+1)
	}
	b.WriteString("set $ph_cc_file \"\";\n")
	// Certificate challenges are never redirected. $ph_uri keeps the
	// original path when a 404 page re-runs these directives.
	b.WriteString("if ($ph_uri ~ \"^/\\.well-known/acme-challenge/\") {\n    break;\n}\n")

	if err := writeHeaderRules(&b, e.Headers, slots, "$ph_cc_file"); err != nil {
		return nil, err
	}
	if err := writeRedirects(&b, e.Redirects, "$request_uri", ""); err != nil {
		return nil, err
	}

	for i, name := range names {
		fmt.Fprintf(&b, "add_header %s $ph_h%d always;\n", name, i+1)
	}
	if e.NotFound != "" {
		// error_page takes the path as nginx looks it up, not encoded.
		page, ok := staticString("/" + e.NotFound)
		if !ok {
			return nil, &siteconfig.Error{Message: "not_found must not contain line breaks, tabs or other control characters."}
		}
		fmt.Fprintf(&b, "error_page 404 %s;\n", page)
	}
	if e.SPA {
		b.WriteString("location @ph_fallback {\n    try_files /index.html =404;\n}\n")
	} else {
		b.WriteString("location @ph_fallback {\n    return 404;\n}\n")
	}
	return []byte(b.String()), nil
}

// headerSlots gives each header name of rules a $ph_hN variable, in order of
// first use and case-insensitively. Cache-Control gets none: the caller has
// its own variable for it. source names the rules in a message.
func headerSlots(rules []siteconfig.HeaderRule, source string) ([]string, map[string]int, error) {
	slots := map[string]int{}
	var names []string
	for _, rule := range rules {
		for _, h := range rule.Values {
			if len(h.Name) > maxStaticToken {
				return nil, nil, &siteconfig.Error{Line: rule.Line, Message: "header name is too long for the web server."}
			}
			if !staticHeaderName(h.Name) {
				return nil, nil, &siteconfig.Error{Line: rule.Line, Message: fmt.Sprintf("header name %s may contain only letters, digits and -.", quoteName(h.Name))}
			}
			lower := strings.ToLower(h.Name)
			if _, ok := slots[lower]; ok || lower == "cache-control" {
				continue
			}
			if len(names) == maxStaticHeaders {
				return nil, nil, &siteconfig.Error{Line: rule.Line, Message: source + " may use at most 50 different header names."}
			}
			names = append(names, h.Name)
			slots[lower] = len(names)
		}
	}
	return names, slots, nil
}

// writeHeaderRules writes one if per rule, in order, so a later rule's value
// wins. A rule matches $ph_uri, the decoded path of the original request;
// Cache-Control goes to ccVar.
func writeHeaderRules(b *strings.Builder, rules []siteconfig.HeaderRule, slots map[string]int, ccVar string) error {
	for _, rule := range rules {
		pattern := `"` + headerPattern(rule.For) + `"`
		if len(pattern) > maxStaticToken {
			return &siteconfig.Error{Line: rule.Line, Message: "for is too long for the web server once its punctuation and accented letters are escaped; shorten it."}
		}
		fmt.Fprintf(b, "if ($ph_uri ~ %s) {\n", pattern)
		for _, h := range rule.Values {
			value, ok := staticString(h.Value)
			if !ok {
				return &siteconfig.Error{Line: rule.Line, Message: fmt.Sprintf("the value of header %s must be printable ASCII, without line breaks or tabs.", quoteName(h.Name))}
			}
			if len(value) > maxStaticToken {
				return &siteconfig.Error{Line: rule.Line, Message: fmt.Sprintf("the value of header %s is too long for the web server once its quotes, backslashes and $ signs are escaped; shorten it.", quoteName(h.Name))}
			}
			variable := ccVar
			if n, ok := slots[strings.ToLower(h.Name)]; ok {
				variable = fmt.Sprintf("$ph_h%d", n)
			}
			fmt.Fprintf(b, "    set %s %s;\n", variable, value)
		}
		b.WriteString("}\n")
	}
	return nil
}

// writeRedirects writes one if per redirect, in order, matching subject,
// the raw $request_uri or a copy of it, so :splat goes out as the client
// sent it, without a line break. guard, when set, is a lookahead placed
// after the pattern's ^ that keeps paths the agent serves itself out of
// reach.
func writeRedirects(b *strings.Builder, redirects []siteconfig.Redirect, subject, guard string) error {
	for _, r := range redirects {
		switch r.Status {
		case 301, 302, 307, 308:
		default:
			return &siteconfig.Error{Line: r.Line, Message: "status must be 301, 302, 307 or 308."}
		}
		prefix, wild := strings.CutSuffix(r.From, "/*")
		if !wild && strings.Contains(r.To, ":splat") {
			return &siteconfig.Error{Line: r.Line, Message: "to uses :splat, but from has no * to fill it; end from with /* or remove :splat."}
		}
		pattern := `"^` + guard + redirectPattern(prefix, wild)[1:] + `"`
		if len(pattern) > maxStaticToken {
			return &siteconfig.Error{Line: r.Line, Message: "from is too long for the web server once its punctuation and accented letters are escaped; shorten it."}
		}
		target, ok := redirectTarget(r.To)
		if !ok {
			return &siteconfig.Error{Line: r.Line, Message: "to may not contain line breaks, tabs or other control characters."}
		}
		if len(target) > maxStaticToken {
			return &siteconfig.Error{Line: r.Line, Message: "to is too long for the web server once :splat and its special characters are written out; shorten it."}
		}
		fmt.Fprintf(b, "if (%s ~ %s) {\n    return %d %s;\n}\n", subject, pattern, r.Status, target)
	}
	return nil
}

// quoteName quotes a header name for a message, cut after 64 characters
// like the parser's quotes: messages reach the panel's database.
func quoteName(s string) string {
	n := 0
	for i := range s {
		if n == 64 {
			q := strconv.Quote(s[:i])
			return q[:len(q)-1] + `..."`
		}
		n++
	}
	return strconv.Quote(s)
}

// staticString quotes s as an nginx string whose variables nginx expands:
// " and \ are escaped and every $ becomes ${ph_dollar}, which nginx turns
// back into a plain $. It refuses control characters, which a quoted string
// would carry into a header.
func staticString(s string) (string, bool) {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c < ' ' || c == 0x7f:
			return "", false
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '$':
			b.WriteString("${ph_dollar}")
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String(), true
}

// headerPattern matches a for path against $ph_uri, which is decoded: a
// wildcard covers the folder itself and everything under it.
func headerPattern(path string) string {
	prefix, wild := strings.CutSuffix(path, "/*")
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(prefix); i++ {
		writePatternByte(&b, prefix[i])
	}
	// \z, not $: a decoded path may end in a line break.
	if wild {
		b.WriteString(`(?:/|\z)`)
	} else {
		b.WriteString(`\z`)
	}
	return b.String()
}

// redirectPattern matches a from path against the raw $request_uri. Clients
// encode non-ASCII bytes and some punctuation, or send them raw, with hex
// digits in either case, so every byte that is not a letter, digit, - . _ ~
// or / matches both ways. The splat leaves out leading slashes and
// backslashes, so "/:splat" cannot become "//host".
func redirectPattern(prefix string, wild bool) string {
	var b strings.Builder
	b.WriteByte('^')
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if patternLiteral(c) || c == '.' {
			writePatternByte(&b, c)
			continue
		}
		fmt.Fprintf(&b, `(?:\x%02x|%%`, c)
		for _, d := range fmt.Sprintf("%02X", c) {
			if d >= 'A' {
				fmt.Fprintf(&b, "[%c%c]", d, d+'a'-'A')
			} else {
				b.WriteRune(d)
			}
		}
		b.WriteByte(')')
	}
	if wild {
		// \x5c is a backslash: nginx would read \\ in a quoted string as one.
		b.WriteString(`(?:[/\x5c]+(?<ph_s>[^?]*))?`)
	}
	b.WriteString(`(?:\?|$)`)
	return b.String()
}

// patternLiteral reports whether c stands for itself in a regular
// expression and in a quoted nginx string.
func patternLiteral(c byte) bool {
	return isAlnumByte(c) || strings.IndexByte("-_~/", c) >= 0
}

// writePatternByte writes c to a regular expression: itself, \. for a dot,
// or else a PCRE escape. nginx compiles patterns without UTF-8 mode, so \xHH
// matches one byte, and the escape holds no character nginx's quoted strings
// or variables treat specially.
func writePatternByte(b *strings.Builder, c byte) {
	switch {
	case patternLiteral(c):
		b.WriteByte(c)
	case c == '.':
		b.WriteString(`\.`)
	default:
		fmt.Fprintf(b, `\x%02x`, c)
	}
}

// redirectTarget writes the return target of a redirect: :splat becomes
// the captured rest of the address, and the request's query string goes
// before any fragment unless the target has its own query.
func redirectTarget(to string) (string, bool) {
	address, fragment, hasFragment := strings.Cut(to, "#")
	var b strings.Builder
	write := func(s string) bool {
		for i, part := range strings.Split(s, ":splat") {
			if i > 0 {
				b.WriteString("${ph_s}")
			}
			quoted, ok := staticString(part)
			if !ok {
				return false
			}
			b.WriteString(quoted[1 : len(quoted)-1])
		}
		return true
	}
	b.WriteByte('"')
	if !write(address) {
		return "", false
	}
	if !strings.Contains(address, "?") {
		b.WriteString("$is_args$args")
	}
	if hasFragment {
		b.WriteByte('#')
		if !write(fragment) {
			return "", false
		}
	}
	b.WriteByte('"')
	return b.String(), true
}

func staticHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnumByte(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
