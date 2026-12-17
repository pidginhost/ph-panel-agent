package siteconfig

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

// The file as the decoder sees it. Pointers tell an absent key from an empty
// one. The decoder matches names in any case, so the line index checks the
// exact names.
type rawConfig struct {
	Publish   *string         `toml:"publish"`
	SPA       *bool           `toml:"spa"`
	NotFound  *string         `toml:"not_found"`
	Exclude   []string        `toml:"exclude"`
	Redirects []rawRedirect   `toml:"redirects"`
	Headers   []rawHeaderRule `toml:"headers"`
}

type rawRedirect struct {
	From   *string `toml:"from"`
	To     *string `toml:"to"`
	Status *int    `toml:"status"`
}

type rawHeaderRule struct {
	For    *string           `toml:"for"`
	Values map[string]string `toml:"values"`
}

var (
	topKeys      = []string{"publish", "spa", "not_found", "exclude", "redirects", "headers"}
	redirectKeys = []string{"from", "to", "status"}
	headerKeys   = []string{"for", "values"}

	// Headers the server sets itself or that could break a response. Those
	// about the connection are not allowed over HTTP/2, where a browser may
	// refuse the whole response.
	refusedHeaders = []string{
		"Connection", "Content-Encoding", "Content-Length", "Content-Range",
		"Content-Type", "Date", "ETag", "Keep-Alive", "Last-Modified", "Location",
		"Proxy-Connection", "Server", "Set-Cookie", "TE", "Trailer",
		"Transfer-Encoding", "Upgrade", "Vary",
	}
)

const (
	statusMessage   = "status must be 301, 302, 307 or 308."
	valuesMessage   = `values must be header names with their text in quotes, such as values = { X-Frame-Options = "DENY" }.`
	toFormMessage   = "to must be a path starting with / or an http:// or https:// address."
	publishMessage  = `publish must be a folder of the archive written as a relative path, such as "dist" or "site/public", of at most 512 characters, using letters, digits and . _ - ~ + @, without a leading /, . or .. parts.`
	notFoundMessage = `not_found must be a file of the published folder written as a relative path, such as "404.html" or "errors/404.html", of at most 512 characters, using letters, digits and . _ - ~ + @, without a leading /, . or .. parts.`
	allowedSettings = "the settings are publish, spa, not_found, exclude, redirects and headers"
)

// Parse checks a pidgin.toml and returns its settings. Every failure is an
// *Error with the line of the mistake.
func Parse(raw []byte) (*Config, error) {
	if len(raw) > maxFileBytes {
		return nil, &Error{Line: 1, Message: "pidgin.toml is larger than 64 KiB; keep it at 64 KiB or less."}
	}
	// Editors on Windows may start the file with a byte order mark, which
	// TOML does not allow.
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(raw) {
		return nil, &Error{Line: lineOfOffset(raw, invalidUTF8(raw)), Message: "pidgin.toml is not valid UTF-8 text; save it as UTF-8."}
	}

	var rc rawConfig
	if err := toml.NewDecoder(bytes.NewReader(raw)).DisallowUnknownFields().Decode(&rc); err != nil {
		return nil, decodeError(err)
	}
	// The decoder calls no checks of ours inside its types, so the checks
	// run on the decoded values and take their lines from this index.
	idx, err := indexLines(raw)
	if err != nil {
		return nil, err
	}
	return build(&rc, idx)
}

func build(rc *rawConfig, idx *lineIndex) (*Config, error) {
	c := &Config{SPA: rc.SPA}
	if rc.Publish != nil {
		c.publishLine = idx.line("publish")
		v := *rc.Publish
		folder := strings.TrimSuffix(v, "/")
		if strings.HasPrefix(v, "/") || !relativePath(folder) {
			return nil, &Error{Line: c.publishLine, Message: publishMessage}
		}
		c.Publish = folder
	}
	if rc.NotFound != nil {
		c.notFoundLine = idx.line("not_found")
		if !relativePath(*rc.NotFound) {
			return nil, &Error{Line: c.notFoundLine, Message: notFoundMessage}
		}
		c.NotFound = *rc.NotFound
	}

	if len(rc.Exclude) > maxExcludes {
		return nil, &Error{Line: idx.line("exclude", index(maxExcludes)), Message: "exclude may hold at most 100 patterns."}
	}
	for i, p := range rc.Exclude {
		if msg := checkExclude(p); msg != "" {
			return nil, &Error{Line: idx.line("exclude", index(i)), Message: msg}
		}
	}
	if len(rc.Exclude) > 0 {
		c.Exclude = rc.Exclude
	}

	if len(rc.Redirects) > maxRedirects {
		return nil, &Error{Line: idx.line("redirects", index(maxRedirects)), Message: "pidgin.toml may have at most 500 redirects."}
	}
	for i := range rc.Redirects {
		r, err := buildRedirect(&rc.Redirects[i], idx, index(i))
		if err != nil {
			return nil, err
		}
		c.Redirects = append(c.Redirects, r)
	}

	if len(rc.Headers) > maxHeaderRules {
		return nil, &Error{Line: idx.line("headers", index(maxHeaderRules)), Message: "pidgin.toml may have at most 100 header rules."}
	}
	names := map[string]bool{}
	for i := range rc.Headers {
		h, err := buildHeaderRule(&rc.Headers[i], idx, index(i), names)
		if err != nil {
			return nil, err
		}
		c.Headers = append(c.Headers, h)
	}
	return c, nil
}

func buildRedirect(rr *rawRedirect, idx *lineIndex, at string) (Redirect, error) {
	r := Redirect{Status: 301, Line: idx.line("redirects", at)}
	fail := func(key, msg string) (Redirect, error) {
		return Redirect{}, &Error{Line: idx.line("redirects", at, key), Message: msg}
	}
	if rr.From == nil {
		return Redirect{}, &Error{Line: r.Line, Message: `this redirect has no from; add the path it answers, such as from = "/old".`}
	}
	if rr.To == nil {
		return Redirect{}, &Error{Line: r.Line, Message: `this redirect has no to; add where it leads, such as to = "/new".`}
	}
	if msg := checkRulePath("from", *rr.From); msg != "" {
		return fail("from", msg)
	}
	r.From = *rr.From
	to, msg := encodeTo(*rr.To)
	if msg != "" {
		return fail("to", msg)
	}
	if strings.Contains(to, ":splat") && !strings.HasSuffix(r.From, "*") {
		return fail("to", "to uses :splat, but from has no * to fill it; end from with /* or remove :splat.")
	}
	if leadsBack(r.From, to) {
		return fail("to", "this redirect leads back to an address its own from matches, which would loop; send it somewhere else.")
	}
	r.To = to
	if rr.Status != nil {
		switch *rr.Status {
		case 301, 302, 307, 308:
			r.Status = *rr.Status
		default:
			return fail("status", statusMessage)
		}
	}
	return r, nil
}

// buildHeaderRule checks one rule. names holds the header names of earlier
// rules, in lower case, for the limit of the whole file.
func buildHeaderRule(rh *rawHeaderRule, idx *lineIndex, at string, names map[string]bool) (HeaderRule, error) {
	h := HeaderRule{Line: idx.line("headers", at)}
	if rh.For == nil {
		return HeaderRule{}, &Error{Line: h.Line, Message: `this header rule has no for; add the path it applies to, such as for = "/*".`}
	}
	if msg := checkRulePath("for", *rh.For); msg != "" {
		return HeaderRule{}, &Error{Line: idx.line("headers", at, "for"), Message: msg}
	}
	h.For = *rh.For
	if len(rh.Values) == 0 {
		return HeaderRule{}, &Error{Line: h.Line, Message: "this header rule has no values; " + valuesMessage}
	}

	// Checked in file order, so a limit or a repeat points at the right line.
	offsets := make(map[string]int, len(rh.Values))
	order := make([]string, 0, len(rh.Values))
	for name := range rh.Values {
		offsets[name] = idx.offset("headers", at, "values", name)
		order = append(order, name)
	}
	sort.Slice(order, func(i, j int) bool { return offsets[order[i]] < offsets[order[j]] })
	seen := map[string]bool{}
	for n, name := range order {
		value := rh.Values[name]
		lower := strings.ToLower(name)
		fail := func(msg string) (HeaderRule, error) {
			return HeaderRule{}, &Error{Line: idx.line("headers", at, "values", name), Message: msg}
		}
		switch {
		case n == maxHeadersPerRule:
			return fail("a header rule may set at most 20 headers; split it into more rules.")
		case !headerName(name):
			return fail(fmt.Sprintf("header name %s may contain only letters, digits and -.", quote(name)))
		case slices.ContainsFunc(refusedHeaders, func(r string) bool { return strings.EqualFold(r, name) }):
			return fail(fmt.Sprintf("%s is a header the server sets itself, so pidgin.toml cannot set it.", quote(name)))
		case seen[lower]:
			return fail(fmt.Sprintf("header %s appears twice in this rule, in another case; keep one.", quote(name)))
		case !names[lower] && len(names) == maxHeaderNames:
			return fail("pidgin.toml may use at most 50 different header names.")
		case !printableASCII(value):
			return fail(fmt.Sprintf("the value of header %s must be printable ASCII, without line breaks, tabs or accented letters.", quote(name)))
		case len(value) > maxValueLen:
			return fail(fmt.Sprintf("the value of header %s is longer than 2,000 characters.", quote(name)))
		}
		seen[lower] = true
		names[lower] = true
		h.Values = append(h.Values, Header{Name: name, Value: value})
	}
	sort.Slice(h.Values, func(i, j int) bool { return h.Values[i].Name < h.Values[j].Name })
	return h, nil
}

// toChars are the ASCII characters to keep as they are; any other byte is
// percent-encoded. "$" is not among them, so nginx never sees a variable.
const toChars = "-._~!&'()*+,;=:@/?#"

// encodeTo checks a redirect target and returns it percent-encoded, or why it
// is refused.
func encodeTo(to string) (string, string) {
	if to == "" {
		return "", toFormMessage
	}
	for _, r := range to {
		if r < ' ' || r == unicode.MaxASCII || r > unicode.MaxASCII && !unicode.IsPrint(r) {
			return "", "to may not contain line breaks, tabs or other control characters."
		}
	}
	lower := strings.ToLower(to)
	switch {
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		rest := to[strings.Index(to, "://")+3:]
		host := rest
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			host = rest[:i]
		}
		if strings.Contains(host, ":splat") {
			return "", `to may use :splat only after the host part of the address, as in "https://example.com/:splat".`
		}
		if !hostPort(host) {
			return "", "to must name its host with letters, digits, . and - and an optional :port, without a user name; write an international domain in its xn-- form."
		}
	case strings.HasPrefix(to, "//") || strings.HasPrefix(to, `/\`):
		return "", `to must not start with // or /\, which lead to another host; write a path such as "/new" or a full https:// address.`
	case !strings.HasPrefix(to, "/"):
		return "", toFormMessage
	}

	var b strings.Builder
	for i := 0; i < len(to); i++ {
		c := to[i]
		switch {
		case c == '%':
			if i+2 >= len(to) || !isHex(to[i+1]) || !isHex(to[i+2]) {
				return "", "to has a % that does not start an escape such as %20; write %25 for a plain %."
			}
			b.WriteByte(c)
		case c < unicode.MaxASCII && (isAlnum(rune(c)) || strings.IndexByte(toChars, c) >= 0):
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	if b.Len() > maxValueLen {
		return "", "to is longer than 2,000 characters once percent-encoded; shorten it."
	}
	return b.String(), ""
}

// hostPort reports whether s is a host name with an optional numeric port.
func hostPort(s string) bool {
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		port := s[i+1:]
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || port[0] == '+' {
			return false
		}
		s = s[:i]
	}
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(rune(s[i])) && s[i] != '.' && s[i] != '-' {
			return false
		}
	}
	return true
}

// relativePath reports whether p names something inside a folder without
// leaving it, in characters safe in a file name and an nginx address.
func relativePath(p string) bool {
	if p == "" || encodedLen(p) > maxPathLen {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for _, r := range seg {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) && !strings.ContainsRune("._-~+@", r) {
				return false
			}
		}
	}
	return true
}

func headerName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(rune(s[i])) && s[i] != '-' {
			return false
		}
	}
	return true
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] >= unicode.MaxASCII {
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// decodeError turns an error of the decoder into one for the customer.
func decodeError(err error) *Error {
	var missing *toml.StrictMissingError
	if errors.As(err, &missing) && len(missing.Errors) > 0 {
		first := &missing.Errors[0]
		line, _ := first.Position()
		key := first.Key()
		if len(key) == 0 {
			return &Error{Line: line, Message: "pidgin.toml has a key that is not a setting; " + allowedSettings + "."}
		}
		return &Error{Line: line, Message: unknownKey(key[:len(key)-1], key[len(key)-1])}
	}
	var de *toml.DecodeError
	if errors.As(err, &de) {
		line, _ := de.Position()
		msg := strings.TrimPrefix(de.Error(), "toml: ")
		key := de.Key()
		// A value of the wrong type ("cannot decode ...", "cannot store
		// ..."), or a number too large for status.
		if strings.HasPrefix(msg, "cannot ") || slices.Equal(key, []string{"redirects", "status"}) {
			if m := typeMessage(key); m != "" {
				return &Error{Line: line, Message: m}
			}
		}
		return &Error{Line: line, Message: "this line is not valid TOML: " + plain(msg) + "."}
	}
	return &Error{Line: 1, Message: "pidgin.toml could not be read as TOML: " + plain(err.Error()) + "."}
}

// typeMessage says what a key holds, for a value of the wrong type. key has
// no array indices.
func typeMessage(key []string) string {
	switch strings.Join(key, ".") {
	case "publish":
		return `publish must be text in quotes, such as publish = "dist".`
	case "spa":
		return "spa must be true or false."
	case "not_found":
		return `not_found must be text in quotes, such as not_found = "404.html".`
	case "exclude":
		return `exclude must be a list of patterns in quotes, such as exclude = ["*.map"].`
	case "redirects", "headers":
		return listMessage(key[0])
	case "redirects.from":
		return `from must be text in quotes, such as from = "/old".`
	case "redirects.to":
		return `to must be text in quotes, such as to = "/new".`
	case "redirects.status":
		return statusMessage
	case "headers.for":
		return `for must be text in quotes, such as for = "/*".`
	case "headers.values":
		return valuesMessage
	}
	if len(key) > 2 && key[0] == "headers" && key[1] == "values" {
		return fmt.Sprintf("the value of header %s must be text in quotes.", quote(key[2]))
	}
	return ""
}

func listMessage(key string) string {
	return fmt.Sprintf("%s must be a list of rules, each starting with [[%s]].", key, key)
}

// unknownKey explains a key that is not a setting where it stands. parent has
// no array indices.
func unknownKey(parent []string, name string) string {
	switch strings.Join(parent, ".") {
	case "":
		return fmt.Sprintf("%s is not a setting of pidgin.toml; %s.", quote(name), allowedSettings)
	case "redirects":
		return fmt.Sprintf("%s is not a redirect setting; a redirect has from, to and status.", quote(name))
	case "headers":
		return fmt.Sprintf("%s is not a header rule setting; a header rule has for and values.", quote(name))
	}
	return fmt.Sprintf("%s is not a setting of %s.", quote(name), quote(strings.Join(parent, ".")))
}

// quoteLimit is how many characters of customer text a message quotes.
const quoteLimit = 64

// clip cuts s after quoteLimit characters, never inside one, and reports
// whether it did.
func clip(s string) (string, bool) {
	n := 0
	for i := range s {
		if n == quoteLimit {
			return s[:i], true
		}
		n++
	}
	return s, false
}

// quote quotes customer text for a message, cut to quoteLimit characters.
func quote(s string) string {
	c, cut := clip(s)
	q := strconv.Quote(c)
	if cut {
		q = q[:len(q)-1] + `..."`
	}
	return q
}

// plain makes library text safe to show on one line. It may hold customer
// text such as a key, so it is cut like a quote.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
	if c, cut := clip(s); cut {
		return c + "..."
	}
	return s
}

func invalidUTF8(b []byte) int {
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size <= 1 {
			return i
		}
		i += size
	}
	return len(b)
}

func lineOfOffset(b []byte, offset int) int {
	return bytes.Count(b[:offset], []byte("\n")) + 1
}

// lineIndex maps a key path to where it is written. Path elements are key
// names and "#n" for the n-th element of a list, joined by NUL.
type lineIndex struct {
	at         map[string]position
	lineStarts []int
}

type position struct{ line, offset int }

func index(n int) string { return "#" + strconv.Itoa(n) }

func isIndex(s string) bool { return strings.HasPrefix(s, "#") }

func pathKey(path []string) string { return strings.Join(path, "\x00") }

// line returns the line of path, or of its nearest recorded parent.
func (x *lineIndex) line(path ...string) int { return x.find(path).line }

func (x *lineIndex) offset(path ...string) int { return x.find(path).offset }

func (x *lineIndex) find(path []string) position {
	for n := len(path); n > 0; n-- {
		if p, ok := x.at[pathKey(path[:n])]; ok {
			return p
		}
	}
	return position{}
}

func (x *lineIndex) positionOf(n *unstable.Node) (position, bool) {
	if n.Raw.Length == 0 {
		return position{}, false
	}
	off := int(n.Raw.Offset)
	line, _ := slices.BinarySearch(x.lineStarts, off+1)
	return position{line: line, offset: off}, true
}

// record notes where path and each of its parents first appear, and refuses
// names the schema does not have in exactly that case.
func (x *lineIndex) record(path []string, at position) error {
	if msg := checkKeyPath(path); msg != "" {
		return &Error{Line: at.line, Message: msg}
	}
	for n := 1; n <= len(path); n++ {
		k := pathKey(path[:n])
		if _, ok := x.at[k]; !ok {
			x.at[k] = at
		}
	}
	return nil
}

// checkKeyPath returns why a key path is not in the schema, or "".
func checkKeyPath(path []string) string {
	if !slices.Contains(topKeys, path[0]) {
		return unknownKey(nil, path[0])
	}
	if path[0] != "redirects" && path[0] != "headers" || len(path) < 2 {
		return ""
	}
	if !isIndex(path[1]) {
		return listMessage(path[0])
	}
	if len(path) < 3 {
		return ""
	}
	keys := redirectKeys
	if path[0] == "headers" {
		keys = headerKeys
	}
	if !slices.Contains(keys, path[2]) {
		return unknownKey(path[:1], path[2])
	}
	return ""
}

// indexLines walks the document, which the decoder has accepted, and records
// the position of every key and list element.
func indexLines(raw []byte) (*lineIndex, error) {
	x := &lineIndex{at: map[string]position{}, lineStarts: []int{0}}
	for i, c := range raw {
		if c == '\n' {
			x.lineStarts = append(x.lineStarts, i+1)
		}
	}
	arrays := map[string]int{} // [[table]] path -> count so far
	var table []string
	var p unstable.Parser
	p.Reset(raw)
	for p.NextExpression() {
		e := p.Expression()
		switch e.Kind {
		case unstable.Table, unstable.ArrayTable:
			keys, at := x.keyOf(e)
			table = resolveTable(keys, e.Kind == unstable.ArrayTable, arrays)
			if e.Kind == unstable.Table && len(table) == 1 && (table[0] == "redirects" || table[0] == "headers") {
				return nil, &Error{Line: at.line, Message: listMessage(table[0])}
			}
			if err := x.record(table, at); err != nil {
				return nil, err
			}
		case unstable.KeyValue:
			if err := x.keyValue(table, e); err != nil {
				return nil, err
			}
		}
	}
	if err := p.Error(); err != nil {
		return nil, &Error{Line: 1, Message: "pidgin.toml could not be read as TOML: " + plain(err.Error()) + "."}
	}
	return x, nil
}

func (x *lineIndex) keyOf(e *unstable.Node) ([]string, position) {
	var keys []string
	var at position
	it := e.Key()
	for it.Next() {
		n := it.Node()
		if len(keys) == 0 {
			at, _ = x.positionOf(n)
		}
		keys = append(keys, string(n.Data))
	}
	return keys, at
}

func (x *lineIndex) keyValue(parent []string, kv *unstable.Node) error {
	keys, at := x.keyOf(kv)
	path := append(slices.Clone(parent), keys...)
	if err := x.record(path, at); err != nil {
		return err
	}
	v := kv.Value()
	if len(path) == 1 && (path[0] == "redirects" || path[0] == "headers") && v.Kind != unstable.Array {
		return &Error{Line: at.line, Message: listMessage(path[0])}
	}
	return x.value(path, at, v)
}

func (x *lineIndex) value(path []string, at position, v *unstable.Node) error {
	switch v.Kind {
	case unstable.Array:
		i := 0
		for it := v.Children(); it.Next(); {
			n := it.Node()
			if n.Kind == unstable.Comment {
				continue
			}
			elem := append(slices.Clone(path), index(i))
			i++
			pos, ok := x.positionOf(n)
			if !ok {
				pos = at
			}
			if err := x.record(elem, pos); err != nil {
				return err
			}
			if err := x.value(elem, pos, n); err != nil {
				return err
			}
		}
	case unstable.InlineTable:
		for it := v.Children(); it.Next(); {
			if n := it.Node(); n.Kind == unstable.KeyValue {
				if err := x.keyValue(path, n); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// resolveTable turns the key of a [table] or [[table]] header into a path,
// following each earlier [[table]] to its last element.
func resolveTable(keys []string, isArray bool, arrays map[string]int) []string {
	var path []string
	for i, k := range keys {
		path = append(path, k)
		name := pathKey(path)
		switch n := arrays[name]; {
		case isArray && i == len(keys)-1:
			arrays[name] = n + 1
			path = append(path, index(n))
		case n > 0:
			path = append(path, index(n-1))
		}
	}
	return path
}
