package siteconfig_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// specExample is the example of the settings file in the design.
const specExample = `publish = "dist"
spa = true
not_found = "404.html"
exclude = ["*.map"]

[[redirects]]
from = "/blog/*"
to = "/articles/:splat"
status = 301

[[headers]]
for = "/*"
values = { X-Frame-Options = "DENY" }
`

func TestParse(t *testing.T) {
	c, err := siteconfig.Parse([]byte(specExample))
	require.NoError(t, err)

	assert.Equal(t, "dist", c.Publish)
	require.NotNil(t, c.SPA)
	assert.True(t, *c.SPA)
	assert.Equal(t, "404.html", c.NotFound)
	assert.Equal(t, []string{"*.map"}, c.Exclude)
	assert.Equal(t, []siteconfig.Redirect{{From: "/blog/*", To: "/articles/:splat", Status: 301, Line: 6}}, c.Redirects)
	assert.Equal(t, []siteconfig.HeaderRule{{
		For:    "/*",
		Values: []siteconfig.Header{{Name: "X-Frame-Options", Value: "DENY"}},
		Line:   11,
	}}, c.Headers)
	assert.Equal(t, 1, c.LineOf("publish"))
	assert.Equal(t, 3, c.LineOf("not_found"))
	assert.Equal(t, 0, c.LineOf("spa"), "only publish and not_found are looked up by the extractor")
}

func TestParseAfterAByteOrderMark(t *testing.T) {
	c, err := siteconfig.Parse([]byte("\xef\xbb\xbfpublish = \"dist\"\nspa = true\n"))
	require.NoError(t, err)
	assert.Equal(t, "dist", c.Publish)
	require.NotNil(t, c.SPA)
	assert.True(t, *c.SPA)
	assert.Equal(t, 1, c.LineOf("publish"))

	_, err = siteconfig.Parse([]byte("\xef\xbb\xbfspa = true\npublish = \"/x\"\n"))
	var e *siteconfig.Error
	require.True(t, errors.As(err, &e), "got %v", err)
	assert.Equal(t, 2, e.Line)
	assert.Contains(t, e.Message, "publish")
}

// Messages quote customer text; a long text is cut to 64 characters, never
// inside a character.
func TestParseShortensQuotedText(t *testing.T) {
	long := strings.Repeat("k", 20000)
	tests := []struct {
		name   string
		raw    string
		quoted string
	}{
		{"long key", long + " = 1", `"` + strings.Repeat("k", 64) + `..."`},
		{"long multi-byte key", `"` + strings.Repeat("é", 100) + `" = 1`, `"` + strings.Repeat("é", 64) + `..."`},
		{"long header name", "[[headers]]\nfor = \"/\"\nvalues = { \"X Y" + strings.Repeat("Y", 1000) + "\" = \"1\" }", `"X Y` + strings.Repeat("Y", 61) + `..."`},
		{"long multi-byte pattern", `exclude = ["` + strings.Repeat("é", 80) + `?"]`, `"` + strings.Repeat("é", 64) + `..."`},
		{"long key in a library message", long + " = 1\n" + long + " = 2", strings.Repeat("k", 10) + "..."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := siteconfig.Parse([]byte(tt.raw))
			var e *siteconfig.Error
			require.True(t, errors.As(err, &e), "got %v", err)
			assert.Contains(t, e.Message, tt.quoted)
			assert.Less(t, len(e.Message), 400)
			assert.True(t, utf8.ValidString(e.Message))
		})
	}
}

func TestParseEmptyFileSetsNothing(t *testing.T) {
	for _, raw := range []string{"", "# only a comment\n", "\xef\xbb\xbf"} {
		c, err := siteconfig.Parse([]byte(raw))
		require.NoError(t, err, "%q", raw)
		assert.Equal(t, siteconfig.Config{}, *c, "%q", raw)
		assert.Equal(t, 0, c.LineOf("publish"))
		assert.Equal(t, 0, c.LineOf("not_found"))
	}
}

func TestParseForms(t *testing.T) {
	raw := `# settings
spa = false
publish = "site/public/"
exclude = [
  "*.map",
  "/drafts/**",
]
redirects = [
  { from = "/old", to = "https://example.com/new?x=1" },
  { from = "/café/*", to = "/a b/$x/é/:splat", status = 308 },
]

[[headers]]
for = "/assets/*"
[headers.values]
x-b = "2"
Cache-Control = "public, max-age=60"
X-A = "a \"$uri\" \\ ok"

[[headers]]
for = "/"
values.X-Empty = ""
`
	c, err := siteconfig.Parse([]byte(raw))
	require.NoError(t, err)

	require.NotNil(t, c.SPA)
	assert.False(t, *c.SPA)
	assert.Equal(t, "site/public", c.Publish, "one final slash of a folder is dropped")
	assert.Equal(t, 3, c.LineOf("publish"))
	assert.Equal(t, []string{"*.map", "/drafts/**"}, c.Exclude)
	assert.Equal(t, []siteconfig.Redirect{
		{From: "/old", To: "https://example.com/new?x=1", Status: 301, Line: 9},
		{From: "/café/*", To: "/a%20b/%24x/%C3%A9/:splat", Status: 308, Line: 10},
	}, c.Redirects, "status defaults to 301; to is stored percent-encoded, $ included")
	assert.Equal(t, []siteconfig.HeaderRule{
		{
			For: "/assets/*",
			Values: []siteconfig.Header{
				{Name: "Cache-Control", Value: "public, max-age=60"},
				{Name: "X-A", Value: `a "$uri" \ ok`},
				{Name: "x-b", Value: "2"},
			},
			Line: 13,
		},
		{For: "/", Values: []siteconfig.Header{{Name: "X-Empty", Value: ""}}, Line: 20},
	}, c.Headers)
}

func TestParseAcceptsLimits(t *testing.T) {
	var b strings.Builder
	for i := range 500 {
		fmt.Fprintf(&b, "[[redirects]]\nfrom = \"/r%d\"\nto = \"/t\"\n", i)
	}
	c, err := siteconfig.Parse([]byte(b.String()))
	require.NoError(t, err)
	assert.Len(t, c.Redirects, 500)

	from := "/" + strings.Repeat("é", 85) // 1 + 85*6 = 511 characters when encoded
	to := "/" + strings.Repeat("a", 1999)
	value := strings.Repeat("v", 2000)
	raw := fmt.Sprintf("[[redirects]]\nfrom = %q\nto = %q\n[[headers]]\nfor = %q\nvalues = { X-A = %q }\n", from, to, from, value)
	c, err = siteconfig.Parse([]byte(raw))
	require.NoError(t, err)
	assert.Equal(t, to, c.Redirects[0].To)
	assert.Equal(t, value, c.Headers[0].Values[0].Value)

	full := "# " + strings.Repeat("x", 64<<10-3) + "\n"
	require.Len(t, full, 64<<10)
	_, err = siteconfig.Parse([]byte(full))
	require.NoError(t, err, "exactly 64 KiB is allowed")
}

func TestParseAcceptsRedirectsThatDoNotLoop(t *testing.T) {
	tests := []struct{ from, to string }{
		{"/blog/*", "/articles/:splat"},
		{"/a/*", "/b/:splat"},
		{"/a/*", "/ab"},
		{"/a/*", "/a:splat.html"},
		{"/a", "/a/"},
		{"/a", "/A"},
		// Only a crafted or empty :splat could reach back, and each hop
		// is no longer than the last.
		{"/a/*", "/a:splat"},
		{"/abc/*", "/ab:splat"},
		{"/en/*", "/:splat"},
		{"/old/*", "/:splat.html"},
		{"/*", "https://example.com/:splat"},
		{"/*", "http://example.com:8080/?q=:splat"},
		{"/a/*", "https://example.com/a/:splat"},
	}
	for _, tt := range tests {
		raw := fmt.Sprintf("[[redirects]]\nfrom = %q\nto = %q\n", tt.from, tt.to)
		c, err := siteconfig.Parse([]byte(raw))
		require.NoError(t, err, "%s -> %s", tt.from, tt.to)
		assert.Equal(t, tt.to, c.Redirects[0].To)
	}
}

func TestParseRefuses(t *testing.T) {
	redirect := func(from, to string) string {
		return fmt.Sprintf("[[redirects]]\nfrom = %q\nto = %q\n", from, to)
	}
	header := func(name, value string) string {
		return fmt.Sprintf("[[headers]]\nfor = \"/*\"\n[headers.values]\nX-Ok = \"1\"\n%q = %q\n", name, value)
	}
	repeat := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i))
		}
		return b.String()
	}

	tests := []struct {
		name  string
		raw   string
		line  int
		inMsg string
	}{
		{"spa of the wrong type", `spa = "yes"`, 1, "spa"},
		{"unknown key", "spa = true\nfoo = 1", 2, "foo"},
		{"key in another case", "spa = true\nSPA = true", 2, "SPA"},
		{"unknown table", "spa = true\n[foo]\nbar = 1", 2, "foo"},
		{"not TOML", "spa = true\nspa = = 1", 2, "TOML"},
		{"duplicate key", "spa = true\nspa = false", 2, "TOML"},
		{"publish of the wrong type", "publish = 1", 1, "publish"},
		{"exclude of the wrong type", "exclude = [\"a\",\n 2]", 2, "exclude"},
		{"redirects not a list", "redirects = 3", 1, "[[redirects]]"},
		{"redirects as a single table", "[redirects]\nfrom = \"/a\"\nto = \"/b\"", 1, "[[redirects]]"},
		{"redirects as dotted keys", "redirects.from = \"/a\"", 1, "[[redirects]]"},
		{"headers as a single table", "[headers]\nfor = \"/a\"", 1, "[[headers]]"},
		{"status of the wrong type", "[[redirects]]\nfrom = \"/a\"\nto = \"/b\"\nstatus = \"301\"", 4, "301, 302, 307 or 308"},
		{"status too large", "[[redirects]]\nfrom = \"/a\"\nto = \"/b\"\nstatus = 99999999999999999999", 4, "301, 302, 307 or 308"},
		{"header value of the wrong type", "[[headers]]\nfor = \"/\"\nvalues = { X-A = 1 }", 3, "in quotes"},
		{"values of the wrong type", "[[headers]]\nfor = \"/\"\nvalues = 1", 3, "values"},
		{"spa as a list of tables", "\n[[spa]]", 2, "true or false"},
		{"values as a list of tables", "[[headers]]\nfor = \"/\"\n[[headers.values]]", 3, "values must be"},

		{"redirect key misspelt", "[[redirects]]\nfrm = \"/a\"\nto = \"/b\"", 2, "frm"},
		{"redirect key in another case", "[[redirects]]\nFrom = \"/a\"\nto = \"/b\"", 2, "From"},
		{"redirect without from", "\n[[redirects]]\nto = \"/b\"", 2, "from"},
		{"redirect without to", "\n[[redirects]]\nfrom = \"/a\"", 2, "to"},
		{"relative from", redirect("blog", "/b"), 2, "must start with /"},
		{"empty from", redirect("", "/b"), 2, "must start with /"},
		{"star inside", redirect("/a*b", "/b"), 2, "only at the end, after a /"},
		{"star after a name", redirect("/a*", "/b"), 2, "only at the end, after a /"},
		{"star in the middle", redirect("/*/b", "/b"), 2, "only at the end, after a /"},
		{"two stars", redirect("/a/**", "/b"), 2, "only at the end, after a /"},
		{"percent escape in from", redirect("/a%20b", "/b"), 2, "plain character"},
		{"query in from", redirect("/a?b=1", "/b"), 2, "from"},
		{"line break in from", redirect("/a\nb", "/b"), 2, "from"},
		{"double slash in from", redirect("/a//b", "/b"), 2, "//"},
		{"dot segment in from", redirect("/a/../b", "/b"), 2, ".."},
		{"from too long", redirect("/"+strings.Repeat("é", 86), "/b"), 2, "512"},
		{"to of another scheme", redirect("/a", "ftp://x"), 3, "http:// or https://"},
		{"to to another host by //", redirect("/a", "//x"), 3, "//"},
		{"to to another host by /\\", redirect("/a", "/\\x"), 3, "//"},
		{"splat in the host", redirect("/a/*", "https://x:splat"), 3, "after the host"},
		{"splat in the host before a path", redirect("/a/*", "https://x:splat/y"), 3, "after the host"},
		{"user in the host", redirect("/a", "https://u@x/"), 3, "host"},
		{"empty host", redirect("/a", "https:///x"), 3, "host"},
		{"empty to", redirect("/a", ""), 3, "http:// or https://"},
		{"line break in to", redirect("/a", "/b\r\nSet-Cookie: x"), 3, "line breaks"},
		{"broken percent escape in to", redirect("/a", "/100%"), 3, "%25"},
		{"to too long", redirect("/a", "/"+strings.Repeat("é", 334)), 3, "2,000"},
		{"splat without star", redirect("/x", "/x/:splat"), 3, ":splat"},
		{"leads back under the star", redirect("/a/*", "/a/b"), 3, "leads back"},
		{"leads back to the folder", redirect("/a/*", "/a"), 3, "leads back"},
		{"leads back to itself", redirect("/a", "/a"), 3, "leads back"},
		{"leads back with a query", redirect("/a", "/a?x=1"), 3, "leads back"},
		{"leads back from everything", redirect("/*", "/index.html"), 3, "leads back"},
		{"leads back through splat", redirect("/a/*", "/a/new/:splat"), 3, "leads back"},
		{"leads back through splat right under the folder", redirect("/a/*", "/a/:splat"), 3, "leads back"},
		{"leads back from everything through splat", redirect("/*", "/x/:splat"), 3, "leads back"},
		{"leads back with encoded text", redirect("/é", "/%C3%A9"), 3, "leads back"},
		{"status 200", "[[redirects]]\nfrom = \"/a\"\nto = \"/b\"\nstatus = 200", 4, "301, 302, 307 or 308"},
		{"status 303", "[[redirects]]\nfrom = \"/a\"\nto = \"/b\"\nstatus = 303", 4, "301, 302, 307 or 308"},

		{"refused header set-cookie", header("set-cookie", "x"), 5, "set-cookie"},
		{"refused header Content-Type", header("Content-Type", "x"), 5, "Content-Type"},
		{"refused header keep-alive", header("keep-alive", "timeout=5"), 5, "keep-alive"},
		{"refused header Proxy-Connection", header("Proxy-Connection", "close"), 5, "Proxy-Connection"},
		{"refused header TE", header("TE", "trailers"), 5, "TE"},
		{"header name with a space", header("X Y", "x"), 5, "X Y"},
		{"header name with a dollar", header("X$Y", "x"), 5, "X$Y"},
		{"empty header name", header("", "x"), 5, "header name"},
		{"header value with a line break", header("X-A", "a\nb"), 5, "printable ASCII"},
		{"header value with a tab", header("X-A", "a\tb"), 5, "printable ASCII"},
		{"header value with é", header("X-A", "é"), 5, "printable ASCII"},
		{"header value too long", header("X-A", strings.Repeat("v", 2001)), 5, "2,000"},
		{"header twice", header("x-ok", "2"), 5, "twice"},
		{"header twice inline", "[[headers]]\nfor = \"/\"\nvalues = { X-A = \"1\",\n X-B = \"1\",\n x-a = \"2\" }", 5, "twice"},
		{"header rule without for", "\n[[headers]]\nvalues = { X-A = \"1\" }", 2, "for"},
		{"header rule without values", "\n[[headers]]\nfor = \"/\"", 2, "values"},
		{"header rule with empty values", "\n[[headers]]\nfor = \"/\"\nvalues = {}", 2, "values"},
		{"header rule key misspelt", "[[headers]]\nfr = \"/\"", 2, "fr"},
		{"relative for", "[[headers]]\nfor = \"a\"\nvalues = { X-A = \"1\" }", 2, "must start with /"},
		{"star inside for", "[[headers]]\nfor = \"/a*\"\nvalues = { X-A = \"1\" }", 2, "only at the end, after a /"},
		{"percent escape in for", "[[headers]]\nfor = \"/%61dmin/*\"\nvalues = { X-A = \"1\" }", 2, "plain character"},

		{"publish above the archive", `publish = "../x"`, 1, "publish"},
		{"absolute publish", `publish = "/x"`, 1, "publish"},
		{"empty publish", `publish = ""`, 1, "publish"},
		{"publish through ..", `publish = "a/../b"`, 1, "publish"},
		{"publish as .", `publish = "."`, 1, "publish"},
		{"publish with a backslash", `publish = 'a\b'`, 1, "publish"},
		{"publish with a line break", `publish = "a\nb"`, 1, "publish"},
		{"publish on a later line", "spa = true\npublish = \"a//b\"", 2, "publish"},
		{"absolute not_found", `not_found = "/404.html"`, 1, "not_found"},
		{"not_found through ..", `not_found = "../404.html"`, 1, "not_found"},
		{"not_found with a dollar", `not_found = "$uri.html"`, 1, "not_found"},
		{"not_found as a folder", `not_found = "errors/"`, 1, "not_found"},
		{"empty exclude pattern", "exclude = [\n\"*.map\",\n\"\"]", 3, "exclude"},
		{"exclude with ** inside a name", `exclude = ["a**"]`, 1, "**"},
		{"exclude with a question mark", `exclude = ["a?.js"]`, 1, "only * and **"},
		{"exclude with a backslash", `exclude = ['a\b']`, 1, "only * and **"},
		{"exclude ending with /", `exclude = ["drafts/"]`, 1, "drafts/**"},
		{"exclude with ..", `exclude = ["../x"]`, 1, ".."},
		{"exclude with an empty part", `exclude = ["a//b"]`, 1, "empty"},

		{"501 redirects", repeat(501, func(i int) string { return redirect(fmt.Sprintf("/r%d", i), "/t") }), 1 + 500*3, "500"},
		{"101 header rules", repeat(101, func(int) string { return "[[headers]]\nfor = \"/\"\nvalues = { X-A = \"1\" }\n" }), 1 + 100*3, "100"},
		{"21 headers in one rule", "[[headers]]\nfor = \"/\"\n[headers.values]\n" + repeat(21, func(i int) string { return fmt.Sprintf("X-%d = \"1\"\n", i) }), 4 + 20, "20"},
		// Each rule adds one new name and repeats a shared one in another
		// case, which counts once: the 51st name is the first of rule 49.
		{"51 header names", repeat(51, func(i int) string {
			shared := "X-Shared"
			if i%2 == 1 {
				shared = "x-shared"
			}
			return fmt.Sprintf("[[headers]]\nfor = \"/\"\nvalues = { X-%d = \"1\", %s = \"2\" }\n", i, shared)
		}), 3 + 49*3, "50"},
		{"101 exclude patterns", "exclude = [\n" + repeat(101, func(i int) string { return fmt.Sprintf("\"p%d\",\n", i) }) + "]", 2 + 100, "100"},
		{"file over 64 KiB", "# " + strings.Repeat("x", 64<<10-2) + "\n", 1, "64 KiB"},
		{"invalid UTF-8", "spa = true # \xff", 1, "UTF-8"},
		{"invalid UTF-8 on a later line", "spa = true\n# \xc3\x28", 2, "UTF-8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := siteconfig.Parse([]byte(tt.raw))
			require.Error(t, err)
			assert.Nil(t, c)
			var e *siteconfig.Error
			require.True(t, errors.As(err, &e), "every failure is *siteconfig.Error, got %T", err)
			assert.Equal(t, tt.line, e.Line, e.Message)
			assert.Contains(t, e.Message, tt.inMsg)
			assert.NotContains(t, e.Message, "\n", "a message is one line")
			assert.NotContains(t, e.Message, "toml:", "a message does not carry the library's prefix")
			assert.Contains(t, err.Error(), e.Message)
		})
	}
}

func TestErrorText(t *testing.T) {
	assert.Equal(t, "line 3: spa must be true or false.", (&siteconfig.Error{Line: 3, Message: "spa must be true or false."}).Error())
	assert.Equal(t, "oops.", (&siteconfig.Error{Message: "oops."}).Error())
}

// FuzzParse checks that no input makes the parser panic, that an accepted file
// parses to the same value again, and that what it accepts keeps the promises
// the nginx renderer relies on.
func FuzzParse(f *testing.F) {
	f.Add([]byte(specExample))
	f.Add([]byte("redirects = [ { from = \"/a/*\", to = \"https://e.com/:splat\", status = 302 } ]\n"))
	f.Add([]byte("[[headers]]\nfor = \"/x\"\n[headers.values]\nX-A = \"1\"\n"))
	f.Add([]byte("exclude = [\"/a/**/b*.js\", \"c\"]\nnot_found = \"e/404.html\"\n"))
	f.Add([]byte("[[redirects]]\nfrom = \"/é\"\nto = \"/ü $ \\\"x\"\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c, err := siteconfig.Parse(raw)
		if err != nil {
			var e *siteconfig.Error
			require.True(t, errors.As(err, &e), "every failure is *siteconfig.Error, got %T", err)
			return
		}
		again, err := siteconfig.Parse(raw)
		require.NoError(t, err)
		require.Equal(t, c, again)

		for _, r := range c.Redirects {
			require.True(t, strings.HasPrefix(r.From, "/"))
			require.NotEmpty(t, r.To)
			for _, ch := range r.To {
				require.True(t, ch > ' ' && ch < 0x7f && !strings.ContainsRune(`"\${}<>^|`+"`", ch), "to carries %q", ch)
			}
			require.Contains(t, []int{301, 302, 307, 308}, r.Status)
			require.Positive(t, r.Line)
		}
		for _, h := range c.Headers {
			require.True(t, strings.HasPrefix(h.For, "/"))
			require.NotEmpty(t, h.Values)
			for _, v := range h.Values {
				for _, ch := range v.Name {
					require.True(t, ch == '-' || ch >= '0' && ch <= '9' || ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z', "name carries %q", ch)
				}
				for _, ch := range v.Value {
					require.True(t, ch >= ' ' && ch < 0x7f, "value carries %q", ch)
				}
			}
			require.Positive(t, h.Line)
		}
	})
}
