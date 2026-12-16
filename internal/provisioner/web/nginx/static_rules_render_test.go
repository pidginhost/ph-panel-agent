package nginx

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

const staticRulesHeader = "# Managed by phpanel-agent from the site's pidgin.toml. Included in its server {} block.\n"

// parsedRules parses a pidgin.toml and resolves it as the panel's automatic
// mode would for a version with several HTML files.
func parsedRules(t testing.TB, toml string) siteconfig.Effective {
	t.Helper()
	c, err := siteconfig.Parse([]byte(toml))
	require.NoError(t, err)
	return siteconfig.Resolve(c, siteconfig.ModeAuto, 2)
}

func TestRenderStaticRulesGolden(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules siteconfig.Effective
		want  string
	}{
		{
			name:  "nothing set",
			rules: parsedRules(t, ""),
			want: staticRulesHeader + `set $ph_cc_file "";
if ($ph_uri ~ "^/\.well-known/acme-challenge/") {
    break;
}
location @ph_fallback {
    return 404;
}
`,
		},
		{
			name:  "client-side routing",
			rules: parsedRules(t, "spa = true\n"),
			want: staticRulesHeader + `set $ph_cc_file "";
if ($ph_uri ~ "^/\.well-known/acme-challenge/") {
    break;
}
location @ph_fallback {
    try_files /index.html =404;
}
`,
		},
		{
			name: "the spec's example",
			rules: parsedRules(t, `publish = "dist"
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
`),
			want: staticRulesHeader + `set $ph_h1 "";
set $ph_cc_file "";
if ($ph_uri ~ "^/\.well-known/acme-challenge/") {
    break;
}
if ($ph_uri ~ "^(?:/|\z)") {
    set $ph_h1 "DENY";
}
if ($request_uri ~ "^/blog(?:[/\x5c]+(?<ph_s>[^?]*))?(?:\?|$)") {
    return 301 "/articles/${ph_s}$is_args$args";
}
add_header X-Frame-Options $ph_h1 always;
error_page 404 "/404.html";
location @ph_fallback {
    try_files /index.html =404;
}
`,
		},
		{
			name: "two rules for the same header",
			rules: parsedRules(t, `[[headers]]
for = "/*"
values = { X-Robots-Tag = "all", Cache-Control = "max-age=60" }

[[headers]]
for = "/private/*"
values = { x-robots-tag = "noindex", Referrer-Policy = "no-referrer" }

[[headers]]
for = "/private/raw"
values = { Cache-Control = "no-store" }
`),
			want: staticRulesHeader + `set $ph_h1 "";
set $ph_h2 "";
set $ph_cc_file "";
if ($ph_uri ~ "^/\.well-known/acme-challenge/") {
    break;
}
if ($ph_uri ~ "^(?:/|\z)") {
    set $ph_cc_file "max-age=60";
    set $ph_h1 "all";
}
if ($ph_uri ~ "^/private(?:/|\z)") {
    set $ph_h2 "no-referrer";
    set $ph_h1 "noindex";
}
if ($ph_uri ~ "^/private/raw\z") {
    set $ph_cc_file "no-store";
}
add_header X-Robots-Tag $ph_h1 always;
add_header Referrer-Policy $ph_h2 always;
location @ph_fallback {
    return 404;
}
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := renderStaticRules(tc.rules)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(got))
		})
	}
}

func TestRenderStaticRulesHeaderValues(t *testing.T) {
	got, err := renderStaticRules(parsedRules(t, `[[headers]]
for = "/*"
values = { X-Test = 'DE"N\Y $uri ${ph_h1} {x;}' }
`))
	require.NoError(t, err)
	assert.Contains(t, string(got), "    set $ph_h1 \"DE\\\"N\\\\Y ${ph_dollar}uri ${ph_dollar}{ph_h1} {x;}\";\n",
		"a value is one quoted string with \" and \\ escaped and every $ written as ${ph_dollar}")
}

func TestRenderStaticRulesRedirects(t *testing.T) {
	for _, tc := range []struct {
		name, from, to, status string
		pattern, ret           string
	}{
		{
			name: "exact path keeps the query", from: "/old", to: "/new",
			pattern: `"^/old(?:\?|$)"`, ret: `301 "/new$is_args$args"`,
		},
		{
			name: "target with a query drops the request's", from: "/q/*", to: "/search?x=1", status: "302",
			pattern: `"^/q(?:[/\x5c]+(?<ph_s>[^?]*))?(?:\?|$)"`, ret: `302 "/search?x=1"`,
		},
		{
			name: "query goes before the fragment", from: "/f", to: "/page#top", status: "307",
			pattern: `"^/f(?:\?|$)"`, ret: `307 "/page$is_args$args#top"`,
		},
		{
			name: "a ? in the fragment is not a query", from: "/f", to: "/page#a?b",
			pattern: `"^/f(?:\?|$)"`, ret: `301 "/page$is_args$args#a?b"`,
		},
		{
			name: "splat in an absolute target", from: "/a/*", to: "https://example.com/x/:splat", status: "308",
			pattern: `"^/a(?:[/\x5c]+(?<ph_s>[^?]*))?(?:\?|$)"`, ret: `308 "https://example.com/x/${ph_s}$is_args$args"`,
		},
		{
			name: "text after the splat", from: "/a/*", to: "/b/:splat.html",
			pattern: `"^/a(?:[/\x5c]+(?<ph_s>[^?]*))?(?:\?|$)"`, ret: `301 "/b/${ph_s}.html$is_args$args"`,
		},
		{
			name: "the whole site", from: "/*", to: "https://example.com/:splat",
			pattern: `"^(?:[/\x5c]+(?<ph_s>[^?]*))?(?:\?|$)"`, ret: `301 "https://example.com/${ph_s}$is_args$args"`,
		},
		{
			// Each byte a browser encodes, or may send either way, matches
			// raw or encoded, with hex digits in either case.
			name: "non-ASCII and punctuation", from: "/café/it's(1)+$.x", to: "/ü $",
			pattern: `"^/caf(?:\xc3|%[Cc]3)(?:\xa9|%[Aa]9)/it(?:\x27|%27)s(?:\x28|%28)1(?:\x29|%29)(?:\x2b|%2[Bb])(?:\x24|%24)\.x(?:\?|$)"`,
			ret:     `301 "/%C3%BC%20%24$is_args$args"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			toml := fmt.Sprintf("[[redirects]]\nfrom = %q\nto = %q\n", tc.from, tc.to)
			if tc.status != "" {
				toml += "status = " + tc.status + "\n"
			}
			got, err := renderStaticRules(parsedRules(t, toml))
			require.NoError(t, err)
			assert.Contains(t, string(got), "if ($request_uri ~ "+tc.pattern+") {\n    return "+tc.ret+";\n}\n")
		})
	}
}

func TestRenderStaticRulesHeaderPaths(t *testing.T) {
	for _, tc := range []struct{ name, path, pattern string }{
		{"exact", "/admin", `"^/admin\z"`},
		{"folder", "/admin/*", `"^/admin(?:/|\z)"`},
		{"everything", "/*", `"^(?:/|\z)"`},
		{"decoded bytes", "/café/a.b~c-d_e", `"^/caf\xc3\xa9/a\.b~c-d_e\z"`},
		{"punctuation", "/$(x)+'@;=", `"^/\x24\x28x\x29\x2b\x27\x40\x3b\x3d\z"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			toml := fmt.Sprintf("[[headers]]\nfor = %q\nvalues = { X-A = \"1\" }\n", tc.path)
			got, err := renderStaticRules(parsedRules(t, toml))
			require.NoError(t, err)
			assert.Contains(t, string(got), "if ($ph_uri ~ "+tc.pattern+") {\n")
		})
	}
}

func TestRenderStaticRulesNotFoundPage(t *testing.T) {
	got, err := renderStaticRules(parsedRules(t, "not_found = \"errors/négăsit.html\"\n"))
	require.NoError(t, err)
	assert.Contains(t, string(got), "error_page 404 \"/errors/négăsit.html\";\n",
		"error_page takes the decoded path nginx looks up on disk")
}

func TestRenderRefusesTokenOverLimit(t *testing.T) {
	// One nginx token is at most 4,096 bytes; the renderer stops at 4,000,
	// counting the quotes around it.
	header := func(value string) siteconfig.Effective {
		return siteconfig.Effective{Headers: []siteconfig.HeaderRule{
			{For: "/a", Line: 3, Values: []siteconfig.Header{{Name: "X-Ok", Value: "1"}}},
			{For: "/*", Line: 7, Values: []siteconfig.Header{{Name: "X-Quote", Value: value}}},
		}}
	}
	_, err := renderStaticRules(header(strings.Repeat(`"`, 1998) + "ab"))
	require.NoError(t, err, "1,998 quotes and 2 letters make exactly 4,000 bytes")

	for _, tc := range []struct {
		name  string
		rules siteconfig.Effective
		line  int
		text  string
	}{
		{"a 2,000-character value of quotes", header(strings.Repeat(`"`, 2000)), 7, `"X-Quote"`},
		{"one byte over", header(strings.Repeat(`"`, 1999) + "a"), 7, `"X-Quote"`},
		{"dollars", header(strings.Repeat("$", 400)), 7, `"X-Quote"`},
		{
			"punctuation in for",
			siteconfig.Effective{Headers: []siteconfig.HeaderRule{
				{For: "/" + strings.Repeat("(", 1000), Line: 4, Values: []siteconfig.Header{{Name: "X-A", Value: "1"}}},
			}},
			4, "for",
		},
		{
			"punctuation in from",
			siteconfig.Effective{Redirects: []siteconfig.Redirect{
				{From: "/ok", To: "/b", Status: 301, Line: 2},
				{From: "/" + strings.Repeat("'", 400), To: "/b", Status: 301, Line: 9},
			}},
			9, "from",
		},
		{
			"many splats in to",
			siteconfig.Effective{Redirects: []siteconfig.Redirect{
				{From: "/a/*", To: "/" + strings.Repeat(":splat", 600), Status: 301, Line: 5},
			}},
			5, "to",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := renderStaticRules(tc.rules)
			var e *siteconfig.Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, tc.line, e.Line)
			assert.Contains(t, e.Message, tc.text)
			assert.Contains(t, e.Message, "too long")
		})
	}
}

// Messages reach the panel's database, so they quote at most 64 characters
// of a name, like the parser's.
func TestRenderStaticRulesClipsNamesInMessages(t *testing.T) {
	name := "X-" + strings.Repeat("n", 98)
	_, err := renderStaticRules(siteconfig.Effective{Headers: []siteconfig.HeaderRule{
		{For: "/", Line: 2, Values: []siteconfig.Header{{Name: name, Value: strings.Repeat(`"`, 2000)}}},
	}})
	var e *siteconfig.Error
	require.ErrorAs(t, err, &e)
	assert.Contains(t, e.Message, `"`+name[:64]+`..."`)
	assert.NotContains(t, e.Message, name[:65])
}

// The renderer writes some values outside quotes or relies on properties
// the parser checks; it refuses values that break them instead of writing
// configuration a caller did not mean.
func TestRenderStaticRulesRefusesUnsafeValues(t *testing.T) {
	headers := func(name, value string) siteconfig.Effective {
		return siteconfig.Effective{Headers: []siteconfig.HeaderRule{
			{For: "/", Line: 6, Values: []siteconfig.Header{{Name: name, Value: value}}},
		}}
	}
	redirect := func(from, to string, status int) siteconfig.Effective {
		return siteconfig.Effective{Redirects: []siteconfig.Redirect{{From: from, To: to, Status: status, Line: 6}}}
	}
	manyNames := siteconfig.Effective{}
	for i := range 51 {
		manyNames.Headers = append(manyNames.Headers, siteconfig.HeaderRule{
			For: "/", Line: 6 + i, Values: []siteconfig.Header{{Name: fmt.Sprintf("X-%d", i), Value: "1"}},
		})
	}
	for _, tc := range []struct {
		name  string
		rules siteconfig.Effective
		line  int
	}{
		{"header name with a space", headers("X-A always; add_header X-B", "1"), 6},
		{"empty header name", headers("", "1"), 6},
		{"line break in a value", headers("X-A", "a\r\nSet-Cookie: x"), 6},
		{"status outside the list", redirect("/a", "/b", 200), 6},
		{"line break in to", redirect("/a", "/b\nX: y", 301), 6},
		{"splat without a wildcard", redirect("/a", "/:splat", 301), 6},
		{"51 header names", manyNames, 56},
		{"line break in not_found", siteconfig.Effective{NotFound: "a\n.html"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := renderStaticRules(tc.rules)
			var e *siteconfig.Error
			require.ErrorAs(t, err, &e)
			assert.Equal(t, tc.line, e.Line)
		})
	}
}

func TestEnsureSharedHTTPConfigWritesStaticSitesFile(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "sites-enabled")
	change := NewConfigChange()
	changed, err := EnsureSharedHTTPConfig(change, configDir, false)
	require.NoError(t, err)
	assert.True(t, changed)
	data, err := os.ReadFile(filepath.Join(root, "conf.d", "phpanel-static-sites.conf"))
	require.NoError(t, err)
	assert.Equal(t, staticSitesHTTPConfig, string(data))
	// A node-wide uninitialized_variable_warn would fail nginx -t where
	// nginx.conf sets it already, and hide other sites' warnings.
	assert.NotContains(t, string(data), "uninitialized_variable_warn")
	for _, want := range []string{
		"geo $ph_uri {\n    default \"\";\n}",
		`geo $ph_dollar {`,
		`map "$status:$ph_hashed" $ph_cc_auto {`,
		`map $ph_cc_file $ph_cc {`,
	} {
		assert.Contains(t, string(data), want)
	}

	changed, err = EnsureSharedHTTPConfig(change, configDir, false)
	require.NoError(t, err)
	assert.False(t, changed, "unchanged files must not ask for a reload")
}

// unescapedQuotes counts the " that open or close an nginx quoted string.
func unescapedQuotes(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			n++
		}
	}
	return n
}

// staticRulesNginxTest checks rendered rules with nginx -t inside a server
// block like the one of a static site, with the shared http-level file.
func staticRulesNginxTest(t testing.TB, nginxBin string, rules []byte) {
	t.Helper()
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.conf")
	require.NoError(t, os.WriteFile(rulesPath, rules, 0o644))
	conf := fmt.Sprintf(`error_log stderr;
events {}
http {
%s
    server {
        listen 127.0.0.1:8080;
        root %s;
        if ($ph_uri = "") {
            set $ph_uri $uri;
        }
        add_header Cache-Control $ph_cc always;
        include %s;
        location / {
            try_files $uri @ph_fallback;
        }
    }
}
`, staticSitesHTTPConfig, dir, rulesPath)
	confPath := filepath.Join(dir, "nginx.conf")
	require.NoError(t, os.WriteFile(confPath, []byte(conf), 0o644))
	out, err := exec.CommandContext(t.Context(), nginxBin, "-t", "-q", "-e", "stderr", "-p", dir+"/", "-c", confPath).CombinedOutput()
	require.NoError(t, err, "nginx -t refused the rules:\n%s\n%s", out, rules)
}

// tomlString quotes s as a TOML basic string.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < ' ' || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// FuzzRenderStaticRules feeds pidgin.toml files to the parser and renderer:
// the raw file, and rules built from fuzzed paths and values so that most
// inputs get past the parser. Rendering never panics and fails only with the
// line of a rule; with PHPANEL_TEST_NGINX set, nginx -t accepts whatever
// renders.
func FuzzRenderStaticRules(f *testing.F) {
	for _, seed := range []struct {
		raw                   string
		from, to, path, value string
	}{
		{
			raw:  "spa = true\nnot_found = \"404.html\"\n[[redirects]]\nfrom = \"/blog/*\"\nto = \"/articles/:splat\"\n[[headers]]\nfor = \"/*\"\nvalues = { X-Frame-Options = \"DENY\" }\n",
			from: "/old", to: "/new", path: "/*", value: "DENY",
		},
		{
			raw:  "[[headers]]\nfor = \"/$x/*\"\nvalues = { X-A = '\"\\\\ $uri ${a} {;}', Cache-Control = \"no-store\" }\n",
			from: "/é'(;)$=@:!&,+", to: "https://example.com:8443/ü?q=$#frag", path: "/$x/*", value: `"\\ $uri ${a} {;}`,
		},
		{
			raw:  "[[redirects]]\nfrom = \"/*\"\nto = \"/:splat\"\n",
			from: "/a", to: "/:splat#:splat?x", path: "/ünï", value: "",
		},
		{
			raw:  "[[headers]]\nfor = \"/a\"\nvalues = { X-A = '" + strings.Repeat(`"`, 2000) + "' }\n",
			from: "/" + strings.Repeat("ș", 85), to: "/" + strings.Repeat("$", 600), path: "/" + strings.Repeat(")", 511), value: strings.Repeat("$", 400),
		},
	} {
		f.Add([]byte(seed.raw), seed.from, seed.to, seed.path, seed.value, uint8(0))
	}
	nginxBin := os.Getenv("PHPANEL_TEST_NGINX")
	modes := []siteconfig.Mode{siteconfig.ModeAuto, siteconfig.ModeOn, siteconfig.ModeOff}
	render := func(t *testing.T, e siteconfig.Effective) {
		rules, err := renderStaticRules(e)
		if err != nil {
			var se *siteconfig.Error
			require.True(t, errors.As(err, &se), "every failure is *siteconfig.Error, got %T", err)
			require.Positive(t, se.Line)
			return
		}
		require.Zero(t, unescapedQuotes(string(rules))%2, "a value left its quotes:\n%s", rules)
		if nginxBin != "" {
			staticRulesNginxTest(t, nginxBin, rules)
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte, from, to, path, value string, mode uint8) {
		spa := modes[int(mode)%len(modes)]
		if c, err := siteconfig.Parse(raw); err == nil {
			render(t, siteconfig.Resolve(c, spa, int(mode)))
		}
		// Each part is parsed alone, so a refused one leaves the others in.
		var built siteconfig.Effective
		for _, part := range []string{
			fmt.Sprintf("[[redirects]]\nfrom = %s\nto = %s\nstatus = 308\n", tomlString(from), tomlString(to)),
			fmt.Sprintf("[[redirects]]\nfrom = %s\nto = %s\n", tomlString(strings.TrimSuffix(from, "/")+"/*"), tomlString(to)),
			fmt.Sprintf("[[headers]]\nfor = %s\nvalues = { X-A = %s, Cache-Control = %s }\n", tomlString(path), tomlString(value), tomlString(value)),
			fmt.Sprintf("not_found = %s\n", tomlString(strings.TrimPrefix(path, "/"))),
		} {
			c, err := siteconfig.Parse([]byte(part))
			if err != nil {
				continue
			}
			e := siteconfig.Resolve(c, spa, int(mode))
			built.SPA = e.SPA
			built.Redirects = append(built.Redirects, e.Redirects...)
			built.Headers = append(built.Headers, e.Headers...)
			if e.NotFound != "" {
				built.NotFound = e.NotFound
			}
		}
		render(t, built)
	})
}
