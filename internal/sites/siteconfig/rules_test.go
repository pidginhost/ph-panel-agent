package siteconfig_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// The panel's rules for a domain go through the same checks as a
// pidgin.toml, so both refuse the same input.
func TestCheckRedirect(t *testing.T) {
	r, msg := siteconfig.CheckRedirect("/docs/*", "/manual/:splat", 308)
	assert.Empty(t, msg)
	assert.Equal(t, siteconfig.Redirect{From: "/docs/*", To: "/manual/:splat", Status: 308}, r)

	r, msg = siteconfig.CheckRedirect("/café", "https://example.com/é", 0)
	assert.Empty(t, msg)
	assert.Equal(t, "https://example.com/%C3%A9", r.To)
	assert.Equal(t, 301, r.Status, "zero means 301")

	refused := []struct{ from, to string }{
		{"old", "/new"},
		{"/a*", "/new"},
		{"/a/%20", "/new"},
		{"/a", "/b/:splat"},
		{"/a/*", "/a/b"},
		{"/a", "/a"},
		{"/a", "//evil.example"},
		{"/a", "javascript:alert(1)"},
		{"/a", "https://user@example.com/"},
		{"/a", "/b\nc"},
	}
	for _, tt := range refused {
		_, msg := siteconfig.CheckRedirect(tt.from, tt.to, 301)
		assert.NotEmpty(t, msg, "%s -> %s", tt.from, tt.to)
	}
	_, msg = siteconfig.CheckRedirect("/a", "/b", 303)
	assert.NotEmpty(t, msg)
}

func TestCheckHeaderRule(t *testing.T) {
	h, msg := siteconfig.CheckHeaderRule("/*", []siteconfig.Header{{Name: "X-Frame-Options", Value: "DENY"}, {Name: "Cache-Control", Value: "no-store"}})
	assert.Empty(t, msg)
	assert.Equal(t, siteconfig.HeaderRule{For: "/*", Values: []siteconfig.Header{{Name: "Cache-Control", Value: "no-store"}, {Name: "X-Frame-Options", Value: "DENY"}}}, h)

	refused := [][]siteconfig.Header{
		nil,
		{{Name: "Set-Cookie", Value: "a=b"}},
		{{Name: "X A", Value: "b"}},
		{{Name: "X-A", Value: "line\nbreak"}},
		{{Name: "X-A", Value: "é"}},
		{{Name: "X-A", Value: strings.Repeat("a", 2001)}},
		{{Name: "X-A", Value: "1"}, {Name: "x-a", Value: "2"}},
	}
	for _, values := range refused {
		_, msg := siteconfig.CheckHeaderRule("/*", values)
		assert.NotEmpty(t, msg, "%v", values)
	}
	_, msg = siteconfig.CheckHeaderRule("no-slash", []siteconfig.Header{{Name: "X-A", Value: "b"}})
	assert.NotEmpty(t, msg)
}

func TestCheckRulePath(t *testing.T) {
	assert.Empty(t, siteconfig.CheckRulePath("path", "/private/*"))
	assert.NotEmpty(t, siteconfig.CheckRulePath("path", "/a/../b"))
	assert.NotEmpty(t, siteconfig.CheckRulePath("path", "/a*b"))
}
