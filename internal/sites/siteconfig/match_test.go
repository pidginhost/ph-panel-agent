package siteconfig_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

func TestExcludes(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"*.map", "a.map", true},
		{"*.map", "a/b.map", true},
		{"*.map", "a/b.map.js", false},
		{"*.map", "map", false},
		{"*.map", "a/b/c/d.map", true},
		{"*.map", "x.map/y.js", true},
		{"node_modules", "node_modules", true},
		{"node_modules", "node_modules/x/y.js", true},
		{"node_modules", "a/node_modules/b.js", true},
		{"node_modules", "a/node_modules_old/b.js", false},
		{"/node_modules", "a/node_modules/b.js", false},
		{"/node_modules", "node_modules/b.js", false},
		{"drafts/*", "drafts/a", true},
		{"drafts/*", "drafts/a/b", false},
		{"drafts/*", "x/drafts/a", false},
		{"drafts/**", "drafts/a", true},
		{"drafts/**", "drafts/a/b", true},
		{"drafts/**", "drafts", false},
		{"drafts/**", "draftsx/a", false},
		{"/a.map", "a.map", true},
		{"/a.map", "b/a.map", false},
		{"a.map", "b/a.map", true},
		{"**/b/*.js", "b/x.js", true},
		{"**/b/*.js", "a/c/b/x.js", true},
		{"**/b/*.js", "a/b/c/x.js", false},
		{"a/**/z", "a/z", true},
		{"a/**/z", "a/b/c/z", true},
		{"a/**/z", "a/b/c/y", false},
		{"*", "anything/at/all", true},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXbY", false},
		{"Readme.md", "readme.md", false},
		{"é*.txt", "dir/été.txt", true},
	}
	for _, tt := range tests {
		c := &siteconfig.Config{Exclude: []string{"other", tt.pattern}}
		assert.Equal(t, tt.want, c.Excludes(tt.path), "%q against %q", tt.pattern, tt.path)
	}

	assert.False(t, (&siteconfig.Config{}).Excludes("a.map"), "no patterns, nothing left out")
	var none *siteconfig.Config
	assert.False(t, none.Excludes("a.map"), "no settings file, nothing left out")
}
