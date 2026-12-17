package siteconfig_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

func TestResolve(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name      string
		spa       *bool
		panel     siteconfig.Mode
		htmlFiles int
		want      bool
		source    siteconfig.Source
	}{
		{"file on over panel off", &on, siteconfig.ModeOff, 3, true, siteconfig.SourceFile},
		{"file off over panel on", &off, siteconfig.ModeOn, 1, false, siteconfig.SourceFile},
		{"file on over panel auto", &on, siteconfig.ModeAuto, 2, true, siteconfig.SourceFile},
		{"panel on", nil, siteconfig.ModeOn, 0, true, siteconfig.SourcePanel},
		{"panel off", nil, siteconfig.ModeOff, 1, false, siteconfig.SourcePanel},
		{"auto with one HTML file", nil, siteconfig.ModeAuto, 1, true, siteconfig.SourceAuto},
		{"auto with no HTML file", nil, siteconfig.ModeAuto, 0, false, siteconfig.SourceAuto},
		{"auto with two HTML files", nil, siteconfig.ModeAuto, 2, false, siteconfig.SourceAuto},
		{"empty mode is auto", nil, "", 1, true, siteconfig.SourceAuto},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &siteconfig.Config{SPA: tt.spa}
			e := siteconfig.Resolve(c, tt.panel, tt.htmlFiles)
			assert.Equal(t, tt.want, e.SPA)
			assert.Equal(t, tt.source, e.SPASource)
		})
	}
}

func TestResolveCarriesTheFileRules(t *testing.T) {
	c := &siteconfig.Config{
		NotFound:  "404.html",
		Redirects: []siteconfig.Redirect{{From: "/a", To: "/b", Status: 301, Line: 1}},
		Headers:   []siteconfig.HeaderRule{{For: "/*", Values: []siteconfig.Header{{Name: "X-A", Value: "1"}}, Line: 4}},
	}
	e := siteconfig.Resolve(c, siteconfig.ModeOff, 0)
	assert.Equal(t, siteconfig.Effective{
		SPA:       false,
		SPASource: siteconfig.SourcePanel,
		NotFound:  "404.html",
		Redirects: c.Redirects,
		Headers:   c.Headers,
	}, e)
}

func TestResolveWithoutAFile(t *testing.T) {
	assert.Equal(t, siteconfig.Effective{SPA: true, SPASource: siteconfig.SourceAuto}, siteconfig.Resolve(nil, siteconfig.ModeAuto, 1))
	assert.Equal(t, siteconfig.Effective{SPA: true, SPASource: siteconfig.SourcePanel}, siteconfig.Resolve(nil, siteconfig.ModeOn, 0))
}
