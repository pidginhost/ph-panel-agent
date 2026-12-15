package nginx

import (
	"testing"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// SetTenantIDCheck lets filesystem tests use the group their process can
// assign. Identity regressions keep the production floor.
func SetTenantIDCheck(p *Provisioner, check func(uid, gid int) error) {
	p.checkIDs = check
}

// SetLegacyHTTP2 pins the HTTP/2 form TLS server blocks render, as
// DetectHTTP2Syntax would for an nginx release, until the test ends.
func SetLegacyHTTP2(t testing.TB, legacy bool) {
	t.Helper()
	prev := legacyHTTP2.Load()
	legacyHTTP2.Store(legacy)
	t.Cleanup(func() { legacyHTTP2.Store(prev) })
}

// RenderStaticRules renders a site's rules as the provisioner writes them.
func RenderStaticRules(e siteconfig.Effective) ([]byte, error) { return renderStaticRules(e) }

// SetStaticACMEBase points the removal of static challenge directories at a
// directory the test owns.
func SetStaticACMEBase(p *Provisioner, dir string) { p.staticACMEBase = dir }

// NoteStaticSwitch records a switch of site's live version, holding the
// config lock, as an activation does once its links moved.
func NoteStaticSwitch(p *Provisioner, site string, live *LiveRelease) {
	unlock := LockConfigMutation()
	defer unlock()
	p.noteStaticSwitch(site, live)
}
