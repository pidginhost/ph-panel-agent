package nginx

import (
	"io/fs"
	"sort"
	"testing"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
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

// StaticBroadHash is the pattern of the names looked up in previous.
const StaticBroadHash = staticBroadHash

// SetStaticACMEBase points the removal of static challenge directories at a
// directory the test owns.
func SetStaticACMEBase(p *Provisioner, dir string) { p.staticACMEBase = dir }

// NoteStaticSwitch records a switch of tenant's site's live version,
// holding the config lock, as an activation does once its links moved.
func NoteStaticSwitch(p *Provisioner, tenant, site string, live *LiveRelease) {
	unlock := LockConfigMutation()
	defer unlock()
	p.noteStaticSwitch(tenant, site, live)
}

// SetStaticClock sets the clock the retries of unusable live versions and
// the time limit of a pass's reads follow.
func SetStaticClock(p *Provisioner, now func() time.Time) {
	unlock := LockConfigMutation()
	defer unlock()
	p.static.now = now
}

// SetStaticReadLimits sets how long one read of a live version, and all the
// reads of a pass, may take.
func SetStaticReadLimits(p *Provisioner, perRead, perPass time.Duration) {
	unlock := LockConfigMutation()
	defer unlock()
	p.static.readTimeout, p.static.passBudget = perRead, perPass
}

// StaticSiteRecords lists the sites the provisioner keeps a record of.
func StaticSiteRecords(p *Provisioner) []string {
	unlock := LockConfigMutation()
	defer unlock()
	sites := make([]string, 0, len(p.static.sites))
	for site := range p.static.sites {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	return sites
}

// WrapStaticWrites runs before ahead of each write of a rules file or its
// copy, and fails the write with its error.
func WrapStaticWrites(p *Provisioner, before func(path string) error) {
	unlock := LockConfigMutation()
	defer unlock()
	p.static.writeFile = func(path string, content []byte, mode fs.FileMode) (bool, error) {
		if err := before(path); err != nil {
			return false, err
		}
		return provisioner.WriteFileIfChanged(path, content, mode)
	}
}
