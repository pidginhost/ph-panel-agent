package nginx

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// guardedStatic lists the web provisioners whose static vhosts every nginx
// -t and reload on the node must find complete. Guarded by
// configMutationMu.
var guardedStatic = map[*Provisioner]struct{}{}

// GuardStaticRules makes ValidateNode and ReloadNode, which every writer of
// nginx config on the node goes through, first put back each rules file a
// static vhost of p includes and that is missing: one deleted file would
// otherwise fail nginx -t for every account, renewal and host service on
// the node. The agent calls it once for its web provisioner; the returned
// function undoes it, for tests.
func (p *Provisioner) GuardStaticRules() func() {
	unlock := LockConfigMutation()
	guardedStatic[p] = struct{}{}
	unlock()
	return func() {
		unlock := LockConfigMutation()
		delete(guardedStatic, p)
		unlock()
	}
}

// ValidateNode runs nginx -t over the node's config once every guarded
// static vhost's rules file is in place, and none is one a killed agent
// left unchecked. The caller holds LockConfigMutation and has no change
// open; a ConfigChange checks itself.
func ValidateNode(ctx context.Context, plat platform.Platform) error {
	recoverGuardedRules()
	return checkNode(ctx, plat)
}

// checkNode is ValidateNode inside a change: it puts missing rules files
// back but replaces none.
func checkNode(ctx context.Context, plat platform.Platform) error {
	restoreGuardedRules()
	return plat.ValidateServiceConfig(ctx, "nginx")
}

// ReloadNode reloads nginx, once ValidateNode passed, and records that the
// static vhosts on disk are what nginx serves. The caller holds
// LockConfigMutation.
func ReloadNode(ctx context.Context, plat platform.Platform) error {
	recoverGuardedRules()
	restoreGuardedRules()
	if err := plat.ServiceReload(ctx, "nginx"); err != nil {
		return err
	}
	for p := range guardedStatic {
		p.NginxReloaded()
	}
	return nil
}

func recoverGuardedRules() {
	for p := range guardedStatic {
		p.recoverStaticRules()
	}
}

func restoreGuardedRules() {
	for p := range guardedStatic {
		p.restoreIncludedRules()
	}
}

// restoreIncludedRules writes back, outside any change, each missing rules
// file that a static vhost on disk includes: the rules this process last
// wrote, else the rules without a file with a warning, and the owner's next
// pass reads the live version again. The vhosts on disk are read once per
// process; afterwards every write keeps the record of them, and a check is
// one stat per static site.
func (p *Provisioner) restoreIncludedRules() {
	if err := p.scanStaticVHosts(); err != nil {
		slog.Warn("static site rules: reading the vhosts on disk failed", "error", err)
	}
	// A vhost read from disk names no account: one this process wrote for
	// the site does, and wins.
	owners := map[string]string{}
	for _, d := range p.static.domains {
		if owner, seen := owners[d.site]; d.static && (!seen || owner == "") {
			owners[d.site] = d.tenant
		}
	}
	sites := make([]string, 0, len(owners))
	for site := range owners {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	for _, site := range sites {
		present, err := regularFile(p.staticRulesPath(site))
		if err == nil && present {
			continue
		}
		if err := p.restoreSiteRules(site, owners[site]); err != nil {
			slog.Warn("static site rules: putting back a missing file failed", "site", site, "error", err)
			continue
		}
		slog.Warn("static site rules file was missing; put back", "site", site)
	}
}

func (p *Provisioner) restoreSiteRules(site, owner string) error {
	st := p.static.sites[site]
	if st == nil || st.owner != owner {
		st = &staticSite{owner: owner, mode: siteconfig.ModeAuto}
		p.static.sites[site] = st
	}
	// Outside any change: whatever a pass later reverts, a vhost on disk
	// includes this file. The rules in memory can be on trial in the pass
	// that runs this check, so the copy of the accepted ones stays.
	if st.inForce.content != nil {
		return p.installStaticRules(site, staticRulesFile(st.owner, st.inForce.content))
	}
	rules, err := fallbackRules(st.mode, 0)
	if err != nil {
		return err
	}
	st.inForce, st.read = rules, false
	st.warning = staticReadWarning + staticServedWithout
	return p.putAcceptedRules(site, staticRulesFile(st.owner, rules.content))
}

// scanStaticVHosts records, once per process, the static vhosts an earlier
// process left on disk; ones this process already knows keep their record.
func (p *Provisioner) scanStaticVHosts() error {
	if p.static.scanned {
		return nil
	}
	entries, err := os.ReadDir(p.configDir)
	if err != nil {
		return fmt.Errorf("read %s: %w", p.configDir, err)
	}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".conf")
		if !ok || !entry.Type().IsRegular() || p.static.domains[name] != nil || !validDomainName(name) {
			continue
		}
		site, err := p.includedStaticSite(name)
		if err != nil {
			return err
		}
		if site != "" {
			p.static.domains[name] = &staticVHost{site: site, static: true}
		}
	}
	p.static.scanned = true
	return nil
}
