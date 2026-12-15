package nginx

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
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
// static vhost's rules file is in place. The caller holds
// LockConfigMutation.
func ValidateNode(ctx context.Context, plat platform.Platform) error {
	restoreStaticRules()
	return plat.ValidateServiceConfig(ctx, "nginx")
}

// ReloadNode reloads nginx, once ValidateNode passed, and records that the
// static vhosts on disk are what nginx serves. The caller holds
// LockConfigMutation.
func ReloadNode(ctx context.Context, plat platform.Platform) error {
	restoreStaticRules()
	if err := plat.ServiceReload(ctx, "nginx"); err != nil {
		return err
	}
	for p := range guardedStatic {
		p.NginxReloaded()
	}
	return nil
}

func restoreStaticRules() {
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
	if !p.static.scanned {
		if err := p.scanStaticVHosts(); err != nil {
			slog.Warn("static site rules: reading the vhosts on disk failed", "error", err)
		} else {
			p.static.scanned = true
		}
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
		path := p.staticRulesPath(site)
		present, err := regularFile(path)
		if err == nil && present {
			continue
		}
		if err := p.restoreSiteRules(site, owners[site], path); err != nil {
			slog.Warn("static site rules: putting back a missing file failed", "site", site, "error", err)
			continue
		}
		slog.Warn("static site rules file was missing; put back", "site", site)
	}
}

func (p *Provisioner) restoreSiteRules(site, owner, path string) error {
	st := p.static.sites[site]
	if st == nil || st.owner != owner {
		st = &staticSite{owner: owner, mode: siteconfig.ModeAuto}
		p.static.sites[site] = st
	}
	rules := st.inForce
	if rules.content == nil {
		var err error
		if rules, err = fallbackRules(st.mode, 0); err != nil {
			return err
		}
		st.inForce, st.read = rules, false
		st.warning = staticReadWarning + staticServedWithout
	}
	if err := os.MkdirAll(p.staticDir, 0o755); err != nil { // #nosec G301 -- nginx's master reads the rules files; they hold no secret
		return fmt.Errorf("create static rules dir: %w", err)
	}
	// Outside any change: whatever a pass later reverts, a vhost on disk
	// includes this file.
	if _, err := provisioner.WriteFileIfChanged(path, staticRulesFile(st.owner, rules.content), 0o644); err != nil {
		return fmt.Errorf("write static rules %s: %w", path, err)
	}
	return nil
}

// scanStaticVHosts records the static vhosts an earlier process left on
// disk; ones this process already knows keep their record.
func (p *Provisioner) scanStaticVHosts() error {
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
	return nil
}
