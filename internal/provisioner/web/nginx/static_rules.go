package nginx

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// LiveRelease is what a static site's live version says about its rules.
type LiveRelease struct {
	ID string
	// Config is the version's pidgin.toml, nil when it has none.
	Config *siteconfig.Config
	// ConfigErr is set when the kept pidgin.toml no longer passes the
	// checks: the customer can edit it over SFTP. It may quote the file.
	ConfigErr error
	// HTMLFiles counts the version's HTML files, up to 2.
	HTMLFiles int
}

// StaticReleases reads the live version of a static site.
type StaticReleases interface {
	// Live reads the live version as the tenant. When current is missing and wanted exists, it links it first.
	// It returns nil and no error when no version is live.
	Live(ctx context.Context, t *provisioner.TenantInfo, site, wanted string) (*LiveRelease, error)
}

// StaticStatus is what the node knows about one static domain.
type StaticStatus struct {
	// Configured is set while the domain's vhost on disk includes its
	// site's rules. Loaded is set once a reload put that vhost into the
	// running nginx, and cleared as soon as the vhost on disk stops being
	// static, before any reload.
	Configured, Loaded bool
	// Effective is what the rules file in force was written from; zero
	// when it was written by an earlier agent process and could not be
	// written again.
	Effective siteconfig.Effective
	// Warning says why the live version's rules are not in force. It may
	// quote the customer's file.
	Warning string
}

// staticState is the web provisioner's memory of static sites. The maps are
// guarded by configMutationMu; tickets is taken without it.
type staticState struct {
	releases StaticReleases
	// tickets orders what is known about a live version: a read takes one
	// before it starts, a switch after its links moved, and the higher
	// ticket wins.
	tickets atomic.Uint64
	sites   map[string]*staticSite
	domains map[string]*staticVHost
	// reloaded is set once nginx reloaded in this process: a vhost an
	// earlier process left on disk is in the running nginx from then on.
	reloaded bool
}

type staticSite struct {
	// mode is the panel's client-side routing choice at the last pass.
	mode   siteconfig.Mode
	ticket uint64
	// read is set when live holds a successful read or a switch; a failed
	// read clears it, so the next pass reads again.
	read bool
	// wanted is the release the panel named when live was learnt. A pass
	// that names another reads again.
	wanted  string
	live    *LiveRelease
	inForce staticRules
	warning string
}

// staticRules describes the rules file on disk as this process wrote it.
type staticRules struct {
	// content is nil when this process has not written the file.
	content   []byte
	effective siteconfig.Effective
	// fallback is set for the rules without a file, written because the
	// live version's could not be used.
	fallback bool
}

type staticVHost struct {
	tenant string
	// site is the site whose rules the vhost includes, or included before
	// it stopped being static: that file may still have to go.
	site   string
	static bool
	loaded bool
}

// WithStaticReleases sets the reader of live versions. Without one, every
// static site is provisioned as if its live version could not be read.
func (p *Provisioner) WithStaticReleases(r StaticReleases) *Provisioner {
	p.static.releases = r
	return p
}

// WithStaticDir overrides the directory of the rules files (default
// DefaultStaticDir). Tests point this at a temp dir.
func (p *Provisioner) WithStaticDir(dir string) *Provisioner {
	if strings.TrimSpace(dir) != "" {
		p.staticDir = dir
	}
	return p
}

// StaticDir is the directory of the rules files the provisioner's static
// vhosts include. The SSL provisioner renders TLS vhosts with it.
func (p *Provisioner) StaticDir() string { return p.staticDir }

// StaticStatus reports what the node knows about domain as a static site.
func (p *Provisioner) StaticStatus(domain string) StaticStatus {
	unlock := LockConfigMutation()
	defer unlock()
	d := p.static.domains[domain]
	if d == nil || !d.static {
		return StaticStatus{}
	}
	status := StaticStatus{Configured: true, Loaded: d.loaded}
	if site := p.static.sites[d.site]; site != nil {
		status.Effective, status.Warning = site.inForce.effective, site.warning
	}
	return status
}

// NginxReloaded records that nginx reloaded the configuration on disk. The
// SSL provisioner calls it after its own reloads. The caller holds
// LockConfigMutation.
func (p *Provisioner) NginxReloaded() {
	p.static.reloaded = true
	for _, d := range p.static.domains {
		d.loaded = d.static
	}
}

// PrepareTLSVHost keeps a static domain's rules file in place before the
// SSL provisioner writes its TLS vhost in change, and records whether that
// vhost includes it. A missing file comes back as this process last wrote
// it, or as the rules without a file; then the next web pass reads the live
// version again. The caller holds LockConfigMutation and has rendered the
// vhost, which checked the domain's names.
func (p *Provisioner) PrepareTLSVHost(change *ConfigChange, tenant *provisioner.TenantInfo, domain provisioner.DomainInfo) error {
	if domain.StaticSite == nil {
		p.noteStaticVHost(change, tenant.Username, domain.Name, "", false, false)
		return nil
	}
	site := domain.StaticSite.Site
	path := p.staticRulesPath(site)
	present, err := regularFile(path)
	if err != nil {
		return err
	}
	if !present {
		st := p.staticSiteState(site)
		rules := st.inForce
		if rules.content == nil || rules.fallback {
			rules, err = fallbackRules(siteconfig.Mode(domain.StaticSite.SPAMode), 0)
			if err != nil {
				return fmt.Errorf("static site %s: %w", site, err)
			}
			st.read = false
			st.warning = staticReadWarning + staticServedWithout
		}
		if _, err := p.writeStaticRulesFile(change, st, path, rules); err != nil {
			return err
		}
	}
	// The vhost may change, but not its kind: the web pass wrote it static.
	p.noteStaticVHost(change, tenant.Username, domain.Name, site, true, false)
	return nil
}

// noteStaticSwitch records, under the config lock, the version a switch
// made live, once its links moved. It outranks every read that began
// before, so a pass whose worker saw the old version does not bring back
// its rules; a read that begins later outranks it.
func (p *Provisioner) noteStaticSwitch(site string, live *LiveRelease) {
	st := p.staticSiteState(site)
	st.ticket = p.static.tickets.Add(1)
	st.read, st.live = true, live
	if live != nil {
		st.wanted = live.ID
	}
}

const (
	staticReadWarning   = "The live version could not be read"
	staticKeptRules     = "; the rules in force stay."
	staticServedWithout = "; the site is served without its rules."
)

// staticWant is one static site of a tenant as the panel wants it.
type staticWant struct {
	site, wanted string
	mode         siteconfig.Mode
}

// staticWants lists the tenant's static sites in the order of their first
// domain. The mode and release come from the domain the site is named
// after, or else from its first domain: parked domains share them.
func staticWants(tenant *provisioner.TenantInfo) []staticWant {
	var wants []staticWant
	index := map[string]int{}
	for _, domain := range tenant.Domains {
		s := domain.StaticSite
		if s == nil {
			continue
		}
		want := staticWant{site: s.Site, wanted: s.ReleaseID, mode: siteconfig.Mode(s.SPAMode)}
		if i, ok := index[s.Site]; !ok {
			index[s.Site] = len(wants)
			wants = append(wants, want)
		} else if domain.Name == s.Site {
			wants[i] = want
		}
	}
	return wants
}

type staticRead struct {
	ticket uint64
	live   *LiveRelease
	err    error
}

var errNoStaticReleases = errors.New("no reader of live versions")

// readStaticReleases reads the live version of each static site of tenant
// that this pass must learn about: one not read since the agent started,
// one whose last read failed, one the panel names another release for, and
// one whose rules file is missing. It takes the config lock only to choose;
// the reads run as the tenant without it. A failure is the read's result,
// for the pass to report: one site never stops the pass.
func (p *Provisioner) readStaticReleases(ctx context.Context, tenant *provisioner.TenantInfo) map[string]staticRead {
	if tenant == nil {
		return nil
	}
	var wants []staticWant
	for _, want := range staticWants(tenant) {
		// The site names a path in the home: only after the checks the
		// preflight repeats under the lock.
		if staticInputsValid(tenant, want.site) {
			wants = append(wants, want)
		}
	}
	if len(wants) == 0 {
		return nil
	}
	unlock := LockConfigMutation()
	var need []staticWant
	for _, want := range wants {
		if p.needsStaticRead(want) {
			need = append(need, want)
		}
	}
	unlock()

	reads := make(map[string]staticRead, len(need))
	for _, want := range need {
		read := staticRead{ticket: p.static.tickets.Add(1), err: errNoStaticReleases}
		if p.static.releases != nil {
			read.live, read.err = p.static.releases.Live(ctx, tenant, want.site, want.wanted)
		}
		reads[want.site] = read
	}
	return reads
}

// staticInputsValid reports whether every static domain of site passes the
// renderer's checks of names and document roots.
func staticInputsValid(tenant *provisioner.TenantInfo, site string) bool {
	for _, domain := range tenant.Domains {
		if domain.StaticSite != nil && domain.StaticSite.Site == site && ValidateVHostInputs(tenant, domain) != nil {
			return false
		}
	}
	return true
}

// needsStaticRead reports whether a pass must read site's live version. A
// site with a warning is read on every pass, so a pidgin.toml the customer
// fixed over SFTP takes effect at the next one.
func (p *Provisioner) needsStaticRead(want staticWant) bool {
	st := p.static.sites[want.site]
	if st == nil || !st.read || st.wanted != want.wanted || st.warning != "" {
		return true
	}
	present, err := regularFile(p.staticRulesPath(want.site))
	return err != nil || !present
}

// writeStaticRules writes, in change, the rules file of every static site
// of tenant, before any vhost that includes it is written. reads are this
// pass's reads; one older than what a switch recorded is dropped. A site
// whose live version cannot be used keeps the rules on disk, or gets the
// rules without a file when there are none, and a warning.
func (p *Provisioner) writeStaticRules(change *ConfigChange, tenant *provisioner.TenantInfo, reads map[string]staticRead, result *provisioner.Result) error {
	for _, want := range staticWants(tenant) {
		st := p.staticSiteState(want.site)
		st.mode = want.mode
		if read, ok := reads[want.site]; ok && read.ticket > st.ticket {
			if read.err != nil {
				st.read = false
				slog.Warn("static site live version unreadable; its rules stay as they are",
					"tenant", tenant.Username, "site", want.site, "error", read.err)
			} else {
				st.ticket, st.read, st.wanted, st.live = read.ticket, true, want.wanted, read.live
			}
		}
		changed, err := p.writeSiteRules(change, tenant.Username, want.site, st)
		if err != nil {
			return err
		}
		p.markReloadPending(changed)
		if changed {
			result.Changed++
			result.Messages = append(result.Messages, "static site rules reconciled: "+want.site)
		}
	}
	return nil
}

func (p *Provisioner) writeSiteRules(change *ConfigChange, tenant, site string, st *staticSite) (bool, error) {
	path := p.staticRulesPath(site)
	var problem string
	htmlFiles := 0
	switch {
	case !st.read:
		problem = staticReadWarning
	case st.live == nil:
		rules, err := fallbackRules(st.mode, 0)
		if err != nil {
			return false, fmt.Errorf("static site %s: %w", site, err)
		}
		rules.fallback = false
		st.warning = ""
		return p.writeStaticRulesFile(change, st, path, rules)
	case st.live.ConfigErr != nil:
		problem, htmlFiles = staticConfigWarning(st.live.ConfigErr), st.live.HTMLFiles
		slog.Warn("static site settings invalid; its rules stay as they are",
			"tenant", tenant, "site", site, "release", st.live.ID, "error", st.live.ConfigErr)
	default:
		effective := siteconfig.Resolve(st.live.Config, st.mode, st.live.HTMLFiles)
		content, err := renderStaticRules(effective)
		if err == nil {
			st.warning = ""
			return p.writeStaticRulesFile(change, st, path, staticRules{content: content, effective: effective})
		}
		problem, htmlFiles = staticConfigWarning(err), st.live.HTMLFiles
		slog.Warn("static site settings refused; its rules stay as they are",
			"tenant", tenant, "site", site, "release", st.live.ID, "error", err)
	}

	// The rules in force stay, unless they are the rules without a file,
	// which follow the panel's mode.
	present, err := regularFile(path)
	if err != nil {
		return false, err
	}
	if present && (st.inForce.content == nil || !st.inForce.fallback) {
		st.warning = problem + staticKeptRules
		return false, nil
	}
	rules := st.inForce
	if rules.content == nil || rules.fallback {
		rules, err = fallbackRules(st.mode, htmlFiles)
		if err != nil {
			return false, fmt.Errorf("static site %s: %w", site, err)
		}
		st.warning = problem + staticServedWithout
	} else {
		st.warning = problem + staticKeptRules
	}
	return p.writeStaticRulesFile(change, st, path, rules)
}

func staticConfigWarning(err error) string {
	return "The pidgin.toml of the live version is invalid (" + err.Error() + ")"
}

// fallbackRules are the rules without a settings file.
func fallbackRules(mode siteconfig.Mode, htmlFiles int) (staticRules, error) {
	effective := siteconfig.Resolve(nil, mode, htmlFiles)
	content, err := renderStaticRules(effective)
	if err != nil {
		return staticRules{}, err
	}
	return staticRules{content: content, effective: effective, fallback: true}, nil
}

// writeStaticRulesFile writes rules to path in change and records them as
// the site's rules in force; a reverted change puts the record back with
// the file.
func (p *Provisioner) writeStaticRulesFile(change *ConfigChange, st *staticSite, path string, rules staticRules) (bool, error) {
	if err := os.MkdirAll(p.staticDir, 0o755); err != nil { // #nosec G301 -- nginx's master reads the rules files; they hold no secret
		return false, fmt.Errorf("create static rules dir: %w", err)
	}
	changed, err := change.Write(path, rules.content, 0o644)
	if err != nil {
		return changed, fmt.Errorf("write static rules %s: %w", path, err)
	}
	if changed {
		before := st.inForce
		change.Record(func() error { st.inForce = before; return nil }, func() error { st.inForce = rules; return nil })
	}
	// Unchanged bytes describe the same rules; this records what an
	// earlier process wrote.
	st.inForce = rules
	return changed, nil
}

// noteStaticVHost records, in change, whether the vhost written for name
// includes site's rules; changed tells whether the write changed the file.
// A vhost that changes kind is not loaded until the next reload. One this
// process meets for the first time, unchanged, an earlier process wrote:
// it is loaded once this process reloaded.
func (p *Provisioner) noteStaticVHost(change *ConfigChange, tenant, name, site string, static, changed bool) {
	old := p.static.domains[name]
	next := staticVHost{tenant: tenant, site: site, static: static}
	var before *staticVHost
	switch {
	case old == nil && !static:
		return
	case old == nil:
		next.loaded = !changed && p.static.reloaded
	default:
		if !static {
			next.site = old.site
		}
		if old.static == static {
			next.loaded = old.loaded
		}
		if *old == next {
			return
		}
		value := *old
		before = &value
	}
	set := func(d *staticVHost) func() error {
		return func() error {
			if d == nil {
				delete(p.static.domains, name)
			} else {
				value := *d
				p.static.domains[name] = &value
			}
			return nil
		}
	}
	p.static.domains[name] = &next
	change.Record(set(before), set(&next))
}

// collectIncludedStaticSite adds to sites the site whose rules the vhost of
// name on disk includes, before the vhost is replaced or removed. An agent
// that restarted knows a static vhost only from its file.
// A name the preflight refuses names no vhost the agent wrote.
func (p *Provisioner) collectIncludedStaticSite(name string, sites map[string]bool) error {
	if !validDomainName(name) {
		return nil
	}
	site, err := p.includedStaticSite(name)
	if site != "" {
		sites[site] = true
	}
	return err
}

func validDomainName(name string) bool { return validateWAFDomainName(name) == nil }

// includedStaticSite returns the site whose rules the vhost of name on disk
// includes, or "".
func (p *Provisioner) includedStaticSite(name string) (string, error) {
	data, err := os.ReadFile(filepath.Join(p.configDir, name+".conf")) // #nosec G304 -- agent-written vhost, name checked by the caller's preflight
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read vhost %s: %w", name, err)
	}
	prefix := "include " + filepath.Clean(p.staticDir) + string(filepath.Separator)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		rest, ok := strings.CutPrefix(strings.TrimSpace(scanner.Text()), prefix)
		if !ok {
			continue
		}
		if site, ok := strings.CutSuffix(rest, ".conf;"); ok && validDomainName(site) {
			return site, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("read vhost %s: %w", name, err)
	}
	return "", nil
}

// removeUnusedStaticRules removes, in change, the rules file of each site
// in candidates and of each site a vhost of tenant stopped including,
// unless one of inUse. It runs after every vhost of the pass was written,
// and nginx -t over the change proves no vhost on the node still includes
// a removed file before anything reloads.
func (p *Provisioner) removeUnusedStaticRules(change *ConfigChange, tenant string, candidates, inUse map[string]bool, result *provisioner.Result) error {
	sites := map[string]bool{}
	for site := range candidates {
		sites[site] = true
	}
	for _, d := range p.static.domains {
		if d.tenant == tenant && !d.static && d.site != "" {
			sites[d.site] = true
		}
	}
	names := make([]string, 0, len(sites))
	for site := range sites {
		if !inUse[site] && validDomainName(site) {
			names = append(names, site)
		}
	}
	sort.Strings(names)
	for _, site := range names {
		removed, err := change.Remove(p.staticRulesPath(site))
		if err != nil {
			return fmt.Errorf("remove static rules of %s: %w", site, err)
		}
		if removed {
			p.markReloadPending(true)
			result.Changed++
			result.Messages = append(result.Messages, "static site rules removed: "+site)
			if st := p.static.sites[site]; st != nil {
				before := st.inForce
				st.inForce = staticRules{}
				change.Record(func() error { st.inForce = before; return nil }, func() error { st.inForce = staticRules{}; return nil })
			}
		}
	}
	return nil
}

// notStaticDomains names the tenant's domains, current and dropped, that
// are not static sites.
func notStaticDomains(tenant *provisioner.TenantInfo) []string {
	names := domainNames(tenant.RemovedDomains)
	for _, domain := range tenant.Domains {
		if domain.StaticSite == nil {
			names = append(names, domain.Name)
		}
	}
	return names
}

// staticInUse lists the sites whose rules the tenant's static domains
// include.
func staticInUse(tenant *provisioner.TenantInfo) map[string]bool {
	inUse := map[string]bool{}
	for _, want := range staticWants(tenant) {
		inUse[want.site] = true
	}
	return inUse
}

// forgetStaticDomains drops, after a pass that succeeded and so removed
// the rules they included, the tenant's domains that are not static, and
// the sites no domain names. A switch recorded for a site with no static
// vhost yet goes too: the next pass reads that site.
func (p *Provisioner) forgetStaticDomains(tenant string) {
	for name, d := range p.static.domains {
		if d.tenant == tenant && !d.static {
			delete(p.static.domains, name)
		}
	}
	named := map[string]bool{}
	for _, d := range p.static.domains {
		named[d.site] = true
	}
	for site := range p.static.sites {
		if !named[site] {
			delete(p.static.sites, site)
		}
	}
}

// removeStaticACMEDirs removes the challenge directory of each domain that
// is not a static site any more. It runs once nginx loaded vhosts that no
// longer serve them.
func (p *Provisioner) removeStaticACMEDirs(names []string) error {
	var errs []error
	for _, name := range names {
		if !validDomainName(name) || strings.HasSuffix(name, ".") {
			continue
		}
		dir := filepath.Join(p.staticACMEBase, name)
		if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("remove challenge directory of %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func (p *Provisioner) staticSiteState(site string) *staticSite {
	st := p.static.sites[site]
	if st == nil {
		st = &staticSite{}
		p.static.sites[site] = st
	}
	return st
}

func (p *Provisioner) staticRulesPath(site string) string {
	return filepath.Join(p.staticDir, site+".conf")
}

// regularFile reports whether path is a regular file, without following a
// link: anything else is replaced when the rules are written.
func regularFile(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", path, err)
	}
	return info.Mode().IsRegular(), nil
}
