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
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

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
	// site's rules. Loaded is set once a reload put that very vhost into
	// the running nginx, and cleared as soon as the vhost on disk stops
	// being static or moves to another site, before any reload.
	Configured, Loaded bool
	// Effective is what the rules file in force was written from; zero
	// when it was written by an earlier agent process and could not be
	// written again.
	Effective siteconfig.Effective
	// Warning says why the live version's rules are not in force. It may
	// quote the customer's file.
	Warning string
}

const (
	// staticReadTimeout bounds one read of a live version, and
	// staticPassBudget all the reads of one pass.
	staticReadTimeout = 30 * time.Second
	staticPassBudget  = 2 * time.Minute
	// A site whose live version cannot be used is read again after
	// staticRetryFirst, then after twice as long each time, up to
	// staticRetryMax.
	staticRetryFirst = time.Minute
	staticRetryMax   = time.Hour
)

// staticState is the web provisioner's memory of static sites, guarded by
// configMutationMu.
type staticState struct {
	releases StaticReleases
	// tickets orders what is known about a live version: a read takes one
	// before it starts, a switch after its links moved, and the higher
	// ticket wins. The same goes for the panel's mode, see modeTicket.
	// It is the one field used without configMutationMu as well.
	tickets                   atomic.Uint64
	sites                     map[string]*staticSite
	domains                   map[string]*staticVHost
	pendingHosts, loadedHosts map[string]accountVHost
	// inflight counts per site the reads begun and not yet applied: their
	// site's record, and the switch ticket in it, must outlive them.
	inflight map[string]int
	// reloaded is set once nginx reloaded in this process: a vhost an
	// earlier process left on disk is in the running nginx from then on.
	reloaded bool
	// scanned is set once the vhosts on disk were read for the rules they
	// include; from then on every write keeps domains up to date.
	scanned bool
	// listed is set once the rules files an earlier process left were
	// noted in unproven. unproven are the sites whose rules file may hold
	// rules nginx has not accepted, until they are replaced or accepted.
	listed   bool
	unproven map[string]bool
	// uncopied are accepted rules files whose copy could not be written
	// yet.
	uncopied map[string][]byte
	// trials counts the rules files on trial in an open change.
	trials int
	// unloaded are the sites whose accepted rules on disk may not be those
	// nginx runs: they changed since its last reload.
	unloaded map[string]bool
	// pauses are the accounts whose switches ran out of time.
	pauses map[string]staticPause

	now func() time.Time
	// writeFile installs the rules files and their copies.
	writeFile   func(path string, content []byte, mode fs.FileMode) (bool, error)
	readTimeout time.Duration
	passBudget  time.Duration
}

func newStaticState() staticState {
	return staticState{
		pendingHosts: map[string]accountVHost{}, loadedHosts: map[string]accountVHost{},
		sites: map[string]*staticSite{}, domains: map[string]*staticVHost{}, inflight: map[string]int{},
		unproven: map[string]bool{}, uncopied: map[string][]byte{}, unloaded: map[string]bool{},
		pauses: map[string]staticPause{},
		now:    time.Now, writeFile: provisioner.WriteFileIfChanged, readTimeout: staticReadTimeout, passBudget: staticPassBudget,
	}
}

func (s *staticState) setUnloaded(site string, unloaded bool) {
	if unloaded {
		s.unloaded[site] = true
	} else {
		delete(s.unloaded, site)
	}
}

type staticSite struct {
	// owner is the account the site belongs to. A record or rules file of
	// another account is never taken as this one's rules in force.
	owner string
	// mode is the panel's client-side routing choice, from the last pass or
	// activation. modeTicket tells which is newer: a pass takes it when it
	// records the mode, an activation when it is called. The desired state
	// is stored only after the pass that applied it, so what a caller read
	// before a pass recorded its mode is never newer than that.
	mode       siteconfig.Mode
	modeTicket uint64
	ticket     uint64
	// read is set when live holds a successful read or a switch; a failed
	// read clears it.
	read bool
	// reread is set when a switch failed in a way that leaves open which
	// version is live: the next pass reads it whatever else it knows.
	reread bool
	// wanted is the release the panel named at the last read, or the one
	// a switch made live. A pass that names another reads at once.
	wanted  string
	live    *LiveRelease
	inForce staticRules
	warning string
	// refused is the live version whose rules nginx -t refused.
	refused string
	// A site with a warning is read again, and a refused version tried
	// again, only from retryAt on. Only rules nginx accepted, a new
	// release, a switch or a restart start the wait over.
	backoff time.Duration
	retryAt time.Time
	// unapplied is set when a pass wrote the live version's rules and then
	// failed: the rules in force are older.
	unapplied bool
}

// staticRules describes the rules file on disk as this process wrote it, or
// put it in place of one nginx did not accept.
type staticRules struct {
	// content is the rendered rules, nil when this process has not written
	// the file.
	content   []byte
	effective siteconfig.Effective
	// fallback is set for the rules without a file, written because the
	// live version's could not be used.
	fallback bool
}

type staticVHost struct {
	tenant string
	// site is the site whose rules the vhost includes, "" when it is not
	// static.
	site   string
	static bool
	loaded bool
	// left are the sites the vhost stopped including since a pass of its
	// account last succeeded: nginx may still run it with any of them, and
	// their rules files may have to go. The slice is never changed in place,
	// as an open change may hold the record before it.
	left []string
}

func (d *staticVHost) equal(other *staticVHost) bool {
	return d.tenant == other.tenant && d.site == other.site && d.static == other.static &&
		d.loaded == other.loaded && slices.Equal(d.left, other.left)
}

// hasLeft reports whether the vhost stopped including site and nginx may not
// know yet.
func (d *staticVHost) hasLeft(site string) bool {
	return slices.ContainsFunc(d.left, func(left string) bool { return strings.EqualFold(left, site) })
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
	if site := p.static.sites[d.site]; site != nil && site.owner == d.tenant {
		status.Effective, status.Warning = site.inForce.effective, site.warning
		if status.Warning == "" && site.unapplied {
			status.Warning = staticUnappliedWarning + staticKeptRules
			if site.inForce.fallback {
				status.Warning = staticUnappliedWarning + staticServedWithout
			}
		}
	}
	return status
}

// ErrSiteUseUnknown is returned for a site no vhost on disk includes while
// nginx was not reloaded since the agent started.
var ErrSiteUseUnknown = errors.New("nginx was not reloaded since the agent started, so it may run older vhosts")

// StaticSiteInUse reports whether nginx may serve site: a vhost on disk
// includes its rules, or one stopped to in a pass that has not succeeded, so
// that nginx can still run it as it was. It reads the disk every time, as
// the site's files go when the answer is no: this process may not have met a
// vhost yet. On an error nobody knows. That is ErrSiteUseUnknown until the
// first reload in this process: which sites a vhost left in a pass that did
// not succeed is lost with the process that ran it. Any pass of any account
// reloads then.
func (p *Provisioner) StaticSiteInUse(site string) (bool, error) {
	unlock := LockConfigMutation()
	defer unlock()
	for _, d := range p.static.domains {
		if d.static && strings.EqualFold(d.site, site) || d.hasLeft(site) {
			return true, nil
		}
	}
	entries, err := os.ReadDir(p.configDir)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", p.configDir, err)
	}
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".conf")
		if !ok || !entry.Type().IsRegular() || !validDomainName(name) {
			continue
		}
		included, err := p.includedStaticSite(name)
		if err != nil {
			return false, err
		}
		if included != "" && strings.EqualFold(included, site) {
			return true, nil
		}
	}
	if !p.static.reloaded {
		return false, ErrSiteUseUnknown
	}
	return false, nil
}

// NginxReloaded records that nginx reloaded the configuration on disk. The
// SSL provisioner calls it after its own reloads. The caller holds
// LockConfigMutation.
func (p *Provisioner) NginxReloaded() {
	p.static.reloaded = true
	p.static.publishAccountVHosts()
	clear(p.static.unloaded)
	for _, d := range p.static.domains {
		d.loaded = d.static
	}
}

// TLSVHostWritten records the TLS vhost the SSL provisioner wrote for
// domain in change; changed tells whether the write changed the file. The
// caller holds LockConfigMutation. A rules file the vhost includes and that
// is missing is put back before nginx -t, by ValidateNode.
func (p *Provisioner) TLSVHostWritten(change *ConfigChange, tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, changed bool) {
	p.noteDomainVHost(change, tenant, domain, changed)
}

func (p *Provisioner) noteDomainVHost(change *ConfigChange, tenant *provisioner.TenantInfo, domain provisioner.DomainInfo, changed bool) {
	site := ""
	if domain.StaticSite != nil && !domain.StaticSite.Placeholder {
		site = domain.StaticSite.Site
	}
	p.noteStaticVHost(change, tenant.Username, domain.Name, site, site != "", changed)
	p.noteAccountVHost(change, domain.Name, accountVHost{id: tenant.ID}, changed)
}

// noteStaticSwitch records, under the config lock, the version a switch
// made live for tenant's site, once its links moved. It outranks every read
// that began before, so a pass whose worker saw the old version does not
// bring back its rules; a read that begins later outranks it.
func (p *Provisioner) noteStaticSwitch(tenant, site string, live *LiveRelease) {
	st := p.staticSiteOf(tenant, site)
	st.ticket = p.nextStaticTicket()
	st.read, st.reread, st.live, st.refused, st.warning = true, false, live, "", ""
	st.backoff, st.retryAt = 0, time.Time{}
	if live != nil {
		st.wanted = live.ID
	}
}

const (
	staticReadWarning    = "The live version could not be read"
	staticRefusedWarning = "nginx refused the rules of the live version"
	// staticUnappliedWarning is shown for the live version's rules written
	// by a pass that failed for another reason, which the pass reports.
	staticUnappliedWarning = "The last pass could not apply the rules of the live version"
	staticKeptRules        = "; the rules in force stay."
	staticServedWithout    = "; the site is served without its rules."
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
		// A placeholder must never read or include a tenant's files.
		if s == nil || s.Placeholder {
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
	// skipped is set for a read the pass had no time left for.
	skipped bool
}

var (
	errNoStaticReleases  = errors.New("no reader of live versions")
	errStaticReadsBudget = errors.New("no time left in this pass")
)

// readStaticReleases reads the live version of each static site of tenant
// that this pass must learn about: one not read since the agent started,
// one the panel names another release for, and one whose last read failed
// or could not be used once its retry is due. It takes the config lock only
// to choose; the reads run as the tenant without it, each within
// readTimeout and all within passBudget. A failure is the read's result,
// for the pass to report: one site never stops the pass. The caller
// releases the reads with releaseStaticReads under the lock.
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
	reads := map[string]staticRead{}
	var need []staticWant
	for _, want := range wants {
		if p.needsStaticRead(tenant.Username, want) {
			reads[want.site] = staticRead{ticket: p.nextStaticTicket()}
			p.static.inflight[want.site]++
			need = append(need, want)
		}
	}
	now, readTimeout, passBudget := p.static.now, p.static.readTimeout, p.static.passBudget
	unlock()

	start := now()
	for _, want := range need {
		read := reads[want.site]
		elapsed := now().Sub(start)
		switch {
		case p.static.releases == nil:
			read.err = errNoStaticReleases
		case elapsed >= passBudget:
			read.err, read.skipped = errStaticReadsBudget, true
		default:
			readCtx, cancel := context.WithTimeout(ctx, min(readTimeout, passBudget-elapsed))
			read.live, read.err = p.static.releases.Live(readCtx, tenant, want.site, want.wanted)
			cancel()
		}
		reads[want.site] = read
	}
	return reads
}

// releaseStaticReads ends the reads of a pass, applied or not. The caller
// holds LockConfigMutation.
func (p *Provisioner) releaseStaticReads(reads map[string]staticRead) {
	for site := range reads {
		if p.static.inflight[site]--; p.static.inflight[site] <= 0 {
			delete(p.static.inflight, site)
		}
	}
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
// missing rules file is no reason: it is written again from what is known.
func (p *Provisioner) needsStaticRead(tenant string, want staticWant) bool {
	st := p.static.sites[want.site]
	if st == nil || st.owner != tenant || st.wanted != want.wanted || st.reread {
		return true
	}
	if st.read && st.warning == "" {
		return false
	}
	return !p.static.now().Before(st.retryAt)
}

func (p *Provisioner) nextStaticTicket() uint64 {
	return p.static.tickets.Add(1)
}

// backOffStatic puts off the next read of a site whose live version could
// not be used.
func (p *Provisioner) backOffStatic(st *staticSite) {
	st.backoff = min(max(2*st.backoff, staticRetryFirst), staticRetryMax)
	st.retryAt = p.static.now().Add(st.backoff)
}

// writeStaticRules writes, in change, the rules file of every static site
// of tenant, before any vhost that includes it is written. reads are this
// pass's reads; one older than what a switch recorded is dropped. A site
// whose live version cannot be used keeps the rules on disk, or gets the
// rules without a file when there are none, and a warning. It returns the
// sites whose file now holds new rules rendered from the live version, and
// those whose rules are what the panel and the live version ask for once
// the pass is in force.
func (p *Provisioner) writeStaticRules(change *ConfigChange, tenant *provisioner.TenantInfo, reads map[string]staticRead, result *provisioner.Result) (fromLive, current []string, err error) {
	wants := staticWants(tenant)
	sites := make([]*staticSite, len(wants))
	readNow := make([]bool, len(wants))
	for i, want := range wants {
		st := p.staticSiteOf(tenant.Username, want.site)
		st.mode, st.modeTicket = want.mode, p.nextStaticTicket()
		read, ok := reads[want.site]
		readNow[i] = ok && read.ticket > st.ticket
		if readNow[i] {
			p.applyStaticRead(tenant.Username, want, st, read)
		}
		sites[i] = st
	}
	for i, want := range wants {
		st := sites[i]
		changed, rendered, err := p.writeSiteRules(change, tenant.Username, want.site, st, false)
		if err != nil {
			return fromLive, nil, err
		}
		switch {
		case st.warning == "":
			current = append(current, want.site)
		case readNow[i] && !reads[want.site].skipped && !st.refusedLive():
			// A refused version backs off when nginx refuses its retry.
			p.backOffStatic(st)
		}
		if rendered && changed {
			fromLive = append(fromLive, want.site)
		}
		p.markReloadPending(changed)
		if changed {
			result.Changed++
			result.Messages = append(result.Messages, "static site rules reconciled: "+want.site)
		}
	}
	return fromLive, current, nil
}

// applyStaticRead records what a read of this pass found.
func (p *Provisioner) applyStaticRead(tenant string, want staticWant, st *staticSite, read staticRead) {
	if st.wanted != want.wanted {
		st.backoff, st.retryAt = 0, time.Time{}
	}
	st.ticket, st.wanted, st.reread = read.ticket, want.wanted, false
	if read.err != nil {
		st.read = false
		slog.Warn("static site live version unreadable; its rules stay as they are",
			"tenant", tenant, "site", want.site, "error", read.err)
		return
	}
	st.read, st.live = true, read.live
	if read.live == nil || read.live.ID != st.refused {
		st.refused = ""
	}
}

// refusedLive reports whether nginx refused the rules of the live version.
func (st *staticSite) refusedLive() bool {
	return st.read && st.live != nil && st.refused != "" && st.live.ID == st.refused
}

// writeSiteRules writes site's rules for tenant in change; rendered tells
// whether they come from the live version. A refused version is rendered
// only when retry is set.
func (p *Provisioner) writeSiteRules(change *ConfigChange, tenant, site string, st *staticSite, retry bool) (changed, rendered bool, err error) {
	path := p.staticRulesPath(site)
	var problem string
	htmlFiles := 0
	switch {
	case !st.read:
		problem = staticReadWarning
	case st.live == nil:
		rules, err := fallbackRules(st.mode, 0)
		if err != nil {
			return false, false, fmt.Errorf("static site %s: %w", site, err)
		}
		rules.fallback = false
		st.warning = ""
		changed, err := p.tryStaticRules(change, st, site, rules)
		return changed, false, err
	case st.refusedLive() && !retry:
		problem, htmlFiles = staticRefusedWarning, st.live.HTMLFiles
	case st.live.ConfigErr != nil:
		problem, htmlFiles = staticConfigWarning(st.live.ConfigErr), st.live.HTMLFiles
		slog.Warn("static site settings invalid; its rules stay as they are",
			"tenant", tenant, "site", site, "release", st.live.ID, "error", st.live.ConfigErr)
	default:
		effective := siteconfig.Resolve(st.live.Config, st.mode, st.live.HTMLFiles)
		content, err := renderStaticRules(effective)
		if err == nil {
			st.warning = ""
			changed, err := p.tryStaticRules(change, st, site, staticRules{content: content, effective: effective})
			return changed, true, err
		}
		problem, htmlFiles = staticConfigWarning(err), st.live.HTMLFiles
		slog.Warn("static site settings refused; its rules stay as they are",
			"tenant", tenant, "site", site, "release", st.live.ID, "error", err)
	}

	// The rules in force stay, unless they are the rules without a file,
	// which follow the panel's mode, or another account's. Ones this
	// process knows are written again, in case the file changed since.
	owner, present, err := staticRulesOwner(path)
	if err != nil {
		return false, false, err
	}
	if present && owner == tenant && st.inForce.content == nil && p.staticRulesProven(site) {
		st.warning = problem + staticKeptRules
		return false, false, nil
	}
	rules := st.inForce
	if rules.content == nil || rules.fallback {
		rules, err = fallbackRules(st.mode, htmlFiles)
		if err != nil {
			return false, false, fmt.Errorf("static site %s: %w", site, err)
		}
		st.warning = problem + staticServedWithout
	} else {
		st.warning = problem + staticKeptRules
	}
	changed, err = p.tryStaticRules(change, st, site, rules)
	return changed, false, err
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

// staticOwnerLine opens every rules file: it names the account the file
// belongs to, so an agent that restarted still knows.
const staticOwnerLine = "# Account: "

func staticRulesFile(owner string, rules []byte) []byte {
	if owner == "" {
		return rules
	}
	return append([]byte(staticOwnerLine+owner+"\n"), rules...)
}

// staticRulesOwner reports whether path is a regular file, without
// following a link, and the account its first line names.
func staticRulesOwner(path string) (owner string, present bool, err error) {
	present, err = regularFile(path)
	if err != nil || !present {
		return "", present, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- agent-owned rules file under the static dir
	if err != nil {
		return "", false, fmt.Errorf("read %s: %w", path, err)
	}
	return staticOwnerOf(data), true, nil
}

// staticOwnerOf returns the account the first line of a rules file names,
// "" for none.
func staticOwnerOf(file []byte) string {
	first, _, _ := bytes.Cut(file, []byte("\n"))
	owner, named := strings.CutPrefix(string(first), staticOwnerLine)
	if !named {
		return ""
	}
	return owner
}

// noteStaticVHost records, in change, whether the vhost written for name
// includes site's rules; changed tells whether the write changed the file.
// A vhost is loaded only once a reload put it into nginx: one that changes
// kind or site is not loaded until the next reload. One this process meets
// for the first time, unchanged, an earlier process wrote: it is loaded once
// this process reloaded.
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
		next.left = old.left
		if old.static && old.site != site && !old.hasLeft(old.site) {
			next.left = append(slices.Clone(old.left), old.site)
		}
		if old.static && static && old.site == site {
			next.loaded = old.loaded
		}
		if old.equal(&next) {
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
// that restarted knows a static vhost only from its file; it is remembered
// here, as nginx runs it until the pass reloads.
// A name the preflight refuses names no vhost the agent wrote.
func (p *Provisioner) collectIncludedStaticSite(name string, sites map[string]bool) error {
	if !validDomainName(name) {
		return nil
	}
	site, err := p.includedStaticSite(name)
	if site != "" {
		sites[site] = true
		if p.static.domains[name] == nil {
			p.static.domains[name] = &staticVHost{site: site, static: true, loaded: p.static.reloaded}
		}
	}
	return err
}

func validDomainName(name string) bool { return validateWAFDomainName(name) == nil }

// includedStaticSite returns the site whose rules the vhost of name on disk
// includes, or "".
func (p *Provisioner) includedStaticSite(name string) (string, error) {
	data, err := os.ReadFile(filepath.Join(p.configDir, name+".conf")) // #nosec G304 -- agent-written vhost, every caller checked that name is a domain name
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
// unless one of inUse or another account's. It runs after every vhost of
// the pass was written, and nginx -t over the change proves no vhost on the
// node still includes a removed file before anything reloads.
func (p *Provisioner) removeUnusedStaticRules(change *ConfigChange, tenant string, candidates, inUse map[string]bool, result *provisioner.Result) error {
	sites := map[string]bool{}
	for site := range candidates {
		sites[site] = true
	}
	for _, d := range p.static.domains {
		if d.tenant != tenant {
			continue
		}
		for _, site := range d.left {
			sites[site] = true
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
		owner, _, err := staticRulesOwner(p.staticRulesPath(site))
		if err != nil {
			return err
		}
		if owner != "" && owner != tenant {
			continue
		}
		removed, err := change.Remove(p.staticRulesPath(site))
		if err != nil {
			return fmt.Errorf("remove static rules of %s: %w", site, err)
		}
		// nginx does not read the copy: one that stays does no harm.
		if _, err := change.Remove(p.acceptedRulesPath(site)); err != nil {
			slog.Warn("static site rules: removing the copy of the accepted ones failed", "site", site, "error", err)
		}
		if removed {
			p.markReloadPending(true)
			result.Changed++
			result.Messages = append(result.Messages, "static site rules removed: "+site)
			if st := p.static.sites[site]; st != nil && st.owner == tenant {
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
// the rules they no longer include, the tenant's domains that are not
// static and what its vhosts left, then the sites no domain names and no
// read in flight needs. The memory stays bounded by the static vhosts and
// the passes running.
func (p *Provisioner) forgetStaticDomains(tenant string) {
	for name, d := range p.static.domains {
		if d.tenant != tenant {
			continue
		}
		if !d.static {
			delete(p.static.domains, name)
		} else {
			d.left = nil
		}
	}
	named := map[string]bool{}
	for _, d := range p.static.domains {
		named[d.site] = true
	}
	for site := range p.static.sites {
		if !named[site] && p.static.inflight[site] == 0 {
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

// staticSiteOf returns tenant's record of site. A record of another
// account, or of none, is replaced: nothing of it is tenant's.
func (p *Provisioner) staticSiteOf(tenant, site string) *staticSite {
	st := p.static.sites[site]
	if st == nil || st.owner != tenant {
		st = &staticSite{owner: tenant}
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
