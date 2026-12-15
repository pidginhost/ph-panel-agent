package nginx

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// staticPassChecks bounds the nginx -t runs of one pass: its own check,
// counted whether or not it had anything to check, and at most 8 more, to
// hold back or try again static rules nginx refused.
const staticPassChecks = 9

// staticRecovery keeps a pass going when nginx -t refuses the rules of a
// static site's live version. The pass is checked again with those rules
// held back, then every held back version whose retry is due is tried on
// its own, longest waiting first, all before the pass's one reload. A
// refusal that holding rules back does not cure stays the pass's error.
// The caller holds LockConfigMutation.
type staticRecovery struct {
	p      *Provisioner
	tenant string
	// checks counts the nginx -t runs so far, a refused check as two: the
	// reverted config is checked again.
	checks int
	// holds are the sites held back on suspicion, as they were before.
	holds []staticHold
	// blamed are the holds to log once one cured the refusal.
	blamed []staticBlame
	// written lists the sites whose new rules the pass wrote.
	written []string
}

type staticHold struct {
	st               *staticSite
	refused, warning string
	backoff          time.Duration
	retryAt          time.Time
}

type staticBlame struct {
	site, release string
	err           error
}

// writeAndCheck writes the tenant's config and checks it, holding back the
// refused rules of live versions until nginx accepts the rest, then tries
// the due retries.
func (r *staticRecovery) writeAndCheck(ctx context.Context, tenant *provisioner.TenantInfo, reads map[string]staticRead, logDir string) (*vhostPass, error) {
	for {
		pass, err := r.p.writeVHosts(ctx, tenant, reads, logDir)
		r.written = append(r.written, pass.fromLive...)
		if err != nil {
			r.failed()
			return pass, err
		}
		if pass.checked {
			r.count(pass.checkErr)
		}
		if pass.checkErr == nil {
			r.cured()
			r.checks = max(r.checks, 1)
			retried, err := r.retryDue(ctx, tenant)
			pass.current = append(pass.current, retried...)
			if err != nil {
				r.failed()
				return pass, fmt.Errorf("nginx reload: %w", err)
			}
			return pass, nil
		}
		if !r.holdBack(pass.fromLive, pass.checkErr) {
			r.failed()
			return pass, fmt.Errorf("nginx reload: %w", pass.checkErr)
		}
	}
}

func (r *staticRecovery) count(err error) {
	if err == nil {
		r.checks++
	} else {
		r.checks += 2
	}
}

// holdBack marks, after nginx -t refused the pass and it was reverted, the
// sites whose new rules nginx named as refused, or all of them when it
// named none or the pass has checks left for one more try only. It reports
// whether the pass is checked again.
func (r *staticRecovery) holdBack(fromLive []string, err error) bool {
	if !errors.Is(err, ErrConfigReverted) || r.checks+2 > staticPassChecks {
		return false
	}
	var named []string
	for _, site := range fromLive {
		if namesPath(err.Error(), r.p.staticRulesPath(site)) {
			named = append(named, site)
		}
	}
	suspects := named
	if len(named) == 0 || r.checks+4 > staticPassChecks {
		suspects = fromLive
	}
	held := false
	for _, site := range suspects {
		st := r.p.static.sites[site]
		if st == nil || st.owner != r.tenant || st.live == nil {
			continue
		}
		if !slices.Contains(named, site) {
			r.holds = append(r.holds, staticHold{st: st, refused: st.refused, warning: st.warning, backoff: st.backoff, retryAt: st.retryAt})
		}
		st.refused, st.warning = st.live.ID, staticRefusedWarning+staticKeptRules
		r.p.backOffStatic(st)
		r.blamed = append(r.blamed, staticBlame{site: site, release: st.live.ID, err: err})
		held = true
	}
	return held
}

// cured is called once nginx accepted the pass: the holds stand.
func (r *staticRecovery) cured() {
	for _, b := range r.blamed {
		logStaticRefusal(r.tenant, b)
	}
	r.holds, r.blamed = nil, nil
}

// failed is called when the pass fails: the sites held back on suspicion
// are put back as they were, since the refusal had another cause, and the
// new rules the pass wrote are flagged as not in force.
func (r *staticRecovery) failed() {
	for i := len(r.holds) - 1; i >= 0; i-- {
		h := r.holds[i]
		h.st.refused, h.st.warning, h.st.backoff, h.st.retryAt = h.refused, h.warning, h.backoff, h.retryAt
	}
	r.holds, r.blamed = nil, nil
	for _, site := range r.written {
		if st := r.p.static.sites[site]; st != nil && st.owner == r.tenant && !st.refusedLive() {
			st.unapplied = true
		}
	}
}

// retryDue tries again, each in a change of its own, the tenant's held back
// versions whose retry is due, longest waiting first, while the pass has
// checks left; the rest wait for the next pass. A try that does not end in
// accepted rules changes nothing on disk: the version stays held back with
// its warning and waits longer. Only an error other than a refusal of the
// rules ends the pass. It returns the sites whose rules nginx accepted.
func (r *staticRecovery) retryDue(ctx context.Context, tenant *provisioner.TenantInfo) ([]string, error) {
	p := r.p
	var accepted []string
	for _, site := range p.dueStaticRetries(tenant) {
		if r.checks+2 > staticPassChecks {
			break
		}
		st := p.static.sites[site]
		warning := st.warning
		ok, err := r.retry(ctx, site, st)
		if ok {
			st.refused = ""
			accepted = append(accepted, site)
			continue
		}
		st.warning = warning
		p.backOffStatic(st)
		if errors.Is(err, ErrConfigReverted) {
			logStaticRefusal(r.tenant, staticBlame{site: site, release: st.live.ID, err: err})
		} else if err != nil {
			return accepted, err
		}
	}
	return accepted, nil
}

// retry tries the rules of site's refused version and reports whether nginx
// accepted them. Ones that are on disk already, as when the customer undid
// the change, are in force: nothing is on trial once the pass's own check
// passed, so nginx accepted them before and needs no new check.
func (r *staticRecovery) retry(ctx context.Context, site string, st *staticSite) (bool, error) {
	p := r.p
	change, pendingBefore := p.newChange(), p.reloadPending
	changed, rendered, err := p.writeSiteRules(change, r.tenant, site, st, true)
	if err != nil {
		return false, errors.Join(err, change.withdrawTrials())
	}
	if !changed {
		if rendered {
			p.staticRulesAccepted(r.tenant, []string{site})
		}
		return rendered, nil
	}
	p.markReloadPending(true)
	r.written = append(r.written, site)
	err = p.validate(ctx, change, pendingBefore)
	r.count(err)
	if err != nil {
		// Whatever the reason, the rules in force are back on disk.
		p.reloadPending = pendingBefore
	}
	return err == nil && rendered, err
}

// dueStaticRetries lists the tenant's sites whose refused version is due
// for another try, longest waiting first.
func (p *Provisioner) dueStaticRetries(tenant *provisioner.TenantInfo) []string {
	now := p.static.now()
	var due []string
	for _, want := range staticWants(tenant) {
		st := p.static.sites[want.site]
		if st != nil && st.owner == tenant.Username && st.refusedLive() && !now.Before(st.retryAt) {
			due = append(due, want.site)
		}
	}
	sort.SliceStable(due, func(i, j int) bool {
		return p.static.sites[due[i]].retryAt.Before(p.static.sites[due[j]].retryAt)
	})
	return due
}

func logStaticRefusal(tenant string, b staticBlame) {
	slog.Warn("nginx refused a static site's rules; they stay held back",
		"tenant", tenant, "site", b.site, "release", b.release, "error", b.err)
}

// staticRulesAccepted records that the rules of current are in force: nginx
// accepted them, in this pass or before. Their wait starts over.
func (p *Provisioner) staticRulesAccepted(tenant string, current []string) {
	for _, site := range current {
		if st := p.static.sites[site]; st != nil && st.owner == tenant {
			st.refused, st.unapplied = "", false
			st.backoff, st.retryAt = 0, time.Time{}
		}
	}
}

// namesPath reports whether nginx's message names path as a whole, as in
// `in /dir/site.conf:3` or `"/dir/site.conf"`, and not as the start of a
// longer name.
func namesPath(msg, path string) bool {
	for from := 0; ; {
		i := strings.Index(msg[from:], path)
		if i < 0 {
			return false
		}
		start, end := from+i, from+i+len(path)
		if (start == 0 || !pathByte(msg[start-1])) && (end == len(msg) || !pathByte(msg[end])) {
			return true
		}
		from = start + 1
	}
}

func pathByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("./-_", b) >= 0
}
