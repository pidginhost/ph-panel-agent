package nginx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"runtime/debug"
	"slices"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

var (
	// ErrRulesRejected is returned when nginx refuses the node's config
	// because of the activated version's own rules.
	ErrRulesRejected = errors.New("nginx refused the site rules")
	// ErrActivationSuperseded is returned to a call that still waited when
	// a later one for the same site took its place. Its version did not go
	// live.
	ErrActivationSuperseded = errors.New("a later activation of the site took its place")
	// ErrSiteOfOtherAccount is returned when the site belongs to another
	// account. Another try does not help.
	ErrSiteOfOtherAccount = errors.New("the site belongs to another account")
	// ErrSwitchesPaused is returned while an account must wait because a
	// switch of its links ran out of time. Nothing was tried.
	ErrSwitchesPaused = errors.New("switching versions took too long; switches of the account are paused, try again later")

	errRulesNotWritten     = errors.New("the site rules could not be written")
	errActivationAbandoned = errors.New("the activation was stopped by an internal error")
	errMoveTimeout         = errors.New("the switch ran out of time")
)

// What one group of activations may spend under the config lock: at most
// staticPassChecks runs of nginx -t, one reload, and no new check of a
// single member, or switch of one that needs only its links, once
// staticGroupBudget went into those before; what is left goes with the next
// group.
//
// A member whose rules change shows its new files with its old rules from
// its own switch until nginx runs the new rules. staticMoveBudget keeps that
// short: no new switch starts once it went into those before. So the first
// member waits at most staticMoveBudget, one more switch that hangs, with
// its undo, and the reload: 5 + 10 + 10 + 60 s if everything hangs, and
// then up to staticUndoBudget more as the reload failed. Normally it is
// milliseconds, plus the moment nginx needs to start its new workers.
const (
	staticGroupBudget   = 30 * time.Second
	staticMoveBudget    = 5 * time.Second
	staticCheckTimeout  = 2 * time.Minute
	staticReloadTimeout = time.Minute
	staticMoveTimeout   = 10 * time.Second
	// staticLinkTimeout is the time of a switch, and of its undo, that needs
	// no reload. Normally it takes milliseconds. Nothing paces such calls,
	// and the tenant can stop its own worker, so one call and then
	// staticPause bound how long it keeps the config lock from everyone
	// else.
	staticLinkTimeout = 3 * time.Second
	// staticUndoBudget bounds all the undos of a group.
	staticUndoBudget = time.Minute
)

// StaticActivation makes a version of a static site live.
//
// Move runs under the node-wide config lock, like the undo it returns: while
// it runs, no other account's domain, certificate or site changes. Both must
// return as soon as their ctx ends, which is within ten seconds, or three
// when only links move, and not when the caller's does. One that needs longer
// has the account's next activations refused for a while. Neither may call
// the provisioner, or wait for a lock that a caller of ActivateStatic holds.
type StaticActivation struct {
	// Tenant is the account the site belongs to.
	Tenant string
	Site   string
	// Live is the version being activated.
	Live LiveRelease
	// Mode is the panel's client-side routing choice: on, off or auto. Read
	// it right before the call: it outranks every pass that wrote the
	// site's rules before, and one that does so later outranks it.
	Mode siteconfig.Mode
	// Move switches the site's links to the version and returns how to put
	// them back. A Move that fails leaves the links as they were, or returns
	// undo as well, which is then run.
	Move func(ctx context.Context) (undo func(context.Context) error, err error)
}

// ActivateStatic makes a version of a static site live. When nginx already
// runs the version's rules, or no vhost serves the site yet, only the links
// move, at once. Otherwise the rules are written, checked by nginx -t, the
// links move and nginx reloads. Such reloads are paced: calls that arrive
// within staticReloadPace of the last one wait, with nothing written, and
// share the next. Reloads for domains and certificates neither wait for
// this pace nor count for it.
//
// Once it returned nil, the new files are served. nginx takes a reload as a
// signal, so changed rules follow when its new workers have started.
//
// On an error the version is not live, and links, rules and what is known
// of the site's versions are as before, unless the error says they could
// not be put back; the account's next pass then settles on the version it
// finds. A call whose ctx ends while it waits leaves only a.Mode behind and
// holds up nobody; once its group has started, it returns the group's true
// result.
func (p *Provisioner) ActivateStatic(ctx context.Context, a StaticActivation) error {
	if err := p.activateStatic(ctx, a); err != nil {
		return fmt.Errorf("activate version %q of static site %q: %w", a.Live.ID, a.Site, err)
	}
	return nil
}

func (p *Provisioner) activateStatic(ctx context.Context, a StaticActivation) error {
	// Both names end up in the rules file and its path.
	if err := platform.ValidateAccountName(a.Tenant); err != nil {
		return err
	}
	if !validDomainName(a.Site) {
		return errors.New("the site is not a domain name")
	}
	if a.Live.ID == "" || a.Move == nil {
		return errors.New("the activation names no version or no switch")
	}
	switch a.Mode {
	case siteconfig.ModeAuto, siteconfig.ModeOn, siteconfig.ModeOff:
	default:
		return fmt.Errorf("the client-side routing choice %q is not on, off or auto", a.Mode)
	}
	if a.Live.ConfigErr != nil {
		return fmt.Errorf("invalid settings: %w", a.Live.ConfigErr)
	}

	// The ticket is taken before the wait for the config lock: a pass that
	// holds the lock knows a newer choice.
	m := &staticMember{StaticActivation: a, ctx: ctx, modeTicket: p.nextStaticTicket(), done: make(chan error, 1)}
	if waits, err := p.startStaticActivation(m); !waits {
		return err
	}
	select {
	case err := <-m.done:
		return err
	case <-ctx.Done():
		if p.activations.leave(m) {
			return ctx.Err()
		}
		return <-m.done
	}
}

// startStaticActivation activates m if only its links have to move, and puts
// it in the queue otherwise.
func (p *Provisioner) startStaticActivation(m *staticMember) (waits bool, err error) {
	unlock := LockConfigMutation()
	defer unlock()
	if err := m.ctx.Err(); err != nil {
		return false, err
	}
	if err := p.planStaticActivation(m); err != nil {
		return false, err
	}
	if m.reload {
		if p.activations.join(m) {
			go p.runStaticGroups()
		}
		return true, nil
	}
	if err := p.switchStatic(m); err != nil {
		return false, err
	}
	for _, earlier := range p.activations.supersede(m.Site) {
		earlier.done <- ErrActivationSuperseded
	}
	return false, nil
}

// staticMember is one call of ActivateStatic.
type staticMember struct {
	StaticActivation
	ctx context.Context
	// modeTicket orders Mode among the passes and other calls.
	modeTicket uint64
	// done holds the call's result; it has room for it, so no sender waits.
	done chan error

	staticPlan
}

// staticPlan is what one hold of the config lock knows and did about a
// member. It is made anew in each.
type staticPlan struct {
	// served is set when a vhost includes the site's rules, and reload when
	// the version needs others than nginx runs.
	served, reload bool
	rules          staticRules

	// before, accepted, acceptedFile and unloaded are what an undo
	// restores: the site's record, its rules and whether nginx runs them.
	before       staticSite
	accepted     staticRules
	acceptedFile []byte
	unloaded     bool

	// written is set while the version's rules, accepted by nginx, are on
	// disk, moved while its links are in place, and over once the member
	// was answered or postponed to the next group.
	written, moved, over bool
	undo                 func(context.Context) error
}

// moveTimeout is the time m's switch gets, and its undo again.
func (m *staticMember) moveTimeout() time.Duration {
	if m.reload {
		return staticMoveTimeout
	}
	return staticLinkTimeout
}

func (m *staticMember) answer(err error) {
	m.over = true
	m.done <- err
}

// planStaticActivation refuses m or finds out what it takes as the node
// stands now. It writes nothing of the version, and records only the site's
// account and the panel's mode. The caller holds LockConfigMutation.
func (p *Provisioner) planStaticActivation(m *staticMember) error {
	m.staticPlan = staticPlan{}
	if p.static.now().Before(p.static.pauses[m.Tenant].until) {
		return ErrSwitchesPaused
	}
	p.recoverStaticRules()
	served, err := p.staticSiteServed(m.Tenant, m.Site)
	if err != nil {
		return err
	}
	mode := m.Mode
	st := p.static.sites[m.Site]
	newest := st == nil || st.modeTicket < m.modeTicket
	if !newest {
		mode = st.mode
	}
	effective := siteconfig.Resolve(m.Live.Config, mode, m.Live.HTMLFiles)
	content, err := renderStaticRules(effective)
	if err != nil {
		return fmt.Errorf("invalid settings: %w", err)
	}
	// As a pass does, whatever becomes of the version: the site's account
	// and the panel's mode do not depend on it.
	p.claimStaticVHosts(m.Tenant, m.Site)
	if newest {
		st = p.staticSiteOf(m.Tenant, m.Site)
		st.mode, st.modeTicket = mode, m.modeTicket
	}
	m.served, m.rules = served, staticRules{content: content, effective: effective}
	if served {
		loaded, err := p.staticRulesLoaded(m.Site, staticRulesFile(m.Tenant, content))
		if err != nil {
			return err
		}
		m.reload = !loaded
	}
	return nil
}

// staticSiteServed reports whether a vhost on disk includes site's rules.
// It fails when the site belongs to another account than tenant.
func (p *Provisioner) staticSiteServed(tenant, site string) (bool, error) {
	if err := p.scanStaticVHosts(); err != nil {
		return false, err
	}
	owner, _, err := staticRulesOwner(p.staticRulesPath(site))
	if err != nil {
		return false, err
	}
	owners := []string{owner}
	if st := p.static.sites[site]; st != nil {
		owners = append(owners, st.owner)
	}
	served := false
	for _, d := range p.static.domains {
		if d.static && d.site == site {
			served = true
			owners = append(owners, d.tenant)
		}
	}
	// One read from disk may name no account.
	if slices.ContainsFunc(owners, func(o string) bool { return o != "" && o != tenant }) {
		return false, ErrSiteOfOtherAccount
	}
	return served, nil
}

// claimStaticVHosts names tenant, known to own site, as the account of the
// vhosts that include its rules. One read from disk names none, and until
// then the site's record does not count as its own.
func (p *Provisioner) claimStaticVHosts(tenant, site string) {
	for _, d := range p.static.domains {
		if d.static && d.site == site {
			d.tenant = tenant
		}
	}
}

// staticRulesLoaded reports whether site's rules file is file and nginx runs
// it.
func (p *Provisioner) staticRulesLoaded(site string, file []byte) (bool, error) {
	if !p.static.reloaded || p.static.unloaded[site] || !p.staticRulesProven(site) {
		return false, nil
	}
	path := p.staticRulesPath(site)
	present, err := regularFile(path)
	if err != nil || !present {
		return false, err
	}
	onDisk, err := os.ReadFile(path) // #nosec G304 -- agent-owned rules file under the static dir, name checked by the caller
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	return bytes.Equal(onDisk, file), nil
}

// switchStatic moves m's links and records the version as live. The rules it
// needs are on disk by then. When the switch fails the record stays, but the
// next pass reads which version is live. The caller holds
// LockConfigMutation.
func (p *Provisioner) switchStatic(m *staticMember) error {
	st := p.staticSiteOf(m.Tenant, m.Site)
	m.before = *st
	// Not the caller's ctx: a switch cut in half is worse than a late one.
	ctx := context.WithoutCancel(m.ctx)
	err := p.runStaticMove(ctx, m, func(ctx context.Context) (err error) {
		m.undo, err = m.Move(ctx)
		return err
	})
	if err != nil {
		err = fmt.Errorf("move the links: %w", err)
		return errors.Join(err, p.undoStaticSwitch(ctx, m, true))
	}
	m.moved = true
	live := m.Live
	p.noteStaticSwitch(m.Tenant, m.Site, &live)
	if m.served && !m.reload {
		st.inForce = m.rules
		p.staticRulesAccepted(m.Tenant, []string{m.Site})
	}
	return nil
}

// undoStaticSwitch puts m's links and record back; unsure tells that the
// links may not be what the record says even so. A read that began before
// may have seen the other version, so the record outranks it.
func (p *Provisioner) undoStaticSwitch(ctx context.Context, m *staticMember, unsure bool) error {
	var err error
	if m.undo != nil {
		if err = p.runStaticMove(ctx, m, m.undo); err != nil {
			unsure = true
			err = fmt.Errorf("put the links back: %w", err)
			slog.Error("static site: putting the links back failed",
				"tenant", m.Tenant, "site", m.Site, "release", m.Live.ID, "error", err)
		}
	}
	m.moved = false
	st := p.staticSiteOf(m.Tenant, m.Site)
	inForce := st.inForce
	*st = m.before
	st.inForce, st.ticket = inForce, p.nextStaticTicket()
	st.reread = st.reread || unsure
	return err
}

// runStaticMove gives one switch or undo of m its time, and has the account
// wait when that was not enough. A panic in it is that member's failure, not
// the group's.
func (p *Provisioner) runStaticMove(ctx context.Context, m *staticMember, move func(context.Context) error) (err error) {
	ctx, cancel := context.WithTimeoutCause(ctx, m.moveTimeout(), errMoveTimeout)
	defer cancel()
	defer func() {
		// The value may hold anything, so it is not shown.
		if recover() != nil {
			err = errors.New("the switch panicked")
		}
		if err != nil && errors.Is(context.Cause(ctx), errMoveTimeout) && !p.static.now().Before(p.static.pauses[m.Tenant].until) {
			pause := p.static.pause(m.Tenant)
			slog.Warn("static site: a switch ran out of time; the account's switches are refused for a while",
				"tenant", m.Tenant, "site", m.Site, "release", m.Live.ID, "pause", pause, "error", err)
		}
	}()
	return move(ctx)
}

// staticPause refuses the switches of an account until a time, see
// staticLinkTimeout.
type staticPause struct {
	length time.Duration
	until  time.Time
}

// pause has tenant's switches wait: a minute, and twice as long each time,
// up to an hour. An hour after a pause ended it starts over; a switch that
// goes well does not, or one between two that hang would keep it short.
func (st *staticState) pause(tenant string) time.Duration {
	now := st.now()
	// Accounts come and go; only the recent ones are kept.
	maps.DeleteFunc(st.pauses, func(_ string, p staticPause) bool { return now.Sub(p.until) >= staticRetryMax })
	length := staticRetryFirst
	if last, ok := st.pauses[tenant]; ok {
		length = min(2*last.length, staticRetryMax)
	}
	st.pauses[tenant] = staticPause{length: length, until: now.Add(length)}
	return length
}

// staticGroup is one hold of the config lock for the members that waited.
type staticGroup struct {
	p *Provisioner
	// ctx is nobody's: one caller that gives up must not stop the others.
	ctx     context.Context
	members []*staticMember
	// checks counts the nginx -t runs, a refused one as two, see
	// staticRecovery.
	checks int
	// postponed is set once a member was left for the next group.
	postponed bool
	// pending is whether a reload was due before the group wrote anything.
	pending bool
}

// runStaticGroups runs group after group, each at its time, until nobody
// waits. At most one runs on a node. It needs no shutdown of its own: the
// calls it works for wait for it, and once they are gone it ends within
// staticReloadPace, having written nothing more.
func (p *Provisioner) runStaticGroups() {
	for {
		wait, more := p.activations.next()
		if !more {
			return
		}
		time.Sleep(wait)
		p.runStaticGroup()
	}
}

// runStaticGroup activates everything that waits.
func (p *Provisioner) runStaticGroup() {
	unlock := LockConfigMutation()
	defer unlock()
	g := &staticGroup{p: p, ctx: context.Background(), members: p.activations.take(), pending: p.reloadPending}
	for _, m := range g.members {
		m.staticPlan = staticPlan{}
	}
	defer func() {
		if recover() != nil {
			// No caller's handler would report it, and it must not end the
			// agent. The value may hold anything, so it is not shown. It
			// may have come after nginx got its reload.
			slog.Error("static site activation panicked", "stack", string(debug.Stack()))
			g.abort(errActivationAbandoned, true)
		}
		// Others waiting for the config lock go first when some are left.
		if g.checks > 0 || g.postponed {
			p.activations.paced()
		}
	}()
	g.run()
}

func (g *staticGroup) run() {
	p := g.p
	latest := map[string]bool{}
	for _, m := range slices.Backward(g.members) {
		switch err := m.ctx.Err(); {
		case err != nil:
			m.answer(err)
		case latest[m.Site]:
			m.answer(ErrActivationSuperseded)
		default:
			latest[m.Site] = true
		}
	}
	var reload, alone []*staticMember
	for _, m := range g.members {
		if m.over {
			continue
		}
		// The node may have changed while m waited.
		if err := p.planStaticActivation(m); err != nil {
			m.answer(err)
		} else if m.reload {
			reload = append(reload, m)
		} else {
			alone = append(alone, m)
		}
	}
	start := time.Now()
	for _, m := range alone {
		if time.Since(start) >= staticGroupBudget {
			g.postpone(m)
			continue
		}
		m.answer(p.switchStatic(m))
	}
	if len(reload) > 0 {
		g.moveAndReload(g.check(reload))
	}
}

func (g *staticGroup) postpone(m *staticMember) {
	g.postponed = true
	g.p.activations.postpone(m)
}

// check writes the members' rules and returns those nginx accepts. They are
// tried together, and one by one when that fails because of a member: the
// refused ones are answered, and those the group has no time left for wait
// for the next. A failure that is no member's doing answers everyone.
func (g *staticGroup) check(members []*staticMember) (accepted []*staticMember) {
	err := g.try(members)
	if err == nil {
		return members
	}
	if len(members) == 1 {
		g.refuse(members[0], err)
		return nil
	}
	if !ownFailure(err) {
		g.abort(err, false)
		return nil
	}
	// The ones nginx named go first, so that the next group is rid of them.
	var named, rest []*staticMember
	for _, m := range members {
		if namesPath(err.Error(), g.p.staticRulesPath(m.Site)) {
			named = append(named, m)
		} else {
			rest = append(rest, m)
		}
	}
	start := time.Now()
	for _, m := range append(named, rest...) {
		if g.checks+2 > staticPassChecks || time.Since(start) >= staticGroupBudget {
			g.postpone(m)
			continue
		}
		switch err := g.try([]*staticMember{m}); {
		case err == nil:
			accepted = append(accepted, m)
		case ownFailure(err):
			g.refuse(m, err)
		default:
			// The node's config is not valid any more: nothing may move.
			g.abort(err, false)
			return nil
		}
	}
	return accepted
}

// try writes the members' rules in one change and checks it. Unless nginx
// accepts them all, the rules from before are back on disk.
func (g *staticGroup) try(members []*staticMember) (err error) {
	p := g.p
	change := p.newChange()
	defer func() { err = errors.Join(err, change.abandon()) }()
	for _, m := range members {
		st := p.staticSiteOf(m.Tenant, m.Site)
		m.unloaded = p.static.unloaded[m.Site]
		if m.accepted, m.acceptedFile, err = p.acceptedRules(st, m.Site); err != nil {
			return fmt.Errorf("%w: %w", errRulesNotWritten, err)
		}
		if _, err := p.tryStaticRules(change, st, m.Site, m.rules); err != nil {
			return fmt.Errorf("%w: %w", errRulesNotWritten, err)
		}
	}
	ctx, cancel := context.WithTimeout(g.ctx, staticCheckTimeout)
	defer cancel()
	g.checks++
	if err := change.Validate(ctx, p.platform); err != nil {
		g.checks++
		return err
	}
	for _, m := range members {
		m.written = true
	}
	p.markReloadPending(true)
	return nil
}

// rulesRefused reports whether err says that nginx refused the rules a try
// wrote: without them it accepts the node's config.
func rulesRefused(err error) bool {
	return errors.Is(err, ErrConfigReverted) && !errors.Is(err, errRecheck)
}

// ownFailure reports whether a try failed because of one of its members.
func ownFailure(err error) bool {
	return rulesRefused(err) || errors.Is(err, errRulesNotWritten) || errors.Is(err, errRulesChanged)
}

// refuse answers a member whose rules were tried alone.
func (g *staticGroup) refuse(m *staticMember, err error) {
	if rulesRefused(err) {
		err = fmt.Errorf("%w: %w", ErrRulesRejected, err)
	}
	m.answer(err)
}

// moveAndReload moves the links of the members whose rules nginx accepted
// and reloads once for all. A member whose links do not move takes its rules
// back; a reload that fails takes everyone back.
func (g *staticGroup) moveAndReload(accepted []*staticMember) {
	p := g.p
	var moved []*staticMember
	start := time.Now()
	for _, m := range accepted {
		if time.Since(start) >= staticMoveBudget {
			if err := g.putBack(m); err != nil {
				m.answer(err)
			} else {
				g.postpone(m)
			}
			continue
		}
		if err := p.switchStatic(m); err != nil {
			m.answer(errors.Join(err, g.putBack(m)))
			continue
		}
		moved = append(moved, m)
	}
	if len(moved) == 0 {
		g.settlePending()
		return
	}
	if p.platform != nil {
		ctx, cancel := context.WithTimeout(g.ctx, staticReloadTimeout)
		defer cancel()
		if err := ReloadNode(ctx, p.platform); err != nil {
			g.abort(fmt.Errorf("nginx reload: %w", err), true)
			return
		}
	}
	p.reloadPending = false
	p.NginxReloaded()
	for _, m := range moved {
		p.staticRulesAccepted(m.Tenant, []string{m.Site})
		m.answer(nil)
	}
}

// putBack replaces m's rules, which nginx accepted but never loaded, with
// those from before. If that fails they stay on disk, valid, until a pass
// replaces them.
func (g *staticGroup) putBack(m *staticMember) error {
	if !m.written {
		return nil
	}
	if err := g.p.putAcceptedRules(m.Site, m.acceptedFile); err != nil {
		return fmt.Errorf("put the rules back: %w", err)
	}
	m.written = false
	g.p.staticSiteOf(m.Tenant, m.Site).inForce = m.accepted
	g.p.static.setUnloaded(m.Site, m.unloaded)
	return nil
}

// settlePending ends a group that loads nothing: a reload is due only if one
// was before, or rules could not be put back.
func (g *staticGroup) settlePending() {
	g.p.reloadPending = g.pending || slices.ContainsFunc(g.members, func(m *staticMember) bool { return m.written })
}

// abort takes back what the members without an answer have on disk and
// answers them with cause. reloadTried is set when nginx may have got a
// reload all the same, and with it rules that are gone from the disk now:
// the next reload settles that, so it is due.
func (g *staticGroup) abort(cause error, reloadTried bool) {
	ctx, cancel := context.WithTimeout(g.ctx, staticUndoBudget)
	defer cancel()
	for _, m := range slices.Backward(g.members) {
		if m.over {
			continue
		}
		err := cause
		if m.moved {
			err = errors.Join(err, g.p.undoStaticSwitch(ctx, m, false))
		}
		written := m.written
		m.answer(errors.Join(err, g.putBack(m)))
		if written && reloadTried {
			g.p.static.setUnloaded(m.Site, true)
		}
	}
	g.settlePending()
	g.p.markReloadPending(reloadTried)
}
