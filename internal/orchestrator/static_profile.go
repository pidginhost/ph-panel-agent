package orchestrator

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

// ErrStaticProfile marks everything a static node refuses. The messages read
// "static node: <account username>: <what does not fit>".
var ErrStaticProfile = errors.New("static node")

// staticStages are the provisioners a static node can have. dns runs only on
// a node that has DNS on.
var staticStages = []string{"system", "web", "dns", "ssl"}

// staticZones returns a copy of t with only the domains that have a zone here:
// those that came with DNS records, which a zone in the panel always has. The
// dns provisioner creates a zone for every domain it is given.
// RemovedDomains stays as it is.
func staticZones(t *provisioner.TenantInfo) *provisioner.TenantInfo {
	out := *t
	out.Domains = slices.DeleteFunc(slices.Clone(t.Domains), func(d provisioner.DomainInfo) bool {
		return len(d.DNSRecords) == 0
	})
	return &out
}

// WithStaticProfile refuses every account that needs more than static
// websites. A refused account is left as it is and the others go on. Removing
// and suspending an account is never refused. Returns the orchestrator for chaining.
func (o *Orchestrator) WithStaticProfile() *Orchestrator {
	o.staticOnly = true
	return o
}

// CheckTenant returns why this node cannot serve t, or nil. A caller that
// saves a change even when provisioning fails calls it before both.
func (o *Orchestrator) CheckTenant(t *agentv1.Tenant) error {
	if o == nil || !o.staticOnly {
		return nil
	}
	return checkStaticTenant(t)
}

// checkStaticTenant returns an ErrStaticProfile that says what of t a static
// node does not serve. It names kinds only: addresses, database names and
// domains are the customer's and end up in logs.
func checkStaticTenant(t *agentv1.Tenant) error {
	var misfits []string
	switch runtime := t.GetRuntime().GetRuntime(); runtime {
	case "static":
	case "":
		misfits = append(misfits, "no runtime")
	default:
		misfits = append(misfits, fmt.Sprintf("runtime %q", runtime))
	}
	for _, part := range []struct {
		count int
		name  string
	}{
		{len(t.GetEmails()), "mailboxes"},
		{len(t.GetForwarders()), "forwarders"},
		{len(t.GetDatabases()), "databases"},
		{len(t.GetDatabaseUsers()), "database users"},
		{len(t.GetCronJobs()), "cron jobs"},
		{len(t.GetSubdomains()), "subdomains"},
	} {
		if part.count > 0 {
			misfits = append(misfits, part.name)
		}
	}
	if slices.ContainsFunc(t.GetDomains(), func(d *agentv1.Domain) bool { return d.GetStaticSite() == nil }) {
		misfits = append(misfits, "a domain without a static site")
	}
	if len(misfits) == 0 {
		return nil
	}
	return staticRefusal(t, strings.Join(misfits, ", "))
}

func staticRefusal(t *agentv1.Tenant, reason string) error {
	account := t.GetUsername()
	if account == "" {
		account = t.GetId()
	}
	return fmt.Errorf("%w: %s: %s", ErrStaticProfile, account, reason)
}

// checkStored is CheckTenant for an account read from the store. A suspended
// one passes: suspending it again keeps its websites closed after a restart.
func (o *Orchestrator) checkStored(t *agentv1.Tenant) error {
	if t.GetStatus() == "suspended" {
		return nil
	}
	return o.CheckTenant(t)
}

// CheckChange decides what of a change to one account this node applies.
// stored is the account before the change, nil if the node does not hold it,
// and desired is the account after it. It returns the account to apply and
// save, or nil if the change is refused as a whole. The error names what was
// refused; it can come with an account, because a suspension always applies.
func (o *Orchestrator) CheckChange(stored, desired *agentv1.Tenant, req *agentv1.ChangeRequest) (*agentv1.Tenant, error) {
	reason := o.CheckTenant(desired)
	if reason == nil {
		return desired, nil
	}
	if stored == nil {
		// An update leaves out what did not change, so the runtime it does
		// not name says nothing about the account.
		if req.GetType() == agentv1.ChangeType_UPDATE && req.GetTenant().GetRuntime() == nil {
			reason = staticRefusal(desired, "the account is not on this node")
		}
		return nil, reason
	}
	switch {
	case req.GetTenant().GetStatus() == "suspended":
		return suspendOnly(stored, desired, reason)
	case req.GetDomain() != nil && req.GetType() == agentv1.ChangeType_DELETE:
		return desired, nil
	}
	return nil, reason
}

// suspendOnly returns stored with its status set to suspended. The error is
// reason with the fields of desired that this leaves out, or nil if there
// are none.
func suspendOnly(stored, desired *agentv1.Tenant, reason error) (*agentv1.Tenant, error) {
	suspended := proto.Clone(stored).(*agentv1.Tenant)
	suspended.Status = "suspended"
	suspended.TrafficPaused = desired.GetTrafficPaused()
	have, want := suspended.ProtoReflect(), desired.ProtoReflect()
	var withheld []string
	fields := want.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if have.Has(field) != want.Has(field) || !have.Get(field).Equal(want.Get(field)) {
			withheld = append(withheld, strings.ReplaceAll(string(field.Name()), "_", " "))
		}
	}
	if len(withheld) == 0 {
		return suspended, nil
	}
	return suspended, fmt.Errorf("%w; suspension only, not applied: %s", reason, strings.Join(withheld, ", "))
}

// Refused holds what of a desired state this node does not apply.
type Refused struct {
	ids  map[string]struct{} // refused as a whole
	errs []error
}

// Has reports whether tenantID was refused as a whole. An account that is
// only suspended is not.
func (r *Refused) Has(tenantID string) bool {
	_, ok := r.ids[tenantID]
	return ok
}

// Report adds one failed row per refusal to result.
func (r *Refused) Report(result *agentv1.SyncResult) {
	for _, err := range r.errs {
		result.Success = false
		result.Results = append(result.Results, refusedRow(err))
	}
}

func (r *Refused) add(err error) {
	slog.Warn("account refused", "error", err)
	r.errs = append(r.errs, err)
}

func refusedRow(err error) *agentv1.ProvisionerResult {
	return &agentv1.ProvisionerResult{Name: "profile", Errors: []string{err.Error()}}
}

// SplitRefused separates what this node cannot serve from desired, which it
// does not change. An account in current that desired suspends stays in the
// returned state, as current has it and suspended. The caller must neither
// apply nor save anything for an id Has reports, and must keep it out of the
// current state it diffs against, where its absence from desired would read
// as a removal.
func (o *Orchestrator) SplitRefused(current, desired *agentv1.DesiredState) (*agentv1.DesiredState, *Refused) {
	refused := &Refused{ids: map[string]struct{}{}}
	if o == nil || !o.staticOnly {
		return desired, refused
	}
	stored := tenantsByID(current)
	suspended := map[string]*agentv1.Tenant{}
	refuse := func(t *agentv1.Tenant, reason error) {
		if have := stored[t.GetId()]; have != nil && t.GetStatus() == "suspended" {
			suspended[t.GetId()], reason = suspendOnly(have, t, reason)
		} else {
			refused.ids[t.GetId()] = struct{}{}
		}
		if reason != nil {
			refused.add(reason)
		}
	}
	for _, t := range desired.GetTenants() {
		if err := o.CheckTenant(t); err != nil {
			refuse(t, err)
		}
	}

	// These accounts keep the domains they have. Another one must not take
	// one over, or both would be stored with it. An account refused for that
	// keeps its own domains in turn, so repeat until none is added.
	for again := true; again; {
		again = false
		kept := map[string]struct{}{}
		for id, t := range stored {
			if refused.Has(id) || suspended[id] != nil {
				maps.Copy(kept, webNames(t))
			}
		}
		for _, t := range desired.GetTenants() {
			if refused.Has(t.GetId()) || suspended[t.GetId()] != nil {
				continue
			}
			own := webNames(stored[t.GetId()])
			for name := range webNames(t) {
				_, taken := kept[name]
				if _, had := own[name]; taken && !had {
					refuse(t, staticRefusal(t, "a domain another account still holds"))
					again = true
					break
				}
			}
		}
	}

	if len(refused.ids) == 0 && len(suspended) == 0 {
		return desired, refused
	}
	accepted := proto.Clone(desired).(*agentv1.DesiredState)
	accepted.Tenants = refused.drop(accepted.Tenants)
	for i, t := range accepted.Tenants {
		if only := suspended[t.GetId()]; only != nil {
			accepted.Tenants[i] = only
		}
	}
	return accepted, refused
}

// webNames are the names the web server answers to for t.
func webNames(t *agentv1.Tenant) map[string]struct{} {
	names := map[string]struct{}{}
	add := func(name string) { names[strings.ToLower(strings.TrimSpace(name))] = struct{}{} }
	for _, d := range t.GetDomains() {
		add(d.GetName())
		for _, alias := range d.GetAliases() {
			add(alias)
		}
	}
	for _, sub := range t.GetSubdomains() {
		add(sub.GetName())
	}
	return names
}

// drop returns tenants without the refused ones.
func (r *Refused) drop(tenants []*agentv1.Tenant) []*agentv1.Tenant {
	kept := make([]*agentv1.Tenant, 0, len(tenants))
	for _, t := range tenants {
		if !r.Has(t.GetId()) {
			kept = append(kept, t)
		}
	}
	return kept
}
