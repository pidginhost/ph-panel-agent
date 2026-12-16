package orchestrator

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// ErrStaticProfile marks everything a static node refuses. The messages read
// "static node: <account username>: <what does not fit>".
var ErrStaticProfile = errors.New("static node")

// staticStages are the provisioners a static node has.
var staticStages = []string{"system", "web", "ssl"}

// WithStaticProfile refuses every account that needs more than static
// websites. A refused account is left as it is and the others go on. Removal
// is never refused. Returns the orchestrator for chaining.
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
	account := t.GetUsername()
	if account == "" {
		account = t.GetId()
	}
	return fmt.Errorf("%w: %s: %s", ErrStaticProfile, account, strings.Join(misfits, ", "))
}

// Refused holds the tenants of a desired state this node cannot serve.
type Refused struct {
	ids  map[string]struct{}
	errs []error
}

// Has reports whether tenantID was refused.
func (r Refused) Has(tenantID string) bool {
	_, ok := r.ids[tenantID]
	return ok
}

// Report adds one failed row per refused tenant to result.
func (r Refused) Report(result *agentv1.SyncResult) {
	for _, err := range r.errs {
		result.Success = false
		result.Results = append(result.Results, refusedRow(err))
	}
}

func refusedRow(err error) *agentv1.ProvisionerResult {
	return &agentv1.ProvisionerResult{Name: "profile", Errors: []string{err.Error()}}
}

// SplitRefused separates the tenants this node cannot serve from desired,
// which it does not change. The caller must neither apply nor save anything
// for a refused id, and must keep the id out of the current state it diffs
// against, where its absence from desired would read as a removal.
func (o *Orchestrator) SplitRefused(desired *agentv1.DesiredState) (*agentv1.DesiredState, Refused) {
	refused := Refused{ids: map[string]struct{}{}}
	for _, t := range desired.GetTenants() {
		if err := o.CheckTenant(t); err != nil {
			slog.Warn("account refused", "error", err)
			refused.ids[t.GetId()] = struct{}{}
			refused.errs = append(refused.errs, err)
		}
	}
	if len(refused.errs) == 0 {
		return desired, refused
	}
	accepted := proto.Clone(desired).(*agentv1.DesiredState)
	accepted.Tenants = refused.drop(accepted.Tenants)
	return accepted, refused
}

// drop returns tenants without the refused ones.
func (r Refused) drop(tenants []*agentv1.Tenant) []*agentv1.Tenant {
	kept := make([]*agentv1.Tenant, 0, len(tenants))
	for _, t := range tenants {
		if !r.Has(t.GetId()) {
			kept = append(kept, t)
		}
	}
	return kept
}
