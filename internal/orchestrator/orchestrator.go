package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/protobuf/encoding/protowire"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

var provisionOrder = []string{"system", "cron", "runtime", "web", "dns", "ssl", "db", "mail"}

// teardownOrder is provisionOrder reversed, except that web runs before
// ssl: ssl deletes the certificate files the tenant's TLS vhosts name, and
// until web removes those vhosts nginx -t fails for every other tenant.
var teardownOrder = []string{"mail", "db", "dns", "web", "ssl", "runtime", "cron", "system"}

// accountStages are the stages that run as the tenant's Linux account or hand
// it resources: cron writes a root cron line that drops to it, runtime maps
// it into the jail, web adds the web server user to its group, ssl writes
// challenge files under its home, and mail delivers into Maildirs it owns.
// The system stage creates that account and proves it belongs to the tenant
// rather than to a host service or an operator login. When the system stage
// fails, or another stage refuses the identity, subsequent account stages
// would act on whatever account the name resolves to, so they are skipped.
// dns and db do not use the Linux account and still converge.
var accountStages = map[string]struct{}{
	"cron": {}, "runtime": {}, "web": {}, "ssl": {}, "mail": {},
}

// chainKind says whether a chain applies the tenant (and so needs the account
// the system stage establishes) or withdraws it.
type chainKind int

const (
	// applyChain is Provision and Resume: later stages act as the account.
	applyChain chainKind = iota
	// withdrawChain is Suspend: stopping processes, removing
	// cron files, and serving a suspension page need no account, and skipping
	// them would leave running a tenant the panel meant to take offline.
	withdrawChain
	// deleteChain also removes home files, which requires an ownership preflight.
	deleteChain
)

// chainFor maps a tenant status to the chain a status-driven pass runs.
func chainFor(status string) chainKind {
	if status == "suspended" {
		return withdrawChain
	}
	return applyChain
}

type Orchestrator struct {
	registry      *provisioner.Registry
	homeBase      string
	defaultLimits provisioner.ResourceLimits
	systemEnabled bool
	webEnabled    bool
	dnsEnabled    bool
	// dbOnly restricts every tenant sync to the db provisioner. Set on
	// Patroni cluster members (db_cluster.role = "member"): the node is a
	// dedicated database member and must never run system/web/ssl/dns/
	// mail/runtime work even if the desired state carries it.
	dbOnly bool
	// dnsOnly refuses all tenant state. Set on a DNS-only node, which serves
	// zones through DNSService and hosts no accounts.
	dnsOnly bool
	// staticOnly refuses accounts that need more than static websites. Set
	// on a node with the static profile.
	staticOnly bool
	// zoneRecord holds, on a static node, the zones it was given.
	zoneRecord *state.Store
}

// errDNSOnlyTenants is returned when tenant state reaches a DNS-only node.
var errDNSOnlyTenants = errors.New("dns-only node does not host tenants")

// New constructs an Orchestrator.
//
// systemEnabled, webEnabled, and dnsEnabled gate whether the matching
// provisioner is required by requiredProvisioners. Each maps to an
// agent-config opt-in (provisioners.system / .web / .dns) so an
// operator can stand up a node that handles only a subset of the
// fleet's responsibilities — e.g. a DNS-only node skips Linux-user
// allocation by setting provisioners.system: "none".
func New(registry *provisioner.Registry, homeBase string, systemEnabled, webEnabled, dnsEnabled bool) *Orchestrator {
	return &Orchestrator{
		registry: registry, homeBase: homeBase,
		systemEnabled: systemEnabled, webEnabled: webEnabled, dnsEnabled: dnsEnabled,
	}
}

// WithDefaultLimits sets node-local fallback resource limits. These are used
// only when the panel desired-state tenant has no ResourceLimits block; a
// panel-supplied limits block remains authoritative, including zero values.
func (o *Orchestrator) WithDefaultLimits(limits provisioner.ResourceLimits) *Orchestrator {
	o.defaultLimits = limits
	return o
}

// WithDBOnlyProfile restricts every sync to the db provisioner. Used on
// Patroni cluster members so a dedicated database node ignores any
// non-db desired state. Returns the orchestrator for chaining.
func (o *Orchestrator) WithDBOnlyProfile() *Orchestrator {
	o.dbOnly = true
	return o
}

// WithDNSOnlyProfile makes every sync, reconcile and database admission that
// carries a tenant fail without running a provisioner. Zone RPCs do not pass
// through the orchestrator and keep working. Returns the orchestrator for
// chaining.
func (o *Orchestrator) WithDNSOnlyProfile() *Orchestrator {
	o.dnsOnly = true
	return o
}

// refuseTenants enforces the DNS-only profile on a desired state.
func (o *Orchestrator) refuseTenants(desired *agentv1.DesiredState) error {
	if o.dnsOnly && len(desired.GetTenants()) > 0 {
		return errDNSOnlyTenants
	}
	return nil
}

func (o *Orchestrator) Sync(ctx context.Context, current, desired *agentv1.DesiredState) (*agentv1.SyncResult, error) {
	desired, refused := o.SplitRefused(current, desired)
	if current != nil && len(refused.ids) > 0 {
		current = &agentv1.DesiredState{Tenants: refused.drop(current.Tenants)}
	}
	result, err := o.SyncChecked(ctx, current, desired)
	if err != nil {
		return nil, err
	}
	refused.Report(result)
	return result, nil
}

// SyncChecked is Sync for a caller that already decided with CheckChange
// what to apply. Every other account is the same in both states, so one that
// this node cannot serve does not fail the change.
func (o *Orchestrator) SyncChecked(ctx context.Context, current, desired *agentv1.DesiredState) (*agentv1.SyncResult, error) {
	return o.syncChecked(ctx, current, desired, nil)
}

func (o *Orchestrator) syncChecked(ctx context.Context, current, desired *agentv1.DesiredState, retry map[string]bool) (*agentv1.SyncResult, error) {
	if err := o.refuseTenants(current); err != nil {
		return nil, err
	}
	if err := o.refuseTenants(desired); err != nil {
		return nil, err
	}
	diff := computeDiff(current, desired, retry)

	var results []*agentv1.ProvisionerResult
	var syncErrors []string

	// Create new tenants
	for _, t := range diff.ToCreate {
		info := o.toTenantInfo(t)
		provResults, err := o.createTenant(ctx, info)
		results = append(results, provResults...)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("provision %s: %v", t.Username, err))
		}
	}

	// Update existing tenants (re-provision to apply config changes)
	currentByID := make(map[string]*agentv1.Tenant)
	if current != nil {
		for _, ct := range current.Tenants {
			currentByID[ct.Id] = ct
		}
	}
	for _, t := range diff.ToUpdate {
		info := o.changedTenantInfo(currentByID[t.Id], t)
		if currentByID[t.Id].Status == creatingSuspended {
			provResults, err := o.createTenant(ctx, info)
			results = append(results, provResults...)
			if err != nil {
				syncErrors = append(syncErrors, fmt.Sprintf("retry creation %s: %v", t.Username, err))
			}
			continue
		}
		provResults, err := o.runProvisionersInOrder(ctx, info, chainFor(t.Status), func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
			// Status-driven, matching Reconcile: a config/branding UPDATE that
			// does not change status must NOT re-provision the active vhost for
			// a tenant that is meant to be suspended — otherwise a branding
			// re-push (or any domain/email/cron change) silently un-suspends it,
			// leaving the panel's "suspended" intent and the physical vhost out
			// of lockstep. Suspend() is idempotent and re-renders the (branded)
			// 503 page with the updated branding.
			if t.Status == "suspended" {
				return p.Suspend(ctx, ti)
			}
			return p.Provision(ctx, ti) // Provision is idempotent
		})
		results = append(results, provResults...)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("update %s: %v", t.Username, err))
		}
	}

	// Resume suspended tenants
	for _, t := range diff.ToResume {
		info := o.changedTenantInfo(currentByID[t.Id], t)
		provResults, err := o.runProvisionersInOrder(ctx, info, applyChain, func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
			return p.Resume(ctx, ti)
		})
		results = append(results, provResults...)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("resume %s: %v", t.Username, err))
		}
	}

	// Suspend tenants
	for _, t := range diff.ToSuspend {
		info := o.changedTenantInfo(currentByID[t.Id], t)
		provResults, err := o.runProvisionersInOrder(ctx, info, withdrawChain, func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
			return p.Suspend(ctx, ti)
		})
		results = append(results, provResults...)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("suspend %s: %v", t.Username, err))
		}
	}

	// Delete tenants. Teardown runs in reverse creation order (see
	// teardownOrder) so no provisioner deprovisions a resource a
	// later-created one still depends on (the Linux user outlives runtime
	// processes and web configs referencing it).
	for _, t := range diff.ToDelete {
		info := o.toTenantInfo(t)
		provResults, err := o.runProvisionersInReverseOrder(ctx, info, func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
			return p.Deprovision(ctx, ti)
		})
		results = append(results, provResults...)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("deprovision %s: %v", t.Username, err))
		}
	}

	return &agentv1.SyncResult{
		Success: len(syncErrors) == 0 && allResultsSucceeded(results),
		Results: results,
	}, nil
}

// A suspended account needs its system identity, zones and databases.
// Publish only suspended vhosts and mail settings. Never launch a runtime
// or install a cron job, even briefly, before the withdrawal pass.
func (o *Orchestrator) createTenant(ctx context.Context, info *provisioner.TenantInfo) ([]*agentv1.ProvisionerResult, error) {
	order := provisionOrder
	if info.Status == "suspended" {
		order = []string{"system", "dns", "db"}
	}
	results, err := o.runProvisioners(ctx, info, func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
		return p.Provision(ctx, ti)
	}, order, applyChain)
	if info.Status != "suspended" {
		return results, err
	}
	withdrawn, withdrawErr := o.runProvisionersInOrder(ctx, info, withdrawChain, func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
		return p.Suspend(ctx, ti)
	})
	return append(results, withdrawn...), errors.Join(err, withdrawErr)
}

// checkDatabases refuses a tenant whose databases another one records. A
// static node runs no database stage, and leftovers in its state must not
// keep it from suspending an account.
func (o *Orchestrator) checkDatabases(t *agentv1.Tenant, holdings *db.Holdings) error {
	if o.staticOnly {
		return nil
	}
	_, err := db.CheckTenantChange(t.Id, databaseTenantInfo(t), databaseTenantInfo(t), holdings)
	return err
}

// Reconcile re-applies the stored desired state to fix drift.
// Active tenants are re-provisioned; suspended tenants are re-suspended.
// Provisioners are idempotent, so unchanged state results in no-ops.
//
// Reconcile takes no locks. The caller must hold the tenant lock
// (state.Store.TenantLocks) of every tenant in desired and pass entries it
// read under those locks.
func (o *Orchestrator) Reconcile(ctx context.Context, desired *agentv1.DesiredState) (*agentv1.SyncResult, error) {
	return o.reconcile(ctx, desired, func(*agentv1.Tenant) bool { return true })
}

// ReconcileTenant re-applies only tenantID's entry in desired. The rest of
// desired is context for the database ownership check, which must see every
// tenant's names. The caller holds tenantID's lock and read desired under
// it; the drift reconciler works this way one tenant at a time. A tenant
// missing from desired reconciles nothing. One this node cannot serve is
// returned as an error, so the caller reports the reason.
func (o *Orchestrator) ReconcileTenant(ctx context.Context, desired *agentv1.DesiredState, tenantID string) (*agentv1.SyncResult, error) {
	for _, t := range desired.GetTenants() {
		if t.GetId() != tenantID || t.GetStatus() == Removing {
			continue
		}
		// reconcile checks again: there the reason is one failed row of a
		// full pass, here it is the error the caller reports.
		if err := o.checkStored(t); err != nil {
			return nil, err
		}
	}
	return o.reconcile(ctx, desired, func(t *agentv1.Tenant) bool { return t.GetId() == tenantID })
}

func (o *Orchestrator) reconcile(ctx context.Context, desired *agentv1.DesiredState, apply func(*agentv1.Tenant) bool) (*agentv1.SyncResult, error) {
	if err := o.refuseTenants(desired); err != nil {
		return nil, err
	}
	var results []*agentv1.ProvisionerResult
	var syncErrors []string

	ctx = provisioner.WithKeptSites(ctx, keptSites(tenantsByID(desired), nil, nil))
	holdings := DatabaseHoldings(desired)
	for _, t := range desired.Tenants {
		if !apply(t) || t.GetStatus() == Removing {
			continue
		}
		if err := o.checkStored(t); err != nil {
			syncErrors = append(syncErrors, err.Error())
			results = append(results, refusedRow(err))
			continue
		}
		if err := o.checkDatabases(t, holdings); err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("database ownership for %s: %v", t.Id, err))
			results = append(results, &agentv1.ProvisionerResult{Name: "db", Errors: []string{err.Error()}})
			continue
		}
		info := o.toTenantInfo(t)
		// Reconcile starts from the state already stored as desired. Give
		// database engines that same snapshot as previous state so their
		// change reporting can distinguish an idempotent re-apply from a
		// desired grant or owner change.
		info.PreviousDatabases = databaseInfosFromProto(t.Databases)
		info.PreviousDatabaseUsers = databaseUserInfosFromProto(t.DatabaseUsers)

		var fn provisionFunc
		switch t.Status {
		case "suspended":
			fn = func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
				return p.Suspend(ctx, ti)
			}
		default: // "active" or any other status
			fn = func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error) {
				return p.Provision(ctx, ti)
			}
		}

		provResults, err := o.runProvisionersInOrder(ctx, info, chainFor(t.Status), fn)
		results = append(results, provResults...)
		if err != nil {
			syncErrors = append(syncErrors, fmt.Sprintf("reconcile %s: %v", t.Username, err))
		}
	}

	return &agentv1.SyncResult{
		Success: len(syncErrors) == 0 && allResultsSucceeded(results),
		Results: results,
	}, nil
}

// allResultsSucceeded reports true when every per-provisioner
// result reached Success=true. The aggregate `SyncResult.Success`
// rolls in per-provisioner outcomes because runProvisionersInOrder
// intentionally does NOT abort the chain on a single failure (each
// provisioner is idempotent + self-contained, so one failing must
// not block independent stages; account stages need system, and SSL needs
// web. Skipped stages are reported as failed rows). Without this
// check a failing provisioner would surface only on the per-result row
// while the aggregate said "Success", which silently misled the panel
// about the overall sync state.
func allResultsSucceeded(results []*agentv1.ProvisionerResult) bool {
	for _, r := range results {
		if r != nil && !r.Success {
			return false
		}
	}
	return true
}

type provisionFunc func(p provisioner.Provisioner, ctx context.Context, ti *provisioner.TenantInfo) (*provisioner.Result, error)

func (o *Orchestrator) runProvisionersInOrder(ctx context.Context, tenant *provisioner.TenantInfo, kind chainKind, fn provisionFunc) ([]*agentv1.ProvisionerResult, error) {
	return o.runProvisioners(ctx, tenant, fn, provisionOrder, kind)
}

// runProvisionersInReverseOrder is the teardown counterpart: same
// registry gating, but the chain runs teardownOrder, mail -> ... -> system.
func (o *Orchestrator) runProvisionersInReverseOrder(ctx context.Context, tenant *provisioner.TenantInfo, fn provisionFunc) ([]*agentv1.ProvisionerResult, error) {
	return o.runProvisioners(ctx, tenant, fn, teardownOrder, deleteChain)
}

func (o *Orchestrator) runProvisioners(ctx context.Context, tenant *provisioner.TenantInfo, fn provisionFunc, order []string, kind chainKind) ([]*agentv1.ProvisionerResult, error) {
	var results []*agentv1.ProvisionerResult

	required := requiredProvisioners(tenant, o.systemEnabled, o.webEnabled, o.dnsEnabled)
	// A failed issuance has no cert and may outlive the last SSL-enabled
	// domain. Keep its cleanup reachable on pushes, reconciliation and delete.
	if o.webEnabled && !o.dbOnly {
		if p, err := o.registry.Get("ssl"); err == nil {
			if history, ok := p.(interface{ HasACMEIssueFailures(string) (bool, error) }); ok {
				hasState, err := history.HasACMEIssueFailures(tenant.ID)
				if err != nil {
					return nil, fmt.Errorf("check issuance backoff for %s: %w", tenant.ID, err)
				}
				if hasState {
					required = append(required, "ssl")
				}
			}
		}
	}
	// Mail cleanup remains necessary after the last email/forwarder has
	// left desired state, including when an earlier mail pass was skipped.
	// Consult only a registered provisioner; mail-disabled nodes stay inert.
	if !o.dbOnly {
		if p, err := o.registry.Get("mail"); err == nil {
			if history, ok := p.(interface{ HasMailState(string) (bool, error) }); ok {
				hasState, err := history.HasMailState(tenant.Username)
				if err != nil {
					return nil, fmt.Errorf("check mail state for %s: %w", tenant.Username, err)
				}
				if hasState {
					required = append(required, "mail")
				}
			}
		}
	}
	if o.dbOnly {
		// db-only profile (Patroni cluster member): whitelist db, drop
		// everything else. Intersect rather than hardcode {"db"} so a
		// tenant with no db resources runs nothing instead of forcing a
		// db run that has no work.
		filtered := required[:0:0]
		for _, name := range required {
			if name == "db" {
				filtered = append(filtered, name)
			}
		}
		required = filtered
	}
	if o.staticOnly {
		// Any other stage would only clean up mail, databases, cron or a
		// runtime this node never ran. Asking for it would make an account
		// that lists them impossible to remove or suspend.
		required = slices.DeleteFunc(required, func(name string) bool {
			return !slices.Contains(staticStages, name)
		})
	}
	requiredSet := make(map[string]struct{}, len(required))
	for _, name := range required {
		requiredSet[name] = struct{}{}
	}

	var missing []string
	for _, name := range required {
		if _, err := o.registry.Get(name); err != nil {
			missing = append(missing, name)
			results = append(results, &agentv1.ProvisionerResult{
				Name:    name,
				Success: false,
				Errors:  []string{"required provisioner is not registered"},
			})
		}
	}
	if len(missing) > 0 {
		return results, fmt.Errorf("missing required provisioners: %s", strings.Join(missing, ", "))
	}

	// identityErr records a failed system stage or any subsequent identity
	// refusal. On a split-role host web may be the first stage to resolve IDs.
	var identityErr error
	if kind == applyChain {
		// Reserved names remain forbidden on split-role hosts without system.
		identityErr = platform.ValidateUsername(tenant.Username)
	}
	for _, name := range order {
		if _, ok := requiredSet[name]; !ok {
			continue
		}
		stageErr := identityErr
		if kind == deleteChain && name == "mail" {
			// Unlike cron/runtime/web/ssl cleanup, mail teardown removes files
			// under HomeDir. Prove ownership before reaching that stage, even
			// though the destructive system stage must remain last.
			stageErr = o.verifyHomeCleanup(ctx, tenant)
		}
		if _, dependsOnAccount := accountStages[name]; dependsOnAccount && stageErr != nil {
			slog.Error("provisioner skipped: tenant system account not established",
				"provisioner", name, "tenant", tenant.Username, "error", stageErr)
			results = append(results, &agentv1.ProvisionerResult{
				Name:    name,
				Success: false,
				Errors:  []string{fmt.Sprintf("skipped: tenant system account not established: %v", stageErr)},
			})
			continue
		}
		// A failed web pass may have restored vhosts that still need their
		// certificates. SSL must neither delete those nor rewrite that config.
		if name == "ssl" && slices.ContainsFunc(results, func(result *agentv1.ProvisionerResult) bool {
			return result.Name == "web" && !result.Success
		}) {
			results = append(results, &agentv1.ProvisionerResult{
				Name: name, Success: false, Errors: []string{"skipped: web stage failed"},
			})
			continue
		}
		p, _ := o.registry.Get(name)

		target, run := tenant, fn
		if name == "dns" {
			target = dnsTenant(ctx, tenant, kind)
			if o.staticOnly {
				run = o.staticDNSStage(kind, fn)
			}
		}
		result, err := run(p, ctx, target)
		pr := &agentv1.ProvisionerResult{
			Name:    name,
			Success: err == nil,
		}
		if result != nil {
			pr.Changed = int32(result.Changed) // #nosec G115 -- Changed is count of sub-resources; bounded by tenant resource count, fits in int32
		}
		if err != nil {
			// Don't abort the chain — each provisioner is
			// idempotent and self-contained, so one failing (e.g.
			// DNS rejecting a zone seed because of a Knot
			// semantic check) shouldn't stop SSL / DB / mail
			// from running. The aggregate Sync still reports
			// Success=false because pr.Success=false; callers
			// inspect per-provisioner results to see the real
			// shape. Caught 2026-05-01 when a Knot zone seeding
			// failure was preventing ACME issuance for every
			// tenant on the node. Identity failures in an apply chain
			// and SSL's web prerequisite are the exceptions.
			pr.Errors = []string{err.Error()}
			slog.Error("provisioner failed", "provisioner", name, "tenant", tenant.Username, "error", err)
			results = append(results, pr)
			if kind == applyChain && (name == "system" || errors.Is(err, platform.ErrUnsafeTenantIdentity)) {
				identityErr = err
			}
			continue
		}
		results = append(results, pr)
	}

	return results, nil
}

// tenantTeardownVerifier is implemented by the system provisioner. Keeping
// verification separate preserves reverse dependency order during deletion.
type tenantTeardownVerifier interface {
	VerifyDeprovision(context.Context, *provisioner.TenantInfo) error
}

func (o *Orchestrator) verifyHomeCleanup(ctx context.Context, tenant *provisioner.TenantInfo) error {
	if !o.systemEnabled {
		return fmt.Errorf("home cleanup requires the system provisioner")
	}
	p, err := o.registry.Get("system")
	if err != nil {
		return err
	}
	verifier, ok := p.(tenantTeardownVerifier)
	if !ok {
		return fmt.Errorf("system provisioner cannot verify home cleanup")
	}
	return verifier.VerifyDeprovision(ctx, tenant)
}

func (o *Orchestrator) toTenantInfo(t *agentv1.Tenant) *provisioner.TenantInfo {
	info := &provisioner.TenantInfo{
		ID:            t.Id,
		Username:      t.Username,
		Status:        t.Status,
		TrafficPaused: t.Status == "suspended" && t.GetTrafficPaused(),
		HomeDir:       filepath.Join(o.homeBase, t.Username),
		Limits:        o.defaultLimits,
		Revisions:     StaticRevisions(t),
	}

	if t.Limits != nil {
		info.Limits = provisioner.ResourceLimits{
			CPUQuotaUS:          t.Limits.CpuQuotaUs,
			CPUPeriodUS:         t.Limits.CpuPeriodUs,
			MemoryMaxBytes:      t.Limits.MemoryMaxBytes,
			RedisMaxMemoryBytes: t.Limits.RedisMaxMemoryBytes,
			PageCacheMaxBytes:   t.Limits.PageCacheMaxBytes,
			IOReadBPS:           t.Limits.IoReadBps,
			IOWriteBPS:          t.Limits.IoWriteBps,
			PidsMax:             t.Limits.PidsMax,
			DiskQuotaBytes:      t.Limits.DiskQuotaBytes,
			BandwidthKBps:       t.Limits.BandwidthKbps,
			OutboundMailPerHour: t.Limits.OutboundMailPerHour,
			InodesSoft:          t.Limits.InodesSoft,
			InodesHard:          t.Limits.InodesHard,
			IOReadIOPS:          t.Limits.IoReadIops,
			IOWriteIOPS:         t.Limits.IoWriteIops,
			MaxEntryProcs:       t.Limits.MaxEntryProcs,
		}
	}
	if t.SpamPolicy != nil {
		info.SpamPolicy = provisioner.MailSpamPolicy{
			Mode:           mailSpamMode(t.SpamPolicy.Mode),
			SubjectPrefix:  t.SpamPolicy.SubjectPrefix,
			Allowlist:      append([]string(nil), t.SpamPolicy.Allowlist...),
			Blocklist:      append([]string(nil), t.SpamPolicy.Blocklist...),
			ScoreThreshold: t.SpamPolicy.ScoreThreshold,
		}
	}

	if t.Branding != nil {
		info.Branding = &provisioner.TenantBranding{
			BrandName:    t.Branding.BrandName,
			LogoURL:      t.Branding.LogoUrl,
			PrimaryColor: t.Branding.PrimaryColor,
			ContactEmail: t.Branding.ContactEmail,
			ContactURL:   t.Branding.ContactUrl,
		}
	}

	if a := t.GetAddresses(); len(a.GetIps()) > 0 {
		// Entry points refuse invalid addresses, so an error here means a
		// stored state from outside them; the account keeps the shared IP.
		addrs, err := provisioner.ParseTenantAddresses(a.GetIps(), a.GetHeloName(), a.GetDefaultDomain())
		if err != nil {
			slog.Error("ignoring dedicated addresses", "tenant", t.Id, "error", err)
		} else {
			info.Addresses = addrs
		}
	}

	if t.Runtime != nil {
		info.Runtime = provisioner.RuntimeInfo{
			Runtime:    t.Runtime.Runtime,
			Version:    t.Runtime.Version,
			Entrypoint: t.Runtime.Entrypoint,
			Env:        t.Runtime.Env,
			Settings:   t.Runtime.Settings,
		}
	}

	for _, d := range t.Domains {
		di := provisioner.DomainInfo{
			Name:           d.Name,
			DocumentRoot:   d.DocumentRoot,
			SSLEnabled:     d.SslEnabled,
			MailRouting:    mailRouting(d.MailRouting),
			MailUnverified: d.GetMailUnverified(),
			Aliases:        d.Aliases,
			MTASTSMode:     d.GetMtaStsMode(),
		}
		for _, redirect := range d.Redirects {
			di.Redirects = append(di.Redirects, provisioner.HTTPRedirectInfo{
				SourcePath:   redirect.SourcePath,
				TargetURL:    redirect.TargetUrl,
				StatusCode:   redirect.StatusCode,
				PreservePath: redirect.PreservePath,
			})
		}
		for _, protected := range d.ProtectedDirectories {
			pi := provisioner.ProtectedDirectoryInfo{
				Path:  protected.Path,
				Realm: protected.Realm,
			}
			for _, user := range protected.Users {
				pi.Users = append(pi.Users, provisioner.ProtectedDirectoryUserInfo{
					Username:     user.Username,
					PasswordHash: user.PasswordHash,
				})
			}
			di.ProtectedDirs = append(di.ProtectedDirs, pi)
		}
		for _, page := range d.ErrorPages {
			di.ErrorPages = append(di.ErrorPages, provisioner.ErrorPageInfo{
				StatusCode: page.StatusCode,
				Content:    page.Content,
			})
		}
		if hp := d.GetHotlinkProtection(); hp != nil {
			di.HotlinkProtection = &provisioner.HotlinkProtectionInfo{
				Enabled:             hp.Enabled,
				AllowedHosts:        hp.AllowedHosts,
				ProtectedExtensions: hp.ProtectedExtensions,
				AllowEmptyReferer:   hp.AllowEmptyReferer,
				RedirectURL:         hp.RedirectUrl,
			}
		}
		for _, rule := range d.IpAccessRules {
			di.IPAccessRules = append(di.IPAccessRules, provisioner.IPAccessRuleInfo{
				CIDR:   rule.Cidr,
				Action: rule.Action,
			})
		}
		di.DirectoryIndexMode = d.GetDirectoryIndexMode()
		di.PHPVersion = d.GetPhpVersion()
		di.WAFMode = d.GetWafMode()
		di.PageCache = d.GetPageCache()
		di.SOAMName = d.GetSoaMname()
		if site := d.GetStaticSite(); site != nil {
			di.StaticSite = &provisioner.StaticSiteInfo{
				SPAMode:     site.GetSpaMode(),
				ReleaseID:   site.GetReleaseId(),
				Site:        site.GetSite(),
				Placeholder: site.GetPlaceholder(),
			}
		}
		di.CanonicalName = domainCanonicalName(d)
		di.SiteRules = siteRulesInfo(d.GetSiteRules())
		for _, rule := range d.DirectoryIndexRules {
			di.DirectoryIndexRules = append(di.DirectoryIndexRules, provisioner.DirectoryIndexRuleInfo{
				Path: rule.Path,
				Mode: rule.Mode,
			})
		}
		if d.Ssl != nil {
			di.CustomCert = d.Ssl.CustomCert
			di.CustomKey = d.Ssl.CustomKey
		}
		for _, r := range d.DnsRecords {
			di.DNSRecords = append(di.DNSRecords, provisioner.DNSRecord{
				Name: r.Name,
				Type: r.Type,
				Data: r.Data,
				TTL:  r.Ttl,
			})
		}
		info.Domains = append(info.Domains, di)
	}

	for _, db := range t.Databases {
		info.Databases = append(info.Databases, provisioner.DatabaseInfo{
			Name: db.Name, Engine: db.Engine, Username: db.Username, Password: db.Password,
		})
	}
	for _, user := range t.DatabaseUsers {
		info.DatabaseUsers = append(info.DatabaseUsers, databaseUserInfoFromProto(user))
	}
	for _, e := range t.Emails {
		info.Emails = append(info.Emails, provisioner.EmailInfo{
			Address:              e.Address,
			PasswordHash:         e.PasswordHash,
			QuotaBytes:           e.QuotaBytes,
			AutoresponderEnabled: e.AutoresponderEnabled,
			AutoresponderSubject: e.AutoresponderSubject,
			AutoresponderBody:    e.AutoresponderBody,
			Filters:              mailFiltersFromProto(e.Filters),
			LoginSuspended:       e.LoginSuspended,
			IncomingSuspended:    e.IncomingSuspended,
			OutgoingSuspended:    e.OutgoingSuspended,
		})
	}
	for _, s := range t.Subdomains {
		si := provisioner.SubdomainInfo{
			Name:         s.Name,
			DocumentRoot: s.DocumentRoot,
			SSLEnabled:   s.SslEnabled,
		}
		if s.Ssl != nil {
			si.CustomCert = s.Ssl.CustomCert
			si.CustomKey = s.Ssl.CustomKey
		}
		info.Subdomains = append(info.Subdomains, si)
	}
	for _, f := range t.Forwarders {
		info.Forwarders = append(info.Forwarders, provisioner.EmailForwarderInfo{
			Source:      f.Source,
			Destination: f.Destination,
		})
	}
	for _, j := range t.CronJobs {
		info.CronJobs = append(info.CronJobs, provisioner.CronJobInfo{
			ID:       j.Id,
			Schedule: j.Schedule,
			Command:  j.Command,
			Comment:  j.Comment,
			Enabled:  j.Enabled,
		})
	}

	return info
}

func mailFiltersFromProto(filters []*agentv1.MailFilter) []provisioner.MailFilterInfo {
	out := make([]provisioner.MailFilterInfo, 0, len(filters))
	for _, filter := range filters {
		if filter == nil {
			continue
		}
		out = append(out, provisioner.MailFilterInfo{
			ID:          filter.Id,
			Name:        filter.Name,
			Enabled:     filter.Enabled,
			Field:       filter.Field,
			Operator:    filter.Operator,
			Value:       filter.Value,
			Action:      filter.Action,
			Destination: filter.Destination,
		})
	}
	return out
}

func mailRouting(routing agentv1.MailRouting) string {
	switch routing {
	case agentv1.MailRouting_MAIL_ROUTING_REMOTE:
		return provisioner.MailRoutingRemote
	case agentv1.MailRouting_MAIL_ROUTING_LOCAL:
		return provisioner.MailRoutingLocal
	default:
		return ""
	}
}

func mailSpamMode(mode agentv1.MailSpamFilterMode) string {
	switch mode {
	case agentv1.MailSpamFilterMode_MAIL_SPAM_FILTER_MODE_STRICT:
		return provisioner.MailSpamModeStrict
	case agentv1.MailSpamFilterMode_MAIL_SPAM_FILTER_MODE_RELAXED:
		return provisioner.MailSpamModeRelaxed
	case agentv1.MailSpamFilterMode_MAIL_SPAM_FILTER_MODE_STANDARD:
		return provisioner.MailSpamModeStandard
	default:
		return ""
	}
}

// changedTenantInfo is desired's TenantInfo plus what it dropped since
// current, so provisioners can clean up stale configs. Removals are carried
// whatever the status: a suspend, resume or suspended update pass is the only
// pass that sees them, and the change is reported done afterwards.
func (o *Orchestrator) changedTenantInfo(current, desired *agentv1.Tenant) *provisioner.TenantInfo {
	info := o.toTenantInfo(desired)
	if current == nil {
		return info
	}
	info.PreviousDatabases = databaseInfosFromProto(current.Databases)
	info.PreviousDatabaseUsers = databaseUserInfosFromProto(current.DatabaseUsers)
	info.RemovedDomains = o.computeRemovedDomains(current, desired)
	info.RemovedDatabases = o.computeRemovedDatabases(current, desired)
	info.RemovedDatabaseUsers = o.computeRemovedDatabaseUsers(current, desired)
	info.RemovedEmails = o.computeRemovedEmails(current, desired)
	info.RemovedSubdomains = o.computeRemovedSubdomains(current, desired)
	info.RemovedForwarders = o.computeRemovedForwarders(current, desired)
	info.RemovedCronJobs = o.computeRemovedCronJobs(current, desired)
	return info
}

func (o *Orchestrator) computeRemovedDomains(current, desired *agentv1.Tenant) []provisioner.DomainInfo {
	desiredNames := make(map[string]bool)
	for _, d := range desired.Domains {
		desiredNames[d.Name] = true
	}
	var removed []provisioner.DomainInfo
	for _, d := range current.Domains {
		if !desiredNames[d.Name] {
			removed = append(removed, provisioner.DomainInfo{
				Name:       d.Name,
				SSLEnabled: d.SslEnabled,
			})
		}
	}
	return removed
}

func (o *Orchestrator) computeRemovedDatabases(current, desired *agentv1.Tenant) []provisioner.DatabaseInfo {
	desiredNames := make(map[string]bool)
	for _, db := range desired.Databases {
		desiredNames[db.Name] = true
	}
	var removed []provisioner.DatabaseInfo
	for _, db := range current.Databases {
		if !desiredNames[db.Name] {
			removed = append(removed, provisioner.DatabaseInfo{
				Name: db.Name, Engine: db.Engine, Username: db.Username,
			})
		}
	}
	return removed
}

func (o *Orchestrator) computeRemovedDatabaseUsers(current, desired *agentv1.Tenant) []provisioner.DatabaseUserInfo {
	desiredUsers := make(map[string]bool)
	for _, user := range desired.DatabaseUsers {
		desiredUsers[user.Engine+":"+user.Username] = true
	}
	var removed []provisioner.DatabaseUserInfo
	for _, user := range current.DatabaseUsers {
		if !desiredUsers[user.Engine+":"+user.Username] {
			removed = append(removed, databaseUserInfoFromProto(user))
		}
	}
	return removed
}

func (o *Orchestrator) computeRemovedEmails(current, desired *agentv1.Tenant) []provisioner.EmailInfo {
	desiredAddrs := make(map[string]bool)
	for _, e := range desired.Emails {
		desiredAddrs[e.Address] = true
	}
	var removed []provisioner.EmailInfo
	for _, e := range current.Emails {
		if !desiredAddrs[e.Address] {
			removed = append(removed, provisioner.EmailInfo{Address: e.Address})
		}
	}
	return removed
}

func (o *Orchestrator) computeRemovedSubdomains(current, desired *agentv1.Tenant) []provisioner.SubdomainInfo {
	desiredNames := make(map[string]bool)
	for _, s := range desired.Subdomains {
		desiredNames[s.Name] = true
	}
	var removed []provisioner.SubdomainInfo
	for _, s := range current.Subdomains {
		if !desiredNames[s.Name] {
			removed = append(removed, provisioner.SubdomainInfo{
				Name:       s.Name,
				SSLEnabled: s.SslEnabled,
			})
		}
	}
	return removed
}

// computeRemovedForwarders keys forwarders by source and destination, as
// ApplyChange does: removing one destination of a source is a removal even
// while the source keeps others.
func (o *Orchestrator) computeRemovedForwarders(current, desired *agentv1.Tenant) []provisioner.EmailForwarderInfo {
	desiredPairs := make(map[[2]string]bool)
	for _, f := range desired.Forwarders {
		desiredPairs[[2]string{strings.ToLower(f.Source), f.Destination}] = true
	}
	var removed []provisioner.EmailForwarderInfo
	for _, f := range current.Forwarders {
		if !desiredPairs[[2]string{strings.ToLower(f.Source), f.Destination}] {
			removed = append(removed, provisioner.EmailForwarderInfo{Source: f.Source, Destination: f.Destination})
		}
	}
	return removed
}

func (o *Orchestrator) computeRemovedCronJobs(current, desired *agentv1.Tenant) []provisioner.CronJobInfo {
	desiredIDs := make(map[string]bool)
	for _, j := range desired.CronJobs {
		desiredIDs[j.Id] = true
	}
	var removed []provisioner.CronJobInfo
	for _, j := range current.CronJobs {
		if !desiredIDs[j.Id] {
			removed = append(removed, provisioner.CronJobInfo{
				ID:       j.Id,
				Schedule: j.Schedule,
				Command:  j.Command,
				Comment:  j.Comment,
				Enabled:  j.Enabled,
			})
		}
	}
	return removed
}

func requiredProvisioners(tenant *provisioner.TenantInfo, systemEnabled, webEnabled, dnsEnabled bool) []string {
	var required []string
	if systemEnabled {
		required = append(required, "system")
	}

	if systemEnabled && (len(tenant.CronJobs) > 0 || len(tenant.RemovedCronJobs) > 0) {
		required = append(required, "cron")
	}

	if systemEnabled && tenant.Runtime.Runtime != "" && tenant.Runtime.Runtime != "static" {
		required = append(required, "runtime")
	}
	hasSubdomains := len(tenant.Subdomains) > 0 || len(tenant.RemovedSubdomains) > 0
	if len(tenant.Domains) > 0 || len(tenant.RemovedDomains) > 0 || hasSubdomains {
		// Web, dns, and ssl are all opt-in — a node in the fleet may
		// run any subset (e.g. a DNS-only node has dns but not web).
		// The orchestrator must not mandate a provisioner the operator
		// has not configured; without this gate, agents with
		// provisioners.web="" reject every Domain CREATE/UPDATE.
		if webEnabled {
			required = append(required, "web")
		}
		if dnsEnabled {
			required = append(required, "dns")
		}
		if webEnabled && tenantNeedsSSL(tenant) {
			required = append(required, "ssl")
		}
	}
	if len(tenant.Databases) > 0 || len(tenant.RemovedDatabases) > 0 ||
		len(tenant.DatabaseUsers) > 0 || len(tenant.RemovedDatabaseUsers) > 0 {
		required = append(required, "db")
	}
	if len(tenant.Emails) > 0 || len(tenant.RemovedEmails) > 0 ||
		len(tenant.Forwarders) > 0 || len(tenant.RemovedForwarders) > 0 {
		required = append(required, "mail")
	}

	return required
}

func tenantNeedsSSL(tenant *provisioner.TenantInfo) bool {
	for _, domain := range tenant.Domains {
		if domain.SSLEnabled {
			return true
		}
	}
	for _, domain := range tenant.RemovedDomains {
		if domain.SSLEnabled {
			return true
		}
	}
	for _, sub := range tenant.Subdomains {
		if sub.SSLEnabled {
			return true
		}
	}
	for _, sub := range tenant.RemovedSubdomains {
		if sub.SSLEnabled {
			return true
		}
	}
	return false
}

func databaseInfosFromProto(dbs []*agentv1.Database) []provisioner.DatabaseInfo {
	out := make([]provisioner.DatabaseInfo, 0, len(dbs))
	for _, db := range dbs {
		out = append(out, provisioner.DatabaseInfo{
			Name: db.Name, Engine: db.Engine, Username: db.Username, Password: db.Password,
		})
	}
	return out
}

func databaseUserInfosFromProto(users []*agentv1.DatabaseUser) []provisioner.DatabaseUserInfo {
	out := make([]provisioner.DatabaseUserInfo, 0, len(users))
	for _, user := range users {
		out = append(out, databaseUserInfoFromProto(user))
	}
	return out
}

func databaseUserInfoFromProto(user *agentv1.DatabaseUser) provisioner.DatabaseUserInfo {
	info := provisioner.DatabaseUserInfo{
		Username: user.GetUsername(),
		Engine:   user.GetEngine(),
		Password: user.GetPassword(),
	}
	for _, grant := range user.GetGrants() {
		info.Grants = append(info.Grants, provisioner.DatabaseGrantInfo{
			DatabaseName: grant.GetDatabaseName(),
			Privileges:   append([]string(nil), grant.GetPrivileges()...),
		})
	}
	return info
}

// siteRulesInfo copies a domain's own rules out of the panel's message.
func siteRulesInfo(r *agentv1.SiteRules) provisioner.SiteRulesInfo {
	info := provisioner.SiteRulesInfo{
		DenyPaths:  r.GetDenyPaths(),
		AssetCache: r.GetAssetCache(),
	}
	for _, h := range r.GetHeaders() {
		rule := provisioner.SiteHeaderRuleInfo{Path: h.GetPath()}
		for _, v := range h.GetValues() {
			rule.Values = append(rule.Values, provisioner.SiteHeaderInfo{Name: v.GetName(), Value: v.GetValue()})
		}
		info.Headers = append(info.Headers, rule)
	}
	for _, fc := range r.GetFrontControllers() {
		info.FrontControllers = append(info.FrontControllers, provisioner.FrontControllerInfo{Path: fc.GetPath(), Script: fc.GetScript()})
	}
	return info
}

// domainCanonicalName preserves redirects during a rolling upgrade. A 1.6.0
// panel or a saved desired state from before the upgrade carries the name
// in the now reserved StaticSite field 5. Current Domain settings take priority.
func domainCanonicalName(d *agentv1.Domain) string {
	if d.GetCanonicalName() != "" || d.GetStaticSite() == nil {
		return d.GetCanonicalName()
	}
	wire := d.GetStaticSite().ProtoReflect().GetUnknown()
	for len(wire) > 0 {
		number, kind, n := protowire.ConsumeField(wire)
		if n < 0 {
			return ""
		}
		if number == 5 && kind == protowire.BytesType {
			_, _, offset := protowire.ConsumeTag(wire)
			name, _ := protowire.ConsumeString(wire[offset:n])
			return name
		}
		wire = wire[n:]
	}
	return ""
}
