// Package reconciler runs a periodic background task that re-applies
// the agent's stored desired state to detect and correct drift — nginx
// configs edited by hand, systemd units that stopped, ACME cert files
// that were deleted, anything where the host's observable state has
// diverged from what the agent believes it should be.
//
// The reconciler's work is idempotent by construction: it delegates to
// the orchestrator, which only acts on resources whose current state
// differs from desired. A clean pass (no drift) is a fast no-op.
//
// A pass works one tenant at a time under that tenant's lock (the store's
// TenantLocks, which ApplyChange and SyncState also take),
// and re-reads the tenant's stored entry once it holds the lock. DNS-01
// certificate orders run between passes, outside the lock. It never
// provisions from the list it started with, so a tenant deleted or changed
// while the pass was busy elsewhere is skipped or applied as it is now.
package reconciler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// EventEmitter is the narrow interface the reconciler uses to publish
// drift and failure events onto the agent→panel stream. Nil is a
// supported configuration: the reconciler still runs and still logs,
// it simply does not emit events.
type EventEmitter interface {
	Emit(control.Event)
}

// Reconciler periodically re-applies stored desired state to fix drift.
type Reconciler struct {
	orch     *orchestrator.Orchestrator
	store    *state.Store
	interval time.Duration
	emitter  EventEmitter // may be nil

	observeFullPass func(accounts, failed int, duration time.Duration)
	hostChecks      []hostCheck
	issueQueue      *provisioner.IssueQueue // may be nil
}

// ObserveFullPass reports completed, nonempty passes, including startup.
// Queued single-account work and interrupted passes do not count.
func (r *Reconciler) ObserveFullPass(f func(accounts, failed int, duration time.Duration)) {
	r.observeFullPass = f
}

// SetIssueQueue makes Run re-apply each queued tenant as soon as it is
// queued, so certificates a deferred apply left pending are issued now
// rather than on the next periodic pass. Call before Run.
func (r *Reconciler) SetIssueQueue(q *provisioner.IssueQueue) {
	r.issueQueue = q
}

// hostCheck re-asserts one host-level invariant that no tenant owns.
type hostCheck struct {
	name string
	run  func(context.Context) error
}

// New constructs a Reconciler. orch and store are required; interval
// must be positive. A nil emitter disables event emission while
// leaving every other behaviour (logging, correction) intact.
func New(orch *orchestrator.Orchestrator, store *state.Store, interval time.Duration, emitter EventEmitter) (*Reconciler, error) {
	if orch == nil {
		return nil, errors.New("reconciler: orchestrator is required")
	}
	if store == nil {
		return nil, errors.New("reconciler: state store is required")
	}
	if interval <= 0 {
		return nil, fmt.Errorf("reconciler: interval must be positive, got %s", interval)
	}
	return &Reconciler{orch: orch, store: store, interval: interval, emitter: emitter}, nil
}

// AddHostCheck runs fn at the start of every pass to re-assert a host-level
// invariant that something outside the agent can undo, such as a package
// installed by hand. fn must be idempotent and cheap when nothing drifted.
// A failure is reported and blocks tenant changes for this pass. Call before Run.
func (r *Reconciler) AddHostCheck(name string, fn func(context.Context) error) {
	r.hostChecks = append(r.hostChecks, hostCheck{name: name, run: fn})
}

// Run blocks until ctx is cancelled, ticking the reconcile loop at
// the configured interval. An initial reconcile fires immediately on
// entry — we used to wait for the first tick on the assumption that
// the panel's initial SyncState would cover the "bring host to
// desired state" case, but that contract leaves a fresh agent stuck
// after any failed ApplyChange (e.g. runtime provisioner not yet
// registered when the panel pushed a tenant CREATE) until the next
// tick (default 30 min). Running once on entry makes a restart the
// canonical recovery action.
func (r *Reconciler) Run(ctx context.Context) {
	r.reconcile(ctx)

	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.reconcile(ctx)
		case tenantID := <-r.issueQueue.C():
			r.issueQueue.Taken(tenantID)
			r.reconcileQueued(ctx, tenantID)
		}
	}
}

// reconcileQueued re-applies one tenant whose certificates a deferred apply
// left pending. This pass may contact the CA. Issuing a certificate is the
// change the panel asked for, not drift, so no drift_fixed is reported.
func (r *Reconciler) reconcileQueued(ctx context.Context, tenantID string) {
	if !r.checkHost(ctx) {
		return
	}
	if _, err := r.reconcileTenant(ctx, tenantID); err != nil && ctx.Err() == nil {
		r.reportTenantFailure(tenantID, err)
	}
}

// reconcile performs one drift-detection pass and emits events
// describing the outcome. It is never surfaced as an error to the
// caller: reconcile failures are logged and reported over the event
// pipeline so operators can see them without the reconciler loop
// crashing.
func (r *Reconciler) reconcile(ctx context.Context) {
	started := time.Now()
	if !r.checkHost(ctx) {
		return
	}
	// This read only lists the tenants to visit. Each tenant's entry is
	// read again under its lock before anything is provisioned.
	snapshot, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		slog.Error("reconciler: load desired state", "error", err)
		r.emit(control.Event{
			Type:     "reconcile_failed",
			Severity: "warn",
			Message:  "reconciler failed to load desired state",
			Metadata: map[string]string{"phase": "load", "error": err.Error()},
		})
		return
	}
	if snapshot == nil || len(snapshot.Tenants) == 0 {
		return
	}

	var results []*agentv1.ProvisionerResult
	// Even an interrupted pass may already have corrected drift. Report
	// those results after all tenant locks have been released on every exit.
	defer func() { r.emitDrift(results) }()
	ids := tenantIDs(snapshot)
	failed := 0
	for _, tenantID := range ids {
		tenantResults, err := r.reconcileTenant(ctx, tenantID)
		results = append(results, tenantResults...)
		switch {
		case ctx.Err() != nil:
			// Shutdown while the pass waited or worked: stop quietly. The
			// next start runs a full pass on entry.
			slog.Info("reconciler: pass stopped by shutdown", "tenant", tenantID)
			return
		case err == nil:
		case r.reportTenantFailure(tenantID, err):
			// The store cannot be read: every later tenant would fail the
			// same way, so end the pass here.
			return
		default:
			failed++
		}
	}
	if r.observeFullPass != nil {
		r.observeFullPass(len(ids), failed, time.Since(started))
	}
}

// checkHost gates every pass, including queued issuance, on the host-level
// invariants required before any tenant can be re-applied.
func (r *Reconciler) checkHost(ctx context.Context) bool {
	hostFailed := false
	for _, check := range r.hostChecks {
		err := check.run(ctx)
		if ctx.Err() != nil {
			return false
		}
		if err != nil {
			hostFailed = true
			slog.Error("reconciler: host check failed", "check", check.name, "error", err)
			r.emit(control.Event{
				Type:     "reconcile_failed",
				Severity: "warn",
				Message:  "reconciler failed a host check",
				Metadata: map[string]string{"phase": "host", "check": check.name, "error": err.Error()},
			})
		}
	}
	return !hostFailed && ctx.Err() == nil
}

// reportTenantFailure reports a tenant the pass could not reconcile and
// whether the failure was in reading the store, which ends a full pass.
func (r *Reconciler) reportTenantFailure(tenantID string, err error) bool {
	var failure *tenantFailure
	if errors.As(err, &failure) && failure.phase == "apply" {
		slog.Error("reconciler: reconcile failed", "tenant", tenantID, "error", err)
		r.emit(control.Event{
			Type:     "reconcile_failed",
			Severity: "warn",
			Message:  "reconciler failed to apply desired state",
			Metadata: map[string]string{"phase": "apply", "tenant": tenantID, "error": err.Error()},
		})
		return false
	}
	slog.Error("reconciler: load desired state", "tenant", tenantID, "error", err)
	r.emit(control.Event{
		Type:     "reconcile_failed",
		Severity: "warn",
		Message:  "reconciler failed to load desired state",
		Metadata: map[string]string{"phase": "load", "tenant": tenantID, "error": err.Error()},
	})
	return true
}

// tenantFailure tags a per-tenant error with the step that failed, which
// the reconcile_failed event reports as its phase.
type tenantFailure struct {
	phase string
	err   error
}

func (e *tenantFailure) Error() string { return e.phase + ": " + e.err.Error() }
func (e *tenantFailure) Unwrap() error { return e.err }

// issueRounds bounds the passes of one tenant reconcile: the order a pass
// requests, a single-name fallback after a refused SAN order, and the pass
// that installs the results.
const issueRounds = 3

// reconcileTenant re-applies one tenant. Certificate orders whose wait
// would hold the tenant lock (provisioner.IssueBatch) run between passes,
// with the lock released, so the tenant's own changes go ahead meanwhile;
// the next pass reads the tenant again and installs the results. Orders
// still requested after the last pass go back on the issue queue.
func (r *Reconciler) reconcileTenant(ctx context.Context, tenantID string) ([]*agentv1.ProvisionerResult, error) {
	batch := provisioner.NewIssueBatch()
	ctx = provisioner.WithIssueBatch(ctx, batch)
	var all []*agentv1.ProvisionerResult
	for round := 1; ; round++ {
		results, err := r.reconcileTenantLocked(ctx, tenantID)
		all = append(all, results...)
		if batch.Requested() == 0 || ctx.Err() != nil {
			return all, err
		}
		if round == issueRounds {
			r.issueQueue.Add(tenantID)
			return all, err
		}
		batch.Run(ctx)
	}
}

// reconcileTenantLocked re-applies one tenant while holding its lock, from
// the entry stored now rather than the pass's snapshot. It returns no
// results for a tenant that is no longer desired, and only the lock wait's
// context error when ctx ends before the lock is free.
func (r *Reconciler) reconcileTenantLocked(ctx context.Context, tenantID string) ([]*agentv1.ProvisionerResult, error) {
	unlock, err := r.store.TenantLocks().Lock(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	current, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		return nil, &tenantFailure{phase: "load", err: err}
	}
	tenant := findTenant(current, tenantID)
	if tenant == nil {
		return nil, nil // deleted since the pass started
	}
	results, err := r.reapplyTenant(ctx, current, tenant)
	if err != nil {
		return results, err
	}
	pending, err := r.orch.ReconcilePending(ctx, r.store, current, tenantID, true)
	results = append(results, pending.GetResults()...)
	if err != nil {
		return results, &tenantFailure{phase: "apply", err: err}
	}
	if pending != nil && !pending.Success {
		return results, &tenantFailure{phase: "apply", err: errors.New("an earlier change is still incomplete")}
	}
	// A site that failed to withdraw can still serve the old IP.
	if tenant.GetStatus() != orchestrator.Removing {
		if err := orchestrator.FinishAddressReconcile(r.store, tenantID); err != nil {
			return results, &tenantFailure{phase: "apply", err: err}
		}
	}
	return results, nil
}

// reapplyTenant converges tenant on its entry in current, the stored state.
func (r *Reconciler) reapplyTenant(ctx context.Context, current *agentv1.DesiredState, tenant *agentv1.Tenant) ([]*agentv1.ProvisionerResult, error) {
	tenantID := tenant.GetId()
	// An interrupted full sync can leave a recipient serving an IP
	// still recorded against the previous owner. Wait for its release.
	if tenant.GetStatus() != orchestrator.Removing && len(tenant.GetAddresses().GetIps()) > 0 {
		if _, err := orchestrator.AdmitAddresses(r.store, current, current, tenantID); err != nil {
			return nil, &tenantFailure{phase: "apply", err: err}
		}
	}
	// The whole stored state goes in so the database ownership check sees
	// every other tenant's names; only this tenant is re-applied.
	result, err := r.orch.ReconcileStoredTenant(ctx, r.store, current, tenant)
	results := result.GetResults()
	if err != nil {
		return results, &tenantFailure{phase: "apply", err: err}
	}
	changed, err := r.orch.ReconcileSharedGrants(ctx, r.store, tenantID)
	if err != nil {
		return results, &tenantFailure{phase: "apply", err: err}
	}
	if changed {
		results = append(results, &agentv1.ProvisionerResult{Name: "db", Changed: 1})
	}
	// Provisioning failures (including missing provisioners) are carried in
	// SyncResult, not the Go error. Retain any completed corrections while
	// reporting the failed tenant, and let the pass continue to other tenants.
	if !result.GetSuccess() {
		return results, &tenantFailure{phase: "apply", err: errors.New("one or more provisioners failed")}
	}
	return results, nil
}

// tenantIDs lists the tenants in ds in stored order, each once.
func tenantIDs(ds *agentv1.DesiredState) []string {
	seen := make(map[string]struct{}, len(ds.GetTenants()))
	ids := make([]string, 0, len(ds.GetTenants()))
	for _, t := range ds.GetTenants() {
		if _, ok := seen[t.GetId()]; ok {
			continue
		}
		seen[t.GetId()] = struct{}{}
		ids = append(ids, t.GetId())
	}
	return ids
}

func findTenant(ds *agentv1.DesiredState, tenantID string) *agentv1.Tenant {
	for _, t := range ds.GetTenants() {
		if t.GetId() == tenantID {
			return t
		}
	}
	return nil
}

// emitDrift reports the changes the pass made, if any.
func (r *Reconciler) emitDrift(results []*agentv1.ProvisionerResult) {
	// Aggregate per-provisioner change counts into a single drift
	// metric. Provisioners are idempotent, so a non-zero total
	// unambiguously indicates drift was detected AND corrected in
	// this pass.
	var driftFixed int
	byProvisioner := make(map[string]int32)
	for _, pr := range results {
		if pr.Changed > 0 {
			driftFixed += int(pr.Changed)
			byProvisioner[pr.Name] += pr.Changed
		}
	}

	if driftFixed == 0 {
		return
	}

	slog.Info("reconciler: drift corrected", "changes", driftFixed)

	metadata := map[string]string{
		"changes": fmt.Sprintf("%d", driftFixed),
	}
	for name, count := range byProvisioner {
		metadata["provisioner."+name] = fmt.Sprintf("%d", count)
	}
	r.emit(control.Event{
		Type:     "drift_fixed",
		Severity: "info",
		Message:  fmt.Sprintf("reconciler corrected %d drift changes", driftFixed),
		Metadata: metadata,
	})
}

// emit forwards event to the configured emitter if any. Exists so the
// nil-check stays out of the happy path above.
func (r *Reconciler) emit(e control.Event) {
	if r.emitter == nil {
		return
	}
	r.emitter.Emit(e)
}
