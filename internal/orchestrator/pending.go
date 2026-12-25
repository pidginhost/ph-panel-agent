package orchestrator

import (
	"context"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// pendingChanges holds one entry for each tenant whose last change did not
// complete. Desired state then already has the change, so it can no longer
// tell what the change still had to remove. The entry is a Tenant that lists
// those resources by name. Its status is "suspended" when a resume did not
// complete. It holds no credentials.
//
// Mail is not here: the mail provisioner keeps its own pending removals.
const pendingChanges = "pending_changes"

type resourceKey struct{ kind, name string }

// pickResources returns the removable resources of t that want accepts,
// reduced to what a removal needs. A domain and a subdomain of one name share
// a key because they share the vhost and certificate.
func pickResources(t *agentv1.Tenant, want func(resourceKey) bool) *agentv1.Tenant {
	out := &agentv1.Tenant{Id: t.GetId()}
	for _, d := range t.GetDomains() {
		if want(resourceKey{"site", d.GetName()}) {
			out.Domains = append(out.Domains, &agentv1.Domain{Name: d.GetName(), SslEnabled: d.GetSslEnabled()})
		}
	}
	for _, s := range t.GetSubdomains() {
		if want(resourceKey{"site", s.GetName()}) {
			out.Subdomains = append(out.Subdomains, &agentv1.Subdomain{Name: s.GetName(), SslEnabled: s.GetSslEnabled()})
		}
	}
	for _, d := range t.GetDatabases() {
		if want(resourceKey{db.KindDatabase, d.GetName()}) {
			out.Databases = append(out.Databases, &agentv1.Database{Name: d.GetName(), Engine: d.GetEngine(), Username: d.GetUsername()})
		}
	}
	for _, u := range t.GetDatabaseUsers() {
		if want(resourceKey{db.KindUser, u.GetEngine() + ":" + u.GetUsername()}) {
			out.DatabaseUsers = append(out.DatabaseUsers, &agentv1.DatabaseUser{Username: u.GetUsername(), Engine: u.GetEngine(), Grants: u.GetGrants()})
		}
	}
	for _, j := range t.GetCronJobs() {
		if want(resourceKey{"cron", j.GetId()}) {
			out.CronJobs = append(out.CronJobs, &agentv1.CronJob{Id: j.GetId()})
		}
	}
	return out
}

func resourceKeys(tenants ...*agentv1.Tenant) map[resourceKey]bool {
	keys := map[resourceKey]bool{}
	for _, t := range tenants {
		pickResources(t, func(k resourceKey) bool { keys[k] = true; return false })
	}
	return keys
}

// addResources adds the resources of src that dst does not have.
func addResources(dst, src *agentv1.Tenant) {
	have := resourceKeys(dst)
	proto.Merge(dst, pickResources(src, func(k resourceKey) bool { return !have[k] }))
}

// loadPending returns tenant id's entry, or nil.
func loadPending(r stateReader, id string) (*agentv1.Tenant, error) {
	raw, err := r.Get(pendingChanges, id)
	if err != nil {
		return nil, fmt.Errorf("load pending changes: %w", err)
	}
	if raw == nil {
		return nil, nil
	}
	entry := &agentv1.Tenant{}
	if err := proto.Unmarshal(raw, entry); err != nil {
		return nil, fmt.Errorf("decode pending changes: %w", err)
	}
	return entry, nil
}

// removable reduces entry to what may still be removed: not a resource that
// live, the tenant's own entry, has again, and not one another tenant in
// states has now: on the server a site or database is known by name only.
func removable(entry, live *agentv1.Tenant, states ...*agentv1.DesiredState) *agentv1.Tenant {
	taken := resourceKeys(live)
	for _, ds := range states {
		for _, t := range ds.GetTenants() {
			if t.GetId() == entry.GetId() {
				continue
			}
			for k := range resourceKeys(t) {
				if k.kind != "cron" {
					taken[k] = true
				}
			}
		}
	}
	return pickResources(entry, func(k resourceKey) bool { return !taken[k] })
}

// WithPending returns a copy of current in which each tenant in ids has what
// its unfinished change left behind and desired asks about: everything when
// desired drops the tenant, otherwise a database that desired has again, so
// that its former owner loses access. A tenant with an unfinished resume is
// suspended in the copy, so the resume runs again.
func WithPending(store *state.Store, current, desired *agentv1.DesiredState, ids ...string) (*agentv1.DesiredState, error) {
	stored, err := LoadDesiredState(store)
	if err != nil {
		return nil, err
	}
	out := proto.Clone(current).(*agentv1.DesiredState)
	before, after := tenantsByID(out), tenantsByID(desired)
	for _, id := range ids {
		entry, err := loadPending(store, id)
		if err != nil {
			return nil, err
		}
		old, next := before[id], after[id]
		if entry == nil || old == nil {
			continue
		}
		if next == nil {
			addResources(old, removable(entry, nil, stored, desired))
			continue
		}
		if entry.GetStatus() != "" {
			old.Status = entry.GetStatus()
		}
		live := resourceKeys(next)
		addResources(old, pickResources(entry, func(k resourceKey) bool { return k.kind == db.KindDatabase && live[k] }))
	}
	return out, nil
}

// RestorePending puts the resource in target back into tenant id of current
// when its removal is unfinished, so that a repeated delete removes it.
func RestorePending(store *state.Store, current *agentv1.DesiredState, id string, target *agentv1.Tenant) error {
	tenant := tenantsByID(current)[id]
	entry, err := loadPending(store, id)
	if err != nil || entry == nil || tenant == nil {
		return err
	}
	asked := resourceKeys(target)
	addResources(tenant, pickResources(removable(entry, tenant, current), func(k resourceKey) bool { return asked[k] }))
	return nil
}

// PendingSiteHolders lists the tenants with an unfinished removal of a site
// that t names. A change that adds the site takes their locks too, so that
// the removal cannot run in the middle of it.
func PendingSiteHolders(store *state.Store, t *agentv1.Tenant) ([]string, error) {
	asked := resourceKeys(t)
	var ids []string
	err := store.ForEach(pendingChanges, func(key, value []byte) error {
		entry := &agentv1.Tenant{}
		if err := proto.Unmarshal(value, entry); err != nil {
			return fmt.Errorf("decode pending changes: %w", err)
		}
		for k := range resourceKeys(entry) {
			if k.kind == "site" && asked[k] {
				ids = append(ids, string(key))
				break
			}
		}
		return nil
	})
	return ids, err
}

// FinishChange persists desired's entry for tenant id after a change from
// current was applied, in one transaction with what the change left undone.
// A failed change is saved too, because parts of it are live. It keeps its
// database admissions and records its removals until a later pass or change
// completes them.
func FinishChange(store *state.Store, current, desired *agentv1.DesiredState, id string, success bool) error {
	owned := idSet([]string{id})
	return store.Transact(func(tx *state.Tx) error {
		stored, err := storedStateForUpdate(tx)
		if err != nil {
			return err
		}
		if success {
			return commitTenants(tx, stored, current, desired, owned)
		}
		if _, _, err := settlePending(tx, current, desired, owned, false); err != nil {
			return err
		}
		replaceTenants(stored, desired, owned)
		return putDesiredState(tx, stored)
	})
}

// settlePending updates the entries of the owned tenants after a pass from
// current to desired. It returns what those tenants held or still had to
// remove before the pass, and what is left to remove after it.
func settlePending(tx *state.Tx, current, desired *agentv1.DesiredState, owned map[string]struct{}, success bool) (held, left []*agentv1.Tenant, err error) {
	before, after := tenantsByID(current), tenantsByID(desired)
	for id := range owned {
		entry, err := loadPending(tx, id)
		if err != nil {
			return nil, nil, err
		}
		if entry == nil && success {
			continue
		}
		old, next := before[id], after[id]
		had := &agentv1.Tenant{Id: id}
		addResources(had, entry)
		addResources(had, old)
		rest := &agentv1.Tenant{Id: id}
		if next != nil {
			tried, live := resourceKeys(old), resourceKeys(next)
			rest = pickResources(had, func(k resourceKey) bool { return !live[k] && (!success || !tried[k]) })
		}
		if !success && old.GetStatus() == "suspended" && next.GetStatus() != "suspended" {
			rest.Status = "suspended"
		}
		held, left = append(held, had), append(left, rest)

		if success && len(resourceKeys(rest)) == 0 {
			if err := tx.Delete(pendingChanges, id); err != nil {
				return nil, nil, fmt.Errorf("clear pending changes: %w", err)
			}
			continue
		}
		raw, err := proto.Marshal(rest)
		if err != nil {
			return nil, nil, fmt.Errorf("encode pending changes: %w", err)
		}
		if err := tx.Put(pendingChanges, id, raw); err != nil {
			return nil, nil, fmt.Errorf("save pending changes: %w", err)
		}
		if err := claimPendingDatabases(tx, rest); err != nil {
			return nil, nil, err
		}
	}
	return held, left, nil
}

// claimPendingDatabases records an admission for each database object still
// to be removed, so no other tenant can take a name that will be dropped.
func claimPendingDatabases(tx *state.Tx, t *agentv1.Tenant) error {
	claims, err := loadDatabaseClaims(tx)
	if err != nil {
		return err
	}
	stored := len(claims)
	for _, obj := range tenantDatabaseObjects(t) {
		if claim := (databaseClaim{TenantID: t.GetId(), Object: obj}); !slices.Contains(claims, claim) {
			claims = append(claims, claim)
		}
	}
	if len(claims) == stored {
		return nil
	}
	return putDatabaseClaims(tx, claims)
}

// forgetPendingDatabases drops the named databases and users from tenant id's
// unfinished removals: the tenant uses them again.
func forgetPendingDatabases(tx *state.Tx, id string, objects []db.Object) error {
	entry, err := loadPending(tx, id)
	if err != nil || entry == nil {
		return err
	}
	used := func(engine, kind, name string) bool {
		return slices.ContainsFunc(objects, func(o db.Object) bool {
			return db.Family(o.Engine) == db.Family(engine) && o.Kind == kind && o.Name == name
		})
	}
	entry.Databases = slices.DeleteFunc(entry.Databases, func(d *agentv1.Database) bool {
		if used(d.GetEngine(), db.KindUser, d.GetUsername()) {
			d.Username = ""
		}
		return used(d.GetEngine(), db.KindDatabase, d.GetName())
	})
	entry.DatabaseUsers = slices.DeleteFunc(entry.DatabaseUsers, func(u *agentv1.DatabaseUser) bool {
		return used(u.GetEngine(), db.KindUser, u.GetUsername())
	})
	raw, err := proto.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode pending changes: %w", err)
	}
	return tx.Put(pendingChanges, id, raw)
}

// ReconcilePending completes what the last change of tenant id left undone.
// It is a pass of its own after ReconcileTenant, so a removal that keeps
// failing never stops the tenant's live resources from converging. reconciled
// says whether that first pass succeeded. The caller holds the tenant's lock
// and read desired under it.
func (o *Orchestrator) ReconcilePending(ctx context.Context, store *state.Store, desired *agentv1.DesiredState, id string, reconciled bool) (*agentv1.SyncResult, error) {
	entry, err := loadPending(store, id)
	if err != nil || entry == nil {
		return nil, err
	}
	tenant := tenantsByID(desired)[id]
	if tenant == nil || tenant.GetStatus() == Removing {
		return nil, nil // the account's deletion covers the entry
	}
	old := proto.Clone(tenant).(*agentv1.Tenant)
	addResources(old, removable(entry, tenant, desired))
	if entry.GetStatus() != "" {
		old.Status = entry.GetStatus()
	}
	current, result := oneTenant(old), &agentv1.SyncResult{Success: reconciled}
	if !proto.Equal(old, tenant) {
		if err := o.checkStored(tenant); err != nil {
			return nil, err
		}
		if err := o.checkDatabases(tenant, DatabaseHoldings(desired)); err != nil {
			return nil, err
		}
		result, err = o.syncChecked(provisioner.DeferCertificateIssuance(ctx), current, oneTenant(tenant), nil)
		if err != nil {
			return nil, err
		}
	}
	if !result.GetSuccess() {
		return result, nil
	}
	// What another tenant took over is no longer this one's to remove.
	addResources(old, entry)
	return result, FinishChange(store, current, desired, id, true)
}

func oneTenant(t *agentv1.Tenant) *agentv1.DesiredState {
	return &agentv1.DesiredState{Tenants: []*agentv1.Tenant{t}}
}
