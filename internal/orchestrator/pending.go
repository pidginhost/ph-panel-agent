package orchestrator

import (
	"context"
	"fmt"
	"slices"
	"strings"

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

// This marker lives only in the retry record, never in desired state.
const creatingSuspended = "creating_suspended"
const pendingOperations = "pending_operations"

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
		if want(userKey(u)) {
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
	return decodePending(id, raw)
}

// Bound decoding by the same message size as incoming state RPCs. Reject a
// mismatched identity before proto.Merge can change the target of a diff.
const maxPendingBytes = 4 << 20

func decodePending(id string, raw []byte) (*agentv1.Tenant, error) {
	if len(raw) > maxPendingBytes {
		return nil, fmt.Errorf("pending changes too large for tenant %q", id)
	}
	entry := &agentv1.Tenant{}
	if err := proto.Unmarshal(raw, entry); err != nil {
		return nil, fmt.Errorf("decode pending changes: %w", err)
	}
	if id == "" || entry.Id != id || (entry.Status != "" && entry.Status != "suspended" && entry.Status != creatingSuspended) {
		return nil, fmt.Errorf("invalid pending changes for tenant %q", id)
	}
	return entry, nil
}

func saveRecord(tx *state.Tx, bucket string, entry *agentv1.Tenant) error {
	if proto.Size(entry) > maxPendingBytes {
		return fmt.Errorf("pending changes too large for tenant %q", entry.Id)
	}
	raw, err := proto.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode pending changes: %w", err)
	}
	if err := tx.Put(bucket, entry.Id, raw); err != nil {
		return fmt.Errorf("save pending changes: %w", err)
	}
	return nil
}

// removable excludes resources the tenant uses again and sites that have
// changed hands. Database claims are checked separately by engine family.
func removable(entry, live *agentv1.Tenant, states ...*agentv1.DesiredState) *agentv1.Tenant {
	taken := resourceKeys(live)
	for _, ds := range states {
		for _, t := range ds.GetTenants() {
			if t.GetId() == entry.GetId() || t.GetStatus() == Removing {
				continue
			}
			for name := range vhostNames(t) {
				taken[resourceKey{"site", name}] = true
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
	kept := keptSites(before, after, idSet(ids))
	for _, id := range ids {
		entry, err := loadPending(store, id)
		if err != nil {
			return nil, err
		}
		old, next := before[id], after[id]
		if err := checkRemovalClaims(store, entry, old); err != nil {
			return nil, err
		}
		if old == nil {
			continue
		}
		keepSharedSites(old, next, kept)
		if next == nil {
			if entry == nil {
				continue
			}
			addResources(old, removable(entry, nil, stored, desired))
			continue
		}
		history, err := loadHistory(store, id)
		if err != nil {
			return nil, err
		}
		if entry == nil && len(history.Databases)+len(history.DatabaseUsers) == 0 {
			continue
		}
		if entry.GetStatus() != "" {
			old.Status = entry.GetStatus()
			if old.Status == creatingSuspended && next.Status != "suspended" {
				old.Status = "suspended"
			}
		}
		// Do not release an old IP while a failed vhost withdrawal can
		// still be listening on it. Include that withdrawal in this pass.
		if len(entry.GetDomains())+len(entry.GetSubdomains()) > 0 {
			ips, err := store.Get(pendingAddresses, id)
			if err != nil {
				return nil, fmt.Errorf("read pending addresses: %w", err)
			}
			if ips != nil || !proto.Equal(old.GetAddresses(), next.GetAddresses()) {
				sites := pickResources(entry, func(k resourceKey) bool { return k.kind == "site" })
				addResources(old, removable(sites, next, stored, desired))
			}
		}
		addResources(history, entry)
		previousGrants(old, next, history)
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
	if err := checkRemovalClaims(store, entry, tenant); err != nil {
		return err
	}
	asked := resourceKeys(target)
	addResources(tenant, pickResources(removable(entry, tenant, current), func(k resourceKey) bool { return asked[k] }))
	return nil
}

// LockChanges serializes competing publications by site name in the same
// ordered lock set as the tenant IDs. Recheck after waiting: the previous
// holder may have recorded a failed withdrawal while we queued.
func LockChanges(ctx context.Context, store *state.Store, ids []string, incoming ...*agentv1.Tenant) (func(), []string, error) {
	asked := siteNames(incoming...)
	locks := slices.Clone(ids)
	for name := range asked {
		locks = append(locks, "\x00site:"+name)
	}
	for {
		unlock, err := store.TenantLocks().LockAll(ctx, locks)
		if err != nil {
			return nil, nil, err
		}
		var holders, participants []string
		var shared map[string]bool
		addHolder := func(t *agentv1.Tenant, pending bool) {
			for name := range siteNames(t) {
				if asked[name] || (!pending && shared[name]) {
					participants = append(participants, t.Id)
					if pending {
						holders = append(holders, t.Id)
					}
					return
				}
			}
		}
		// Read both sources in one snapshot. A concurrent DELETE moves a
		// site from desired state into pending changes in one transaction.
		err = store.View(func(tx *state.Tx) error {
			current, err := loadDesiredStateFrom(tx)
			if err != nil {
				return err
			}
			// DELETE carries no incoming sites. Lock co-owners of the
			// outgoing sites too, or two withdrawals can each rely on
			// the other account keeping the same vhost.
			shared = siteNames(ownedTenants(current, idSet(ids)).Tenants...)
			for _, t := range current.GetTenants() {
				addHolder(t, false)
			}
			if len(asked) == 0 {
				return nil
			}
			return tx.ForEach(pendingChanges, func(key, value []byte) error {
				// An unreadable record is inert. Its own reconcile reports
				// the error and retains the bytes for repair.
				if entry, err := decodePending(string(key), value); err == nil {
					addHolder(entry, true)
				}
				return nil
			})
		})
		if err != nil {
			unlock()
			return nil, nil, fmt.Errorf("list pending sites: %w", err)
		}
		held := idSet(locks)
		n := len(locks)
		for _, id := range participants {
			if _, ok := held[id]; !ok {
				locks = append(locks, id)
			}
		}
		if len(locks) == n {
			return unlock, holders, nil
		}
		unlock()
	}
}

func siteName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// Admission and locking compare DNS names. Cleanup must match the exact
// filenames nginx uses, including case and a possible final dot.
func siteNames(tenants ...*agentv1.Tenant) map[string]bool {
	names := map[string]bool{}
	for name := range vhostNames(tenants...) {
		names[siteName(name)] = true
	}
	return names
}

func vhostNames(tenants ...*agentv1.Tenant) map[string]bool {
	names := map[string]bool{}
	for _, t := range tenants {
		for _, d := range t.GetDomains() {
			names[d.GetName()] = true
		}
		for _, sub := range t.GetSubdomains() {
			names[sub.GetName()] = true
		}
	}
	return names
}

// Keep only sites already held by a continuing account. New claims must
// wait for withdrawal. Accounts outside the change keep their sites, except
// for removal markers left by an interrupted teardown.
func keptSites(before, after map[string]*agentv1.Tenant, owned map[string]struct{}) provisioner.KeptSites {
	kept := provisioner.KeptSites{Zones: map[string]bool{}, VHosts: map[string]string{}}
	for id, t := range before {
		if t.GetStatus() == Removing {
			continue
		}
		// Compare ownership by DNS name, then protect the filename the
		// keeper will publish, even if it is adopting a different spelling.
		var held map[string]bool
		if _, ok := owned[id]; ok {
			held = siteNames(t)
			t = after[id]
		}
		for name := range vhostNames(t) {
			zone := siteName(name)
			if held != nil && !held[zone] {
				continue
			}
			kept.Zones[zone] = true
			if _, held := kept.VHosts[name]; held {
				kept.VHosts[name] = ""
			} else {
				kept.VHosts[name] = id
			}
		}
	}
	return kept
}

// Distinct nginx files can share a DNS zone. Filter only the DNS stage
// so web and SSL can still remove the obsolete files.
func dnsTenant(ctx context.Context, tenant *provisioner.TenantInfo, kind chainKind) *provisioner.TenantInfo {
	kept := provisioner.KeptSitesFrom(ctx).Zones
	if len(kept) == 0 {
		return tenant
	}
	keep := func(d provisioner.DomainInfo) bool { return kept[siteName(d.Name)] }
	out := *tenant
	out.RemovedDomains = slices.DeleteFunc(slices.Clone(tenant.RemovedDomains), keep)
	if kind == deleteChain {
		out.Domains = slices.DeleteFunc(slices.Clone(tenant.Domains), keep)
	}
	return &out
}

// A vhost still in use must not reach removal, even when the remaining
// account changes it from a domain to a subdomain or vice versa.
func keepSharedSites(old, next *agentv1.Tenant, kept provisioner.KeptSites) {
	domains, subs := map[string]bool{}, map[string]bool{}
	for _, d := range next.GetDomains() {
		domains[d.GetName()] = true
	}
	for _, sub := range next.GetSubdomains() {
		subs[sub.GetName()] = true
	}
	old.Domains = slices.DeleteFunc(old.Domains, func(d *agentv1.Domain) bool {
		_, stays := kept.VHosts[d.GetName()]
		return stays && !domains[d.GetName()]
	})
	old.Subdomains = slices.DeleteFunc(old.Subdomains, func(s *agentv1.Subdomain) bool {
		_, stays := kept.VHosts[s.GetName()]
		return stays && !subs[s.GetName()]
	})
}

// RetireSiteRemovals cancels stale removals before publication. Waiting for
// the desired-state save would let a restart or an unrelated sync failure
// put the previous owner's removal back in charge of the new site.
func RetireSiteRemovals(store *state.Store, holders []string, desired *agentv1.DesiredState, ids ...string) error {
	if len(holders) == 0 {
		return nil
	}
	live := vhostNames(ownedTenants(desired, idSet(ids)).Tenants...)
	return store.Transact(func(tx *state.Tx) error {
		for _, id := range holders {
			entry, err := loadPending(tx, id)
			if err != nil {
				return err
			}
			if entry == nil {
				continue
			}
			entry.Domains = slices.DeleteFunc(entry.Domains, func(d *agentv1.Domain) bool { return live[d.GetName()] })
			entry.Subdomains = slices.DeleteFunc(entry.Subdomains, func(s *agentv1.Subdomain) bool { return live[s.GetName()] })
			if err := saveRecord(tx, pendingChanges, entry); err != nil {
				return err
			}
		}
		return nil
	})
}

// FinishChange persists desired's entry for tenant id after a change from
// current was applied, in one transaction with what the change left undone.
// A failed change is saved too, because parts of it are live. It keeps its
// database admissions and records its removals until a later pass or change
// completes them.
func FinishChange(store *state.Store, current, desired *agentv1.DesiredState, id string, success bool) error {
	return FinishOperation(store, current, desired, id, success, "")
}

// PendingOperation binds a failed response to the exact outstanding change.
// After a newer change, the old request can no longer be replayed.
func PendingOperation(store *state.Store, id, operation string) (bool, error) {
	raw, err := store.Get(pendingOperations, id)
	return operation != "" && string(raw) == operation, err
}

func FinishOperation(store *state.Store, current, desired *agentv1.DesiredState, id string, success bool, operation string) error {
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
		if operation != "" {
			if err := tx.Put(pendingOperations, id, []byte(operation)); err != nil {
				return fmt.Errorf("save pending operation: %w", err)
			}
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
		if err := tx.Delete(pendingOperations, id); err != nil {
			return nil, nil, fmt.Errorf("clear pending operation: %w", err)
		}
		old, next := before[id], after[id]
		prior, updates, err := settleHistory(tx, id, old, next, success)
		if err != nil {
			return nil, nil, err
		}
		held, left = append(held, prior), append(left, updates)
		if entry == nil && success {
			continue
		}
		had := &agentv1.Tenant{Id: id}
		addResources(had, entry)
		addResources(had, old)
		rest := &agentv1.Tenant{Id: id}
		if next != nil {
			tried, live := resourceKeys(old), resourceKeys(next)
			rest = pickResources(had, func(k resourceKey) bool { return !live[k] && (!success || !tried[k]) })
		}
		if !success && (old == nil || old.Status == creatingSuspended) && next.GetStatus() == "suspended" {
			rest.Status = creatingSuspended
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
		if err := saveRecord(tx, pendingChanges, rest); err != nil {
			return nil, nil, err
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
	objects := tenantDatabaseObjects(t)
	if len(objects) == 0 {
		return nil
	}
	claims, err := loadDatabaseClaims(tx)
	if err != nil {
		return err
	}
	stored := len(claims)
	seen := make(map[databaseClaim]bool, len(claims))
	for _, claim := range claims {
		seen[claim] = true
	}
	for _, obj := range objects {
		if claim := (databaseClaim{TenantID: t.GetId(), Object: obj}); !seen[claim] {
			seen[claim] = true
			claims = append(claims, claim)
		}
	}
	if len(claims) == stored {
		return nil
	}
	return putDatabaseClaims(tx, claims)
}

// A removed object may be admitted again before its new state is saved.
// Keep the former grant information apart from the removal list. It can
// supply a previous owner for a later sync, but never authorizes a drop.
const databaseHistory = "pending_database_updates"

func loadHistory(r stateReader, id string) (*agentv1.Tenant, error) {
	raw, err := r.Get(databaseHistory, id)
	if err != nil {
		return nil, fmt.Errorf("read prior database grants: %w", err)
	}
	if raw == nil {
		return &agentv1.Tenant{Id: id}, nil
	}
	return decodePending(id, raw)
}

func saveHistory(tx *state.Tx, history *agentv1.Tenant) error {
	if len(history.Databases)+len(history.DatabaseUsers) == 0 {
		return tx.Delete(databaseHistory, history.Id)
	}
	return saveRecord(tx, databaseHistory, history)
}

// previousGrants restores only objects being synced. A stale historical
// grant on a database since released must never reach the SQL clients.
func previousGrants(old, next, history *agentv1.Tenant) {
	live := resourceKeys(next)
	byDB := map[string]*agentv1.Database{}
	for _, d := range history.Databases {
		byDB[d.Name] = d
	}
	// A re-created database may use the other spelling of the same
	// MariaDB engine. The previous grant still belongs to that engine.
	for _, d := range next.Databases {
		if prior := byDB[d.Name]; prior != nil && db.Family(d.Engine) == db.Family(prior.Engine) {
			prior.Engine = d.Engine
		}
	}
	for i, d := range old.Databases {
		if prior := byDB[d.Name]; prior != nil && live[resourceKey{db.KindDatabase, d.Name}] && db.Family(d.Engine) == db.Family(prior.Engine) {
			old.Databases[i] = prior
		}
	}
	byUser := map[resourceKey]*agentv1.DatabaseUser{}
	for _, u := range history.DatabaseUsers {
		byUser[userKey(u)] = u
	}
	for i, u := range old.DatabaseUsers {
		if prior := byUser[userKey(u)]; prior != nil && live[userKey(u)] {
			old.DatabaseUsers[i] = prior
		}
	}
	addResources(old, pickResources(history, func(k resourceKey) bool { return live[k] && (k.kind == db.KindDatabase || k.kind == db.KindUser) }))
	for _, u := range old.DatabaseUsers {
		if !live[userKey(u)] {
			continue
		}
		u.Grants = slices.DeleteFunc(u.Grants, func(g *agentv1.DatabaseGrant) bool {
			return !live[resourceKey{db.KindDatabase, g.DatabaseName}] && g.DatabaseName != db.SharedDatabaseName(old.Id)
		})
	}
}

func userKey(u *agentv1.DatabaseUser) resourceKey {
	return resourceKey{db.KindUser, db.Family(u.GetEngine()) + ":" + u.GetUsername()}
}

// A failed pass cannot establish the previous owner, privileges or password.
// Suspension also defers database updates. Save only names and grants, so
// the next active pass reapplies any supplied password as well.
func settleHistory(tx *state.Tx, id string, old, next *agentv1.Tenant, success bool) (previous, remaining *agentv1.Tenant, err error) {
	h, err := loadHistory(tx, id)
	if err != nil {
		return nil, nil, err
	}
	previous = pickResources(h, func(resourceKey) bool { return true })
	live, tried := resourceKeys(next), resourceKeys(old)
	deferred := !success || next.GetStatus() == "suspended"
	if deferred {
		// Unrelated changes must not turn a previously applied password
		// into a pending rotation. Keep the oldest outstanding grant.
		prior := map[resourceKey]proto.Message{}
		for _, d := range old.GetDatabases() {
			prior[resourceKey{db.KindDatabase, d.Name}] = d
		}
		for _, u := range old.GetDatabaseUsers() {
			prior[userKey(u)] = u
		}
		changed := map[resourceKey]bool{}
		for _, d := range next.GetDatabases() {
			key := resourceKey{db.KindDatabase, d.Name}
			changed[key] = !proto.Equal(prior[key], d)
		}
		for _, u := range next.GetDatabaseUsers() {
			changed[userKey(u)] = !proto.Equal(prior[userKey(u)], u)
		}
		updated := func(k resourceKey) bool { return changed[k] }
		addResources(h, pickResources(old, updated))
		addResources(h, pickResources(next, updated))
	}
	remaining = pickResources(h, func(k resourceKey) bool {
		return next != nil && ((deferred && live[k]) || (!live[k] && !tried[k]))
	})
	if err := saveHistory(tx, remaining); err != nil {
		return nil, nil, err
	}
	return previous, remaining, nil
}

// Never treat a retry record alone as proof that an object is ours. This
// also checks implicit owner logins and aliases of the same engine.
func checkRemovalClaims(store *state.Store, entry, live *agentv1.Tenant) error {
	objects := tenantDatabaseObjects(entry)
	if len(objects) == 0 {
		return nil
	}
	if _, err := pendingUses(entry, tenantDatabaseObjects(live)); err != nil {
		return err
	}
	_, fresh, err := unrecordedObjects(store, entry.Id, objects)
	if err != nil {
		return fmt.Errorf("pending database ownership: %w", err)
	}
	if len(fresh) > 0 {
		return fmt.Errorf("%w: missing pending database ownership", db.ErrOwnership)
	}
	return nil
}

// A previous agent can restore a database without consulting this retry
// record. Check ambiguous names both at admission and before any cleanup.
func pendingUses(entry *agentv1.Tenant, objects []db.Object) (map[db.Object]string, error) {
	usedObjects := map[db.Object]string{}
	engines := map[string]string{}
	for _, obj := range objects {
		usedObjects[obj.ConflictKey()] = obj.Name
		if obj.Kind == db.KindDatabase {
			engines[obj.Name] = obj.Engine
		}
	}
	for _, d := range entry.Databases {
		obj := db.Object{Engine: d.Engine, Kind: db.KindDatabase, Name: d.Name}
		if engine, ok := engines[d.Name]; ok && db.Family(engine) != db.Family(d.Engine) {
			return nil, fmt.Errorf("%w: pending database engine change", db.ErrOwnership)
		}
		if name, ok := usedObjects[obj.ConflictKey()]; ok && name != d.Name {
			return nil, fmt.Errorf("%w: conflicting spelling of a pending database", db.ErrOwnership)
		}
	}
	return usedObjects, nil
}

// forgetPendingDatabases drops the named databases and users from tenant id's
// unfinished removals: the tenant uses them again.
func forgetPendingDatabases(tx *state.Tx, id string, objects []db.Object) error {
	entry, err := loadPending(tx, id)
	if err != nil || entry == nil {
		return err
	}
	history, err := loadHistory(tx, id)
	if err != nil {
		return err
	}
	reused := &agentv1.Tenant{Id: id}
	usedObjects, err := pendingUses(entry, objects)
	if err != nil {
		return err
	}
	used := func(engine, kind, name string) bool {
		obj := db.Object{Engine: engine, Kind: kind, Name: name}
		_, ok := usedObjects[obj.ConflictKey()]
		return ok
	}
	entry.Databases = slices.DeleteFunc(entry.Databases, func(d *agentv1.Database) bool {
		if used(d.GetEngine(), db.KindDatabase, d.GetName()) {
			reused.Databases = append(reused.Databases, d)
			return true
		}
		if used(d.GetEngine(), db.KindUser, d.GetUsername()) {
			// The login is no longer removable. Its grant still matters
			// if the database also returns before its drop completes.
			reused.Databases = append(reused.Databases, proto.Clone(d).(*agentv1.Database))
			d.Username = ""
		}
		return false
	})
	entry.DatabaseUsers = slices.DeleteFunc(entry.DatabaseUsers, func(u *agentv1.DatabaseUser) bool {
		if !used(u.GetEngine(), db.KindUser, u.GetUsername()) {
			return false
		}
		reused.DatabaseUsers = append(reused.DatabaseUsers, u)
		return true
	})
	addResources(history, reused)
	if err := saveHistory(tx, history); err != nil {
		return err
	}
	return saveRecord(tx, pendingChanges, entry)
}

// ReconcileStoredTenant also recreates a suspended account that has never
// finished its initial provision. Suspend alone cannot create the account.
func (o *Orchestrator) ReconcileStoredTenant(ctx context.Context, store *state.Store, desired *agentv1.DesiredState, tenant *agentv1.Tenant) (*agentv1.SyncResult, error) {
	if tenant.Status == "suspended" {
		entry, err := loadPending(store, tenant.Id)
		if err != nil {
			return nil, err
		}
		if entry.GetStatus() == creatingSuspended {
			if err := o.checkDatabases(tenant, DatabaseHoldings(desired)); err != nil {
				return nil, err
			}
			return o.syncChecked(ctx, nil, oneTenant(tenant), nil)
		}
	}
	return o.ReconcileTenant(ctx, desired, tenant.Id)
}

// ReconcilePending completes what the last change of tenant id left undone.
// It is a pass of its own after ReconcileTenant, so a removal that keeps
// failing never stops the tenant's live resources from converging. reconciled
// says whether that first pass succeeded. The caller holds the tenant's lock
// and read desired under it.
func (o *Orchestrator) ReconcilePending(ctx context.Context, store *state.Store, desired *agentv1.DesiredState, id string, reconciled bool) (*agentv1.SyncResult, error) {
	if !reconciled {
		return &agentv1.SyncResult{}, nil
	}
	entry, err := loadPending(store, id)
	if err != nil || entry == nil {
		return nil, err
	}
	tenant := tenantsByID(desired)[id]
	if tenant == nil || tenant.GetStatus() == Removing {
		return nil, nil // the account's deletion covers the entry
	}
	if err := checkRemovalClaims(store, entry, tenant); err != nil {
		return nil, err
	}
	history, err := loadHistory(store, id)
	if err != nil {
		return nil, err
	}
	old := proto.Clone(tenant).(*agentv1.Tenant)
	previousGrants(old, tenant, history)
	addResources(old, removable(entry, tenant, desired))
	if entry.GetStatus() == "suspended" {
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
		ctx = provisioner.WithKeptSites(ctx, keptSites(tenantsByID(desired), nil, nil))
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
