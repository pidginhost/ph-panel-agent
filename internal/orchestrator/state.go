package orchestrator

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// The whole desired state is one protobuf value under one key. Readers
// across the agent (usage reporters, DAV auth, the ACME renewer, the
// reconciler) load it whole, so writers keep the single value and make each
// read-modify-write atomic instead of splitting it into per-tenant keys.
const (
	stateBucket = "desired_state"
	stateKey    = "current"
)

// SaveDesiredState replaces the stored desired state wholesale. It is a
// blind overwrite: use it only where nothing else can be writing, such as
// seeding a store in tests. Runtime writers persist through
// FinishChange, SaveTenantDesiredState or SaveSyncedDesiredState
// so a save never writes back a stale copy of a tenant the caller does not
// hold.
func SaveDesiredState(store *state.Store, desired *agentv1.DesiredState) error {
	data, err := proto.Marshal(desired)
	if err != nil {
		return fmt.Errorf("marshal desired state: %w", err)
	}
	return store.Set(stateBucket, stateKey, data)
}

func LoadDesiredState(store *state.Store) (*agentv1.DesiredState, error) {
	return loadDesiredStateFrom(store)
}

// loadDesiredStateFrom reads desired state from the store or from inside a
// transaction. It returns nil when nothing is stored.
func loadDesiredStateFrom(r stateReader) (*agentv1.DesiredState, error) {
	data, err := r.Get(stateBucket, stateKey)
	if err != nil {
		return nil, fmt.Errorf("load desired state: %w", err)
	}
	if data == nil {
		return nil, nil
	}
	var ds agentv1.DesiredState
	if err := proto.Unmarshal(data, &ds); err != nil {
		return nil, fmt.Errorf("unmarshal desired state: %w", err)
	}
	return &ds, nil
}

// SaveTenantDesiredState persists desired's entries for tenantIDs and
// nothing else. In one store transaction it re-reads the stored state,
// replaces the named tenants with desired's copies (removing a named tenant
// desired no longer has) and writes the result, so every other tenant and
// the node fields keep whatever a concurrent writer stored. The caller must
// hold the tenant locks for tenantIDs. A stored value that cannot be decoded
// is an error: rewriting it here would drop every other tenant.
func SaveTenantDesiredState(store *state.Store, desired *agentv1.DesiredState, tenantIDs ...string) error {
	owned := idSet(tenantIDs)
	return store.Update(stateBucket, stateKey, func(old []byte) ([]byte, error) {
		stored := &agentv1.DesiredState{}
		if err := proto.Unmarshal(old, stored); err != nil {
			return nil, fmt.Errorf("unmarshal stored desired state: %w", err)
		}
		replaceTenants(stored, desired, owned)
		data, err := proto.Marshal(stored)
		if err != nil {
			return nil, fmt.Errorf("marshal desired state: %w", err)
		}
		return data, nil
	})
}

// CommitTenantDesiredState is SaveTenantDesiredState for a fully successful
// change. In the same transaction it releases the database admissions the
// named tenants held before this save and no longer hold, so a crash cannot
// leave a removed name claimed. FinishChange saves a partially failed change
// and keeps its admissions, because a failed drop may have left the object on
// the server.
func CommitTenantDesiredState(store *state.Store, desired *agentv1.DesiredState, tenantIDs ...string) error {
	owned := idSet(tenantIDs)
	return store.Transact(func(tx *state.Tx) error {
		stored, err := storedStateForUpdate(tx)
		if err != nil {
			return err
		}
		return commitTenants(tx, stored, nil, desired, owned)
	})
}

// commitTenants saves a full success for the owned tenants. applied is the
// state the pass started from when it also covered unfinished removals of an
// earlier change, else nil.
func commitTenants(tx *state.Tx, stored, applied, desired *agentv1.DesiredState, owned map[string]struct{}) error {
	before := ownedTenants(stored, owned)
	replaceTenants(stored, desired, owned)
	if err := putDesiredState(tx, stored); err != nil {
		return err
	}
	if err := clearAddressClaims(tx, owned); err != nil {
		return err
	}
	held, left, err := settlePending(tx, applied, desired, owned, true)
	if err != nil {
		return err
	}
	after := ownedTenants(desired, owned)
	before.Tenants = append(before.Tenants, held...)
	after.Tenants = append(after.Tenants, left...)
	return releaseDatabaseClaims(tx, before, after)
}

// SaveSyncedDesiredState persists the outcome of a full, successful SyncState
// that held the locks for tenantIDs. Those tenants and the node fields take
// desired's values, and in the same transaction the admissions those tenants
// no longer hold are released. A stored tenant outside tenantIDs was created
// after the sync took its snapshot and is kept. A stored value that cannot be
// decoded is an error: SyncState refuses such a state before it provisions
// anything.
func SaveSyncedDesiredState(store *state.Store, desired *agentv1.DesiredState, tenantIDs []string) error {
	return FinishSync(store, nil, desired, tenantIDs)
}

// FinishSync includes the snapshot actually applied, so a successful
// withdrawal also clears the corresponding pending work and claims.
func FinishSync(store *state.Store, applied, desired *agentv1.DesiredState, tenantIDs []string) error {
	owned := idSet(tenantIDs)
	return store.Transact(func(tx *state.Tx) error {
		stored, err := storedStateForUpdate(tx)
		if err != nil {
			return err
		}
		stored.NodeId = desired.GetNodeId()
		stored.Hostname = desired.GetHostname()
		// A newer panel can send node fields this agent does not know yet.
		// Full sync replaces those fields too; retaining the old bytes would
		// lose updates and resurrect removed settings after an upgrade.
		stored.ProtoReflect().SetUnknown(desired.ProtoReflect().GetUnknown())
		return commitTenants(tx, stored, applied, desired, owned)
	})
}

// storedStateForUpdate reads the stored desired state inside tx, as an empty
// state when nothing is stored. An undecodable value is an error: rewriting
// it would drop every tenant the caller does not hold.
func storedStateForUpdate(tx *state.Tx) (*agentv1.DesiredState, error) {
	raw, err := tx.Get(stateBucket, stateKey)
	if err != nil {
		return nil, fmt.Errorf("load desired state: %w", err)
	}
	stored := &agentv1.DesiredState{}
	if err := proto.Unmarshal(raw, stored); err != nil {
		return nil, fmt.Errorf("unmarshal stored desired state: %w", err)
	}
	return stored, nil
}

func putDesiredState(tx *state.Tx, ds *agentv1.DesiredState) error {
	data, err := proto.Marshal(ds)
	if err != nil {
		return fmt.Errorf("marshal desired state: %w", err)
	}
	return tx.Put(stateBucket, stateKey, data)
}

// ownedTenants returns the entries of ds whose tenant is in owned.
func ownedTenants(ds *agentv1.DesiredState, owned map[string]struct{}) *agentv1.DesiredState {
	out := &agentv1.DesiredState{}
	for _, t := range ds.GetTenants() {
		if _, ok := owned[t.GetId()]; ok {
			out.Tenants = append(out.Tenants, t)
		}
	}
	return out
}

// replaceTenants makes dst hold exactly src's entries for every tenant id
// in owned. Tenants outside owned keep their entries and order. A replaced
// tenant takes the slot of its first existing entry; a tenant new to dst is
// appended in src order. src's entries are shared, not copied: callers
// marshal dst straight away.
func replaceTenants(dst, src *agentv1.DesiredState, owned map[string]struct{}) {
	fromSrc := make(map[string][]*agentv1.Tenant, len(owned))
	for _, t := range src.GetTenants() {
		if _, ok := owned[t.GetId()]; ok {
			fromSrc[t.GetId()] = append(fromSrc[t.GetId()], t)
		}
	}

	out := make([]*agentv1.Tenant, 0, len(dst.Tenants)+len(fromSrc))
	placed := make(map[string]bool, len(owned))
	for _, t := range dst.Tenants {
		id := t.GetId()
		if _, ok := owned[id]; !ok {
			out = append(out, t)
			continue
		}
		if !placed[id] {
			placed[id] = true
			out = append(out, fromSrc[id]...)
		}
	}
	for _, t := range src.GetTenants() {
		id := t.GetId()
		if _, ok := owned[id]; !ok || placed[id] {
			continue
		}
		placed[id] = true
		out = append(out, fromSrc[id]...)
	}
	dst.Tenants = out
}

func idSet(ids []string) map[string]struct{} {
	set := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set
}

// KeepStaticRevisions gives each account of desired that names no static
// revisions setting the stored one. A full sync replaces the account, and a
// panel that does not know the setting must not drop it.
func KeepStaticRevisions(stored, desired *agentv1.DesiredState) {
	had := tenantsByID(stored)
	for _, t := range desired.GetTenants() {
		if t.GetStaticRevisions() == nil && had[t.GetId()] != nil {
			t.StaticRevisions = had[t.GetId()].GetStaticRevisions()
		}
	}
}

// StaticRevisions is how many earlier versions of each static site the
// account keeps, nil while no panel has said.
func StaticRevisions(t *agentv1.Tenant) *int {
	m := t.GetStaticRevisions()
	if m == nil {
		return nil
	}
	keep := int(m.GetKeep())
	return &keep
}

// Removing is an internal status, never accepted from the panel. Keep the
// complete tenant until every stage of teardown has succeeded. Replaying a
// normal reconcile in between would recreate what was already removed.
const Removing = "removing"

// MarkRemovals saves deletion intent before the first destructive stage.
// The caller holds all affected locks and has already checked admission.
func MarkRemovals(store *state.Store, current, desired *agentv1.DesiredState) error {
	keep := tenantsByID(desired)
	pending := &agentv1.DesiredState{}
	var ids []string
	for _, a := range current.GetTenants() {
		if keep[a.GetId()] != nil || a.GetStatus() == Removing {
			continue
		}
		tombstone := proto.Clone(a).(*agentv1.Tenant)
		tombstone.Status = Removing
		pending.Tenants = append(pending.Tenants, tombstone)
		ids = append(ids, a.GetId())
	}
	if len(ids) == 0 {
		return nil
	}
	return SaveTenantDesiredState(store, pending, ids...)
}
