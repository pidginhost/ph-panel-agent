package orchestrator

import (
	"context"
	"fmt"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// unrecordedChecker is implemented by the db provisioner.
type unrecordedChecker interface {
	CheckUnrecorded(ctx context.Context, objs []db.Object) error
}

// PreflightDatabases checks, before desired is persisted or provisioned,
// every database and database user the named tenants add, change or drop
// between current and desired: no reserved names, nothing another tenant on
// this node records, grants only on the tenant's own databases, and no new
// object that already exists on the server unrecorded.
//
// It must run before a change is saved. A change that fails later in
// provisioning is still persisted (see provisioningService.executeApplyChange),
// and the reconciler then treats everything in the desired state as the
// tenant's own.
func (o *Orchestrator) PreflightDatabases(ctx context.Context, current, desired *agentv1.DesiredState, tenantIDs ...string) error {
	return o.preflightDatabases(ctx, nil, current, desired, tenantIDs...)
}

// AdmitDatabases adds durable admission to PreflightDatabases. The caller holds
// the tenant locks of tenantIDs (state.Store.TenantLocks) through this call,
// provisioning, and persistence.
func (o *Orchestrator) AdmitDatabases(ctx context.Context, store *state.Store, current, desired *agentv1.DesiredState, tenantIDs ...string) error {
	return o.preflightDatabases(ctx, store, current, desired, tenantIDs...)
}

func (o *Orchestrator) preflightDatabases(ctx context.Context, store *state.Store, current, desired *agentv1.DesiredState, tenantIDs ...string) error {
	if err := o.refuseTenants(current); err != nil {
		return err
	}
	if err := o.refuseTenants(desired); err != nil {
		return err
	}
	if desired != nil {
		seen := map[string]bool{}
		for _, t := range desired.Tenants {
			if t == nil || t.Id == "" || seen[t.Id] {
				return fmt.Errorf("invalid or duplicate tenant identity")
			}
			seen[t.Id] = true
		}
	}
	if o.staticOnly {
		// No change here reaches a database server, and an account with
		// leftovers must still be removed and suspended.
		return nil
	}
	beforeByID := tenantsByID(current)
	afterByID := tenantsByID(desired)
	holdings := DatabaseHoldings(current, desired)
	byTenant := map[string][]db.Object{}

	var fresh []db.Object
	for _, id := range tenantIDs {
		before := databaseTenantInfo(beforeByID[id])
		after := databaseTenantInfo(afterByID[id])
		objs, err := db.CheckTenantChange(id, before, after, holdings)
		if err != nil {
			return fmt.Errorf("tenant %s: %w", id, err)
		}
		fresh = append(fresh, objs...)
		byTenant[id] = objs
	}
	if len(fresh) == 0 {
		return nil
	}

	p, err := o.registry.Get("db")
	if err != nil {
		return fmt.Errorf("verify new database objects: %w", err)
	}
	checker, ok := p.(unrecordedChecker)
	if !ok {
		return fmt.Errorf("verify new database objects: provisioner %q cannot check the server", p.Name())
	}
	if store == nil {
		return checker.CheckUnrecorded(ctx, fresh)
	}
	for _, id := range tenantIDs {
		if len(byTenant[id]) == 0 {
			continue
		}
		if err := AdmitDatabaseObjects(ctx, store, id, byTenant[id], checker.CheckUnrecorded); err != nil {
			return err
		}
	}
	return nil
}

// DatabaseHoldings indexes the databases and users every tenant in state
// records. A nil state holds nothing.
func DatabaseHoldings(states ...*agentv1.DesiredState) *db.Holdings {
	var tenants []*provisioner.TenantInfo
	for _, st := range states {
		if st == nil {
			continue
		}
		for _, t := range st.Tenants {
			tenants = append(tenants, databaseTenantInfo(t))
		}
	}
	return db.NewHoldings(tenants)
}

// RefuseObjectsHeldByOthers returns an error wrapping db.ErrOwnership when a
// tenant other than tenantID records one of objs in the stored desired state.
// It guards the paths that create database objects outside desired state: the
// app installer's shared database and the PostgreSQL cluster migration.
func RefuseObjectsHeldByOthers(store *state.Store, tenantID string, objs ...db.Object) error {
	st, err := LoadDesiredState(store)
	if err != nil {
		return err
	}
	claims, err := loadDatabaseClaims(store)
	if err != nil {
		return err
	}
	for _, obj := range objs {
		for _, claim := range claims {
			if claim.TenantID != tenantID && db.ObjectsConflict(claim.Object, obj) {
				return fmt.Errorf("%w: %s %q is recorded for another tenant", db.ErrOwnership, obj.Kind, obj.Name)
			}
		}
	}
	holdings := DatabaseHoldings(st)
	for _, obj := range objs {
		if holdings.HeldByOther(tenantID, obj) {
			return fmt.Errorf("%w: %s %q is recorded for another tenant", db.ErrOwnership, obj.Kind, obj.Name)
		}
	}
	return nil
}

func tenantsByID(st *agentv1.DesiredState) map[string]*agentv1.Tenant {
	out := map[string]*agentv1.Tenant{}
	if st == nil {
		return out
	}
	for _, t := range st.Tenants {
		if t == nil {
			continue
		}
		out[t.Id] = t
	}
	return out
}

// databaseTenantInfo carries only what the ownership checks read.
func databaseTenantInfo(t *agentv1.Tenant) *provisioner.TenantInfo {
	if t == nil {
		return nil
	}
	return &provisioner.TenantInfo{
		ID:            t.Id,
		Databases:     databaseInfosFromProto(t.Databases),
		DatabaseUsers: databaseUserInfosFromProto(t.DatabaseUsers),
	}
}
