package orchestrator

import (
	"context"
	"fmt"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// ReconcileSharedGrants covers app databases outside tenant.Databases.
// The caller holds the tenant lock. As in loadDatabaseClaims, the record
// key establishes ownership without decrypting the cached credential.
func (o *Orchestrator) ReconcileSharedGrants(ctx context.Context, store *state.Store, tenantID string) (bool, error) {
	record, err := store.Get("shared_db", tenantID)
	if err != nil {
		return false, fmt.Errorf("read shared database record: %w", err)
	}
	if len(record) == 0 {
		return false, nil
	}
	name := db.SharedDatabaseName(tenantID)
	if err := RequireDatabaseObjects(store, tenantID, []db.Object{
		{Engine: db.FamilyMariaDB, Kind: db.KindDatabase, Name: name},
		{Engine: db.FamilyMariaDB, Kind: db.KindUser, Name: name},
	}); err != nil {
		return false, fmt.Errorf("verify shared database ownership: %w", err)
	}
	p, err := o.registry.Get("db")
	if err != nil {
		return false, err
	}
	repair, ok := p.(interface {
		ReconcileSharedGrants(context.Context, string) (bool, error)
	})
	if !ok {
		return false, fmt.Errorf("database provisioner cannot reconcile shared grants")
	}
	return repair.ReconcileSharedGrants(ctx, tenantID)
}
