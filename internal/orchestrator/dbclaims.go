package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const databaseClaimsBucket = "database_ownership"

type databaseClaim struct {
	TenantID string
	Object   db.Object
}

// stateReader is what reading desired state and claims needs. *state.Store
// and *state.Tx both provide it, so admission runs the same ownership check
// before the server probe and again inside the transaction that records it.
type stateReader interface {
	Get(bucket, key string) ([]byte, error)
	ForEach(bucket string, fn func(key, value []byte) error) error
}

func loadDatabaseClaims(store stateReader) ([]databaseClaim, error) {
	raw, err := store.Get(databaseClaimsBucket, "claims")
	if err != nil {
		return nil, fmt.Errorf("load database claims: %w", err)
	}
	var claims []databaseClaim
	if len(raw) != 0 {
		if err := json.Unmarshal(raw, &claims); err != nil {
			return nil, fmt.Errorf("decode database claims: %w", err)
		}
	}
	// The app manager stored encrypted credentials before admission records
	// existed. The bucket key and deterministic name are sufficient ownership
	// evidence; no credential needs to be decrypted here.
	err = store.ForEach("shared_db", func(key, _ []byte) error {
		id := string(key)
		for _, kind := range []string{db.KindDatabase, db.KindUser} {
			claim := databaseClaim{TenantID: id, Object: db.Object{Engine: db.FamilyMariaDB, Kind: kind, Name: db.SharedDatabaseName(id)}}
			found := false
			for _, existing := range claims {
				if existing == claim {
					found = true
					break
				}
			}
			if !found {
				claims = append(claims, claim)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load shared database ownership: %w", err)
	}
	return claims, nil
}

// RecordSharedDatabaseClaims stores, as admission records, the ownership
// that the keys of the shared_db bucket imply, so a caller can delete that
// bucket in the same transaction without releasing the databases.
func RecordSharedDatabaseClaims(tx *state.Tx) error {
	claims, err := loadDatabaseClaims(tx)
	if err != nil {
		return err
	}
	return putDatabaseClaims(tx, claims)
}

func putDatabaseClaims(tx *state.Tx, claims []databaseClaim) error {
	raw, err := json.Marshal(claims)
	if err != nil {
		return fmt.Errorf("encode database claims: %w", err)
	}
	if err := tx.Put(databaseClaimsBucket, "claims", raw); err != nil {
		return fmt.Errorf("save database claims: %w", err)
	}
	return nil
}

func tenantDatabaseObjects(t *agentv1.Tenant) []db.Object {
	var objects []db.Object
	if t == nil {
		return objects
	}
	for _, d := range t.Databases {
		objects = append(objects, db.Object{Engine: db.Family(d.Engine), Kind: db.KindDatabase, Name: d.Name})
		if d.Username != "" {
			objects = append(objects, db.Object{Engine: db.Family(d.Engine), Kind: db.KindUser, Name: d.Username})
		}
	}
	for _, u := range t.DatabaseUsers {
		objects = append(objects, db.Object{Engine: db.Family(u.Engine), Kind: db.KindUser, Name: u.Username})
	}
	return objects
}

func recordedDatabaseClaims(st *agentv1.DesiredState, claims []databaseClaim) []databaseClaim {
	out := append([]databaseClaim(nil), claims...)
	if st != nil {
		for _, t := range st.Tenants {
			for _, obj := range tenantDatabaseObjects(t) {
				out = append(out, databaseClaim{TenantID: t.Id, Object: obj})
			}
		}
	}
	return out
}

// unclaimedObjects distinguishes exact existing ownership from merely similar
// names. MariaDB database case folding is conservative for foreign conflicts,
// but cannot authorize adopting a differently cased object on a Linux server.
func unclaimedObjects(tenantID string, objects []db.Object, claims []databaseClaim) ([]db.Object, error) {
	if strings.TrimSpace(tenantID) == "" {
		return nil, fmt.Errorf("%w: tenant id is required", db.ErrOwnership)
	}
	own, foreign := map[db.Object]bool{}, map[db.Object]bool{}
	for _, claim := range claims {
		if claim.TenantID == tenantID {
			own[claim.Object] = true
		} else {
			foreign[claim.Object.ConflictKey()] = true
		}
	}
	var fresh []db.Object
	for _, obj := range objects {
		obj.Engine = db.Family(obj.Engine)
		if err := db.ValidateIdentifier(obj.Engine, obj.Name); err != nil {
			return nil, err
		}
		if obj.Kind == db.KindUser {
			if err := db.ValidateUserIdentifier(obj.Engine, obj.Name); err != nil {
				return nil, err
			}
		}
		if obj.Kind != db.KindDatabase && obj.Kind != db.KindUser {
			return nil, fmt.Errorf("invalid database object kind %q", obj.Kind)
		}
		if foreign[obj.ConflictKey()] {
			return nil, fmt.Errorf("%w: %s %q is recorded for another tenant", db.ErrOwnership, obj.Kind, obj.Name)
		}
		if !own[obj] {
			fresh = append(fresh, obj)
		}
	}
	return fresh, nil
}

// AdmitDatabaseObjects probes new names and durably records authorization
// BEFORE DDL. A partial create or failed desired-state save can then converge
// without treating the agent's own objects as foreign. Callers hold the
// tenant's lock (state.Store.TenantLocks) from loading state through DDL and
// saving desired state; other tenants admit in parallel. The server probe
// runs outside any transaction, so the ownership check is repeated inside the
// transaction that records the claims: of two tenants probing the same name,
// the first to record keeps it and the other gets db.ErrOwnership. Claims
// contain identifiers only, never passwords.
func AdmitDatabaseObjects(ctx context.Context, store *state.Store, tenantID string, objects []db.Object, check func(context.Context, []db.Object) error) error {
	_, fresh, err := unrecordedObjects(store, tenantID, objects)
	if err != nil {
		return err
	}
	if len(fresh) > 0 {
		if err := check(ctx, fresh); err != nil {
			return err
		}
	}
	return store.Transact(func(tx *state.Tx) error {
		if err := forgetPendingDatabases(tx, tenantID, objects); err != nil {
			return err
		}
		claims, still, err := unrecordedObjects(tx, tenantID, fresh)
		if err != nil {
			return err
		}
		if len(still) == 0 {
			return nil
		}
		for _, obj := range still {
			claims = append(claims, databaseClaim{TenantID: tenantID, Object: obj})
		}
		return putDatabaseClaims(tx, claims)
	})
}

// unrecordedObjects returns the stored claims and the objects tenantID does
// not hold yet, or the ownership error when another tenant holds one.
func unrecordedObjects(r stateReader, tenantID string, objects []db.Object) ([]databaseClaim, []db.Object, error) {
	st, err := loadDesiredStateFrom(r)
	if err != nil {
		return nil, nil, err
	}
	claims, err := loadDatabaseClaims(r)
	if err != nil {
		return nil, nil, err
	}
	fresh, err := unclaimedObjects(tenantID, objects, recordedDatabaseClaims(st, claims))
	if err != nil {
		return nil, nil, err
	}
	return claims, fresh, nil
}

// RequireDatabaseObjects checks recorded ownership, including names still
// reserved after a failed drop. A database and login requested together
// (a migration target) must also be safe to use as a pair.
func RequireDatabaseObjects(store *state.Store, tenantID string, objects []db.Object) error {
	_, fresh, err := unrecordedObjects(store, tenantID, objects)
	if err != nil {
		return err
	}
	if len(fresh) != 0 {
		return fmt.Errorf("%w: import target has not been admitted for tenant", db.ErrOwnership)
	}
	var database, login bool
	targets := make(map[db.Object]bool, len(objects))
	for _, obj := range objects {
		database = database || obj.Kind == db.KindDatabase
		login = login || obj.Kind == db.KindUser
		targets[obj.ConflictKey()] = true
	}
	if !database || !login {
		return nil
	}
	entry, err := loadPending(store, tenantID)
	if err != nil || entry == nil {
		return err
	}
	st, err := LoadDesiredState(store)
	if err != nil {
		return err
	}
	live := map[db.Object]bool{}
	for _, obj := range tenantDatabaseObjects(tenantsByID(st)[tenantID]) {
		live[obj] = true
	}
	for _, pending := range tenantDatabaseObjects(entry) {
		if !live[pending] && targets[pending.ConflictKey()] {
			return fmt.Errorf("%w: import target pending removal", db.ErrOwnership)
		}
	}
	return nil
}

// ReleaseDatabaseClaims releases only objects removed by a successful sync.
// Pending migration/shared-database claims absent from desired state survive.
func ReleaseDatabaseClaims(store *state.Store, before, after *agentv1.DesiredState) error {
	return store.Transact(func(tx *state.Tx) error {
		return releaseDatabaseClaims(tx, before, after)
	})
}

// releaseDatabaseClaims is ReleaseDatabaseClaims inside a caller's
// transaction, so a desired-state save and its release commit together.
func releaseDatabaseClaims(tx *state.Tx, before, after *agentv1.DesiredState) error {
	claims, err := loadDatabaseClaims(tx)
	if err != nil {
		return err
	}
	removed := map[databaseClaim]bool{}
	for _, old := range recordedDatabaseClaims(before, nil) {
		removed[old] = true
	}
	for _, current := range recordedDatabaseClaims(after, nil) {
		delete(removed, current)
	}
	kept := make([]databaseClaim, 0, len(claims))
	for _, claim := range claims {
		if !removed[claim] {
			kept = append(kept, claim)
		}
	}
	if len(kept) == len(claims) {
		return nil
	}
	return putDatabaseClaims(tx, kept)
}
