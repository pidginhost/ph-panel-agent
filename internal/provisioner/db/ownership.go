package db

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// Object kinds. Databases and users are separate namespaces on both engines.
const (
	KindDatabase = "database"
	KindUser     = "user"
)

// ErrOwnership means a desired-state change would give a tenant a database
// object that is reserved, that another tenant on this node records, or that
// the tenant cannot grant on.
var ErrOwnership = errors.New("database object not owned by tenant")

// ErrUnrecordedObject means a database or user a tenant asks for already
// exists on the server although no tenant's desired state records it. The
// agent does not adopt it: CREATE ... IF NOT EXISTS would pass silently and
// the GRANT, ALTER USER/ROLE and ALTER DATABASE OWNER that follow would act on
// an object that belongs to someone else.
var ErrUnrecordedObject = errors.New("database object exists but is not recorded for the tenant")

// Object names one database or user on a node's database server.
type Object struct {
	Engine string
	Kind   string
	Name   string
}

type holdingKey struct {
	family string
	kind   string
	name   string // MariaDB database names may fold case; login names do not
}

func keyFor(engine, kind, name string) holdingKey {
	if Family(engine) == FamilyMariaDB && kind == KindDatabase {
		name = strings.ToLower(name)
	}
	return holdingKey{family: Family(engine), kind: kind, name: name}
}

// ObjectsConflict reports whether two names can address the same server object.
func ObjectsConflict(a, b Object) bool {
	return keyFor(a.Engine, a.Kind, a.Name) == keyFor(b.Engine, b.Kind, b.Name)
}

// Holdings indexes which tenants' desired state records each database object
// on this node. A database's owner user counts as a user the tenant holds.
type Holdings struct {
	holders map[holdingKey]map[string]struct{}
	shared  map[string]string // lowercased shared database name -> tenant id
}

// NewHoldings indexes the databases and users of every tenant given. Only ID,
// Databases and DatabaseUsers are read.
func NewHoldings(tenants []*provisioner.TenantInfo) *Holdings {
	h := &Holdings{holders: map[holdingKey]map[string]struct{}{}, shared: map[string]string{}}
	for _, t := range tenants {
		if t == nil {
			continue
		}
		h.shared[strings.ToLower(SharedDatabaseName(t.ID))] = t.ID
		for _, d := range t.Databases {
			h.add(keyFor(d.Engine, KindDatabase, d.Name), t.ID)
			if d.Username != "" {
				h.add(keyFor(d.Engine, KindUser, d.Username), t.ID)
			}
		}
		for _, u := range t.DatabaseUsers {
			h.add(keyFor(u.Engine, KindUser, u.Username), t.ID)
		}
	}
	return h
}

func (h *Holdings) add(k holdingKey, tenantID string) {
	set, ok := h.holders[k]
	if !ok {
		set = map[string]struct{}{}
		h.holders[k] = set
	}
	set[tenantID] = struct{}{}
}

// HeldByOther reports whether a tenant other than tenantID records obj.
func (h *Holdings) HeldByOther(tenantID string, obj Object) bool {
	for holder := range h.holders[keyFor(obj.Engine, obj.Kind, obj.Name)] {
		if holder != tenantID {
			return true
		}
	}
	return false
}

// sharedNameOfOther reports whether name is, or looks like, the shared
// database of a tenant other than tenantID. Only the app installer's
// SharedDBManager creates those, and never through desired state.
func (h *Holdings) sharedNameOfOther(tenantID, name string) bool {
	lower := strings.ToLower(name)
	if lower == strings.ToLower(SharedDatabaseName(tenantID)) {
		return false
	}
	if owner, ok := h.shared[lower]; ok && owner != tenantID {
		return true
	}
	return sharedNameRe.MatchString(lower)
}

// CheckTenantChange checks what one tenant's desired state adds, changes or
// drops between before and after (either may be nil) against the reserved
// names and against others, the holdings of every tenant after the change.
// It returns the objects the change makes new to the tenant; they must not
// already exist on the server (see Provisioner.CheckUnrecorded). Entries that
// did not change are checked too: Provision and Reconcile reapply their DDL.
func CheckTenantChange(tenantID string, before, after *provisioner.TenantInfo, others *Holdings) ([]Object, error) {
	var beforeDBs []provisioner.DatabaseInfo
	var beforeUsers []provisioner.DatabaseUserInfo
	if before != nil {
		beforeDBs, beforeUsers = before.Databases, before.DatabaseUsers
	}
	var afterDBs []provisioner.DatabaseInfo
	var afterUsers []provisioner.DatabaseUserInfo
	if after != nil {
		afterDBs, afterUsers = after.Databases, after.DatabaseUsers
	}

	// Users the tenant already had before the change, as owners or as
	// standalone users. Reusing one is not an adoption.
	recordedUsers := map[holdingKey]struct{}{}
	for _, d := range beforeDBs {
		if d.Username != "" {
			recordedUsers[keyFor(d.Engine, KindUser, d.Username)] = struct{}{}
		}
	}
	for _, u := range beforeUsers {
		recordedUsers[keyFor(u.Engine, KindUser, u.Username)] = struct{}{}
	}
	// Grants name databases exactly as the tenant's state records them.
	type ownDatabase struct{ family, name string }
	ownDatabases := map[ownDatabase]struct{}{}
	for _, d := range afterDBs {
		ownDatabases[ownDatabase{family: Family(d.Engine), name: d.Name}] = struct{}{}
	}

	var fresh []Object
	seen := map[Object]struct{}{}
	addFresh := func(obj Object) {
		// Do not fold case here: both spellings can exist on a Linux MariaDB
		// server, and each one needs its own unrecorded-object probe.
		k := obj
		k.Engine = Family(k.Engine)
		if _, dup := seen[k]; dup {
			return
		}
		seen[k] = struct{}{}
		fresh = append(fresh, obj)
	}

	beforeDBByName := make(map[string]provisioner.DatabaseInfo, len(beforeDBs))
	for _, d := range beforeDBs {
		beforeDBByName[d.Name] = d
	}
	for _, d := range afterDBs {
		prev, existed := beforeDBByName[d.Name]
		if existed && prev.Engine != d.Engine {
			return nil, fmt.Errorf("%w: database %q: engine change is not supported in-place", ErrOwnership, d.Name)
		}
		if err := ValidateIdentifier(d.Engine, d.Name); err != nil {
			return nil, fmt.Errorf("%w: database %q: %w", ErrOwnership, d.Name, err)
		}
		if d.Username != "" {
			if err := ValidateUserIdentifier(d.Engine, d.Username); err != nil {
				return nil, fmt.Errorf("%w: database %q owner: %w", ErrOwnership, d.Name, err)
			}
		}
		if Family(d.Engine) == FamilyMariaDB && others.sharedNameOfOther(tenantID, d.Name) {
			return nil, fmt.Errorf("%w: database %q is another tenant's shared database", ErrOwnership, d.Name)
		}
		dbObj := Object{Engine: d.Engine, Kind: KindDatabase, Name: d.Name}
		if others.HeldByOther(tenantID, dbObj) {
			return nil, fmt.Errorf("%w: database %q is recorded for another tenant", ErrOwnership, d.Name)
		}
		if d.Username != "" {
			if Family(d.Engine) == FamilyMariaDB && others.sharedNameOfOther(tenantID, d.Username) {
				return nil, fmt.Errorf("%w: owner %q is another tenant's shared database user", ErrOwnership, d.Username)
			}
			owner := Object{Engine: d.Engine, Kind: KindUser, Name: d.Username}
			if others.HeldByOther(tenantID, owner) {
				return nil, fmt.Errorf("%w: database %q owner %q is recorded for another tenant", ErrOwnership, d.Name, d.Username)
			}
			if _, ok := recordedUsers[keyFor(d.Engine, KindUser, d.Username)]; !ok {
				addFresh(owner)
			}
		}
		if !existed {
			addFresh(dbObj)
		}
	}

	for _, u := range afterUsers {
		if err := ValidateUserIdentifier(u.Engine, u.Username); err != nil {
			return nil, fmt.Errorf("%w: database user %q: %w", ErrOwnership, u.Username, err)
		}
		if Family(u.Engine) == FamilyMariaDB && others.sharedNameOfOther(tenantID, u.Username) {
			return nil, fmt.Errorf("%w: user %q is another tenant's shared database user", ErrOwnership, u.Username)
		}
		userObj := Object{Engine: u.Engine, Kind: KindUser, Name: u.Username}
		if others.HeldByOther(tenantID, userObj) {
			return nil, fmt.Errorf("%w: database user %q is recorded for another tenant", ErrOwnership, u.Username)
		}
		for _, g := range u.Grants {
			if err := ValidateIdentifier(u.Engine, g.DatabaseName); err != nil {
				return nil, fmt.Errorf("%w: database user %q grant: %w", ErrOwnership, u.Username, err)
			}
			_, own := ownDatabases[ownDatabase{family: Family(u.Engine), name: g.DatabaseName}]
			ownShared := Family(u.Engine) == FamilyMariaDB && g.DatabaseName == SharedDatabaseName(tenantID)
			if others.HeldByOther(tenantID, Object{Engine: u.Engine, Kind: KindDatabase, Name: g.DatabaseName}) {
				return nil, fmt.Errorf("%w: grant on database %q: not one of this tenant's databases (recorded for another tenant)", ErrOwnership, g.DatabaseName)
			}
			if !own && !ownShared {
				return nil, fmt.Errorf("%w: database user %q grant on %q: not one of this tenant's databases", ErrOwnership, u.Username, g.DatabaseName)
			}
		}
		if _, ok := recordedUsers[keyFor(u.Engine, KindUser, u.Username)]; !ok {
			addFresh(userObj)
		}
	}

	// Dropping runs DROP DATABASE and DROP USER/ROLE for the database owner
	// too. Never do that to an object another tenant still records.
	afterDBNames := make(map[string]struct{}, len(afterDBs))
	for _, d := range afterDBs {
		afterDBNames[d.Name] = struct{}{}
	}
	for _, d := range beforeDBs {
		if _, kept := afterDBNames[d.Name]; kept {
			continue
		}
		if others.HeldByOther(tenantID, Object{Engine: d.Engine, Kind: KindDatabase, Name: d.Name}) {
			return nil, fmt.Errorf("%w: refusing to drop database %q: another tenant records it", ErrOwnership, d.Name)
		}
		if d.Username != "" && others.HeldByOther(tenantID, Object{Engine: d.Engine, Kind: KindUser, Name: d.Username}) {
			return nil, fmt.Errorf("%w: refusing to drop database %q: another tenant records its owner %q", ErrOwnership, d.Name, d.Username)
		}
	}
	afterUserKeys := make(map[string]struct{}, len(afterUsers))
	for _, u := range afterUsers {
		afterUserKeys[databaseUserKey(u)] = struct{}{}
	}
	for _, u := range beforeUsers {
		if _, kept := afterUserKeys[databaseUserKey(u)]; kept {
			continue
		}
		if others.HeldByOther(tenantID, Object{Engine: u.Engine, Kind: KindUser, Name: u.Username}) {
			return nil, fmt.Errorf("%w: refusing to drop database user %q: another tenant records it", ErrOwnership, u.Username)
		}
	}
	return fresh, nil
}

// CheckUnrecorded returns an error for the first object that already exists
// on its server. Callers pass only objects no tenant's desired state records
// (CheckTenantChange's result), so an existing one belongs to the server, an
// operator, or a tenant this node has forgotten. A PostgreSQL replica answers
// nothing: only the primary creates objects, and it makes the same check
// before it does.
func (p *Provisioner) CheckUnrecorded(ctx context.Context, objs []Object) error {
	for _, obj := range objs {
		engine, err := p.engineFor(obj.Engine)
		if err != nil {
			return err
		}
		exists, err := engine.ObjectExists(ctx, obj.Kind, obj.Name)
		if errors.Is(err, ErrReplicaSkip) {
			continue
		}
		if err != nil {
			return fmt.Errorf("check %s %q: %w", obj.Kind, obj.Name, err)
		}
		if exists {
			return fmt.Errorf("%w: %s %q already exists on the %s server", ErrUnrecordedObject, obj.Kind, obj.Name, Family(obj.Engine))
		}
	}
	return nil
}
