package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TenantIdentityBucket is the bbolt bucket where tenant identity rows
// live. Keyed by tenant id (a stable opaque string the panel
// allocates; the agent never invents one).
const TenantIdentityBucket = "tenant_identity"

// TenantIdentity is the host-resolved Unix identity for one tenant.
// It is populated by the system provisioner after CreateUser and
// LookupUserIDs succeed; consumers (mail provisioner, Maildir
// migration, bootstrap reconciliation) read it instead of falling
// back to a static identity like vmail.
type TenantIdentity struct {
	TenantID   string    `json:"tenant_id"`
	Username   string    `json:"username"`
	HomeDir    string    `json:"home_dir"`
	UID        int       `json:"uid"`
	GID        int       `json:"gid"`
	ResolvedAt time.Time `json:"resolved_at"`
}

// ErrTenantIdentityNotFound signals a missing identity row. Callers
// must treat this as a hard error for that tenant; no consumer is
// allowed to fall back to the legacy vmail identity.
var ErrTenantIdentityNotFound = errors.New("tenant identity: not found")

// ErrTenantIdentityInvalid signals a row that exists but is unusable
// (uid/gid zero, mismatched username, etc.). Same handling: hard
// error per tenant, no fallback.
var ErrTenantIdentityInvalid = errors.New("tenant identity: invalid")

// SaveTenantIdentity writes one identity row keyed by TenantID. The
// store enforces the agent state-store JSON+bbolt-bucket pattern; no
// migration slot is required because bbolt buckets are created on
// first write.
func (s *Store) SaveTenantIdentity(id TenantIdentity) error {
	id = normalizeTenantIdentity(id)
	if err := validateTenantIdentity(id); err != nil {
		return err
	}
	body, err := json.Marshal(id)
	if err != nil {
		return fmt.Errorf("marshal tenant identity: %w", err)
	}
	return s.Set(TenantIdentityBucket, id.TenantID, body)
}

// LoadTenantIdentity reads one identity row by TenantID. It rejects
// rows whose username does not match the supplied expectedUsername;
// the caller passes the username from desired state so a stale row
// (tenant renamed on the host but desired-state still pointing at
// the old account) cannot leak into mail or migration code paths.
func (s *Store) LoadTenantIdentity(tenantID, expectedUsername string) (TenantIdentity, error) {
	if tenantID == "" {
		return TenantIdentity{}, fmt.Errorf("%w: tenant id required", ErrTenantIdentityInvalid)
	}
	raw, err := s.Get(TenantIdentityBucket, tenantID)
	if err != nil {
		return TenantIdentity{}, fmt.Errorf("read tenant identity: %w", err)
	}
	if len(raw) == 0 {
		return TenantIdentity{}, fmt.Errorf("%w: tenant_id=%s", ErrTenantIdentityNotFound, tenantID)
	}
	var id TenantIdentity
	if err := json.Unmarshal(raw, &id); err != nil {
		return TenantIdentity{}, fmt.Errorf("unmarshal tenant identity: %w", err)
	}
	id = normalizeTenantIdentity(id)
	if err := validateTenantIdentityForKey(id, tenantID); err != nil {
		return TenantIdentity{}, err
	}
	if expectedUsername != "" && id.Username != expectedUsername {
		return TenantIdentity{}, fmt.Errorf("%w: tenant_id=%s row username=%q desired username=%q",
			ErrTenantIdentityInvalid, tenantID, id.Username, expectedUsername)
	}
	return id, nil
}

// DeleteTenantIdentity removes one row. Called when a tenant is
// deprovisioned. Missing rows are not an error so the call is
// idempotent.
func (s *Store) DeleteTenantIdentity(tenantID string) error {
	if tenantID == "" {
		return nil
	}
	return s.Delete(TenantIdentityBucket, tenantID)
}

// ForEachTenantIdentity walks every persisted identity. Used by
// bootstrap reconciliation and the Maildir migration runner. The
// iterator copies key/value bytes so callbacks may retain the
// returned identity.
func (s *Store) ForEachTenantIdentity(fn func(id TenantIdentity) error) error {
	return s.ForEach(TenantIdentityBucket, func(key, value []byte) error {
		var id TenantIdentity
		if err := json.Unmarshal(value, &id); err != nil {
			return fmt.Errorf("unmarshal tenant identity row: %w", err)
		}
		id = normalizeTenantIdentity(id)
		if err := validateTenantIdentityForKey(id, string(key)); err != nil {
			return err
		}
		return fn(id)
	})
}

func normalizeTenantIdentity(id TenantIdentity) TenantIdentity {
	id.ResolvedAt = id.ResolvedAt.UTC()
	return id
}

func validateTenantIdentityForKey(id TenantIdentity, tenantID string) error {
	if err := validateTenantIdentity(id); err != nil {
		return err
	}
	if id.TenantID != tenantID {
		return fmt.Errorf("%w: bucket key tenant_id=%s row tenant_id=%s",
			ErrTenantIdentityInvalid, tenantID, id.TenantID)
	}
	return nil
}

func validateTenantIdentity(id TenantIdentity) error {
	if strings.TrimSpace(id.TenantID) == "" {
		return fmt.Errorf("%w: tenant_id is empty", ErrTenantIdentityInvalid)
	}
	if strings.TrimSpace(id.Username) == "" {
		return fmt.Errorf("%w: username is empty for tenant_id=%s", ErrTenantIdentityInvalid, id.TenantID)
	}
	if id.UID == 0 || id.GID == 0 {
		return fmt.Errorf("%w: tenant_id=%s uid=%d gid=%d (zero is reserved for root and is rejected)",
			ErrTenantIdentityInvalid, id.TenantID, id.UID, id.GID)
	}
	if strings.TrimSpace(id.HomeDir) == "" {
		return fmt.Errorf("%w: home_dir is empty for tenant_id=%s", ErrTenantIdentityInvalid, id.TenantID)
	}
	return nil
}
