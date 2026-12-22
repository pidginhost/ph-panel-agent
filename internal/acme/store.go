package acme

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const bundleBucket = "acme_bundles"

// BundleRecord is the metadata for one ACME-managed SAN certificate bundle.
type BundleRecord struct {
	// Isolated keeps a site that failed SAN validation on its own certificate.
	Isolated       bool     `json:"isolated,omitempty"`
	BundleID       string   `json:"bundle_id"`
	TenantID       string   `json:"tenant_id"`
	TenantUsername string   `json:"tenant_username"`
	Domains        []string `json:"domains"`
	// Extra SANs share a primary domain's vhost and certificate directory.
	// The JSON name predates aliases on sites other than static ones.
	StaticAliases       []string  `json:"static_aliases,omitempty"`
	ChallengeType       string    `json:"challenge_type"`
	DNSProvider         string    `json:"dns_provider"`
	IssuedAt            time.Time `json:"issued_at"`
	ExpiresAt           time.Time `json:"expires_at"`
	LastRenewalAttempt  time.Time `json:"last_renewal_attempt"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
}

// BundleID computes a deterministic ID from tenant, challenge class, and sorted domains.
func BundleID(tenantID, challengeType, dnsProvider string, domains []string) string {
	sorted := make([]string, len(domains))
	copy(sorted, domains)
	sort.Strings(sorted)
	input := tenantID + "|" + challengeType + "|" + dnsProvider + "|" + strings.Join(sorted, ",")
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}

// BundleStore provides CRUD operations for ACME bundle metadata in bbolt.
type BundleStore struct {
	store *state.Store
}

// NewBundleStore returns a BundleStore backed by the given state store.
func NewBundleStore(store *state.Store) *BundleStore {
	return &BundleStore{store: store}
}

// Put writes or updates a bundle record.
func (s *BundleStore) Put(rec *BundleRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal bundle %s: %w", rec.BundleID, err)
	}
	return s.store.Set(bundleBucket, rec.BundleID, data)
}

// Get returns a bundle record by ID, or nil if not found.
func (s *BundleStore) Get(bundleID string) (*BundleRecord, error) {
	data, err := s.store.Get(bundleBucket, bundleID)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, nil
	}
	var rec BundleRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, fmt.Errorf("unmarshal bundle %s: %w", bundleID, err)
	}
	return &rec, nil
}

// Delete removes a bundle record.
func (s *BundleStore) Delete(bundleID string) error {
	return s.store.Delete(bundleBucket, bundleID)
}

// All returns all bundle records.
func (s *BundleStore) All() ([]*BundleRecord, error) {
	var records []*BundleRecord
	err := s.store.ForEach(bundleBucket, func(key, value []byte) error {
		var rec BundleRecord
		if err := json.Unmarshal(value, &rec); err != nil {
			return fmt.Errorf("unmarshal bundle %s: %w", string(key), err)
		}
		records = append(records, &rec)
		return nil
	})
	return records, err
}

// ListByTenant returns all bundle records for a given tenant ID.
func (s *BundleStore) ListByTenant(tenantID string) ([]*BundleRecord, error) {
	var records []*BundleRecord
	err := s.store.ForEach(bundleBucket, func(key, value []byte) error {
		var rec BundleRecord
		if err := json.Unmarshal(value, &rec); err != nil {
			return fmt.Errorf("unmarshal bundle %s: %w", string(key), err)
		}
		if rec.TenantID == tenantID {
			records = append(records, &rec)
		}
		return nil
	})
	return records, err
}

// DeleteByTenant removes all bundle records owned by tenantID and returns the
// number successfully deleted. The count lets callers preserve an accurate
// partial result if a later deletion fails.
func (s *BundleStore) DeleteByTenant(tenantID string) (int, error) {
	records, err := s.ListByTenant(tenantID)
	if err != nil {
		return 0, fmt.Errorf("list bundles: %w", err)
	}
	deleted := 0
	var errs []error
	for _, rec := range records {
		if err := s.Delete(rec.BundleID); err != nil {
			errs = append(errs, fmt.Errorf("delete bundle %s: %w", rec.BundleID, err))
			continue
		}
		deleted++
	}
	return deleted, errors.Join(errs...)
}

// DeleteByTenantDomains removes bundle records for tenantID that contain at
// least one of domains. Removing the whole SAN record is intentional: the next
// reconcile rebuilds a bundle for the remaining ACME-managed domains.
func (s *BundleStore) DeleteByTenantDomains(tenantID string, domains []string) error {
	domainSet := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		domainSet[domain] = struct{}{}
	}
	records, err := s.ListByTenant(tenantID)
	if err != nil {
		return fmt.Errorf("list bundles: %w", err)
	}

	var errs []error
	for _, rec := range records {
		matches := false
		for _, domain := range rec.Domains {
			if _, ok := domainSet[domain]; ok {
				matches = true
				break
			}
		}
		if matches {
			if err := s.Delete(rec.BundleID); err != nil {
				errs = append(errs, fmt.Errorf("delete bundle %s: %w", rec.BundleID, err))
			}
		}
	}
	return errors.Join(errs...)
}

const issueFailureBucket = "acme_issue_failures"

// IssueFailure is the retry state of a domain whose certificate issuance the
// CA refused, such as a domain whose DNS does not point at the node yet.
type IssueFailure struct {
	TenantID     string    `json:"tenant_id"`
	Domain       string    `json:"domain"`
	BundleID     string    `json:"bundle_id,omitempty"`
	FirstFailure time.Time `json:"first_failure"`
	Failures     int       `json:"failures"`
	NextAttempt  time.Time `json:"next_attempt"`
	LastError    string    `json:"last_error"`
}

func issueFailureKey(tenantID, domain string) string {
	return tenantID + "|" + domain
}

// PutIssueFailure writes or updates a domain's issuance retry state.
func (s *BundleStore) PutIssueFailure(f *IssueFailure) error {
	data, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("marshal issuance failure %s: %w", f.Domain, err)
	}
	return s.store.Set(issueFailureBucket, issueFailureKey(f.TenantID, f.Domain), data)
}

// GetIssueFailure returns a domain's issuance retry state, or nil if its
// last issuance did not fail.
func (s *BundleStore) GetIssueFailure(tenantID, domain string) (*IssueFailure, error) {
	data, err := s.store.Get(issueFailureBucket, issueFailureKey(tenantID, domain))
	if err != nil || data == nil {
		return nil, err
	}
	var f IssueFailure
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("unmarshal issuance failure %s: %w", domain, err)
	}
	return &f, nil
}

// DeleteIssueFailure forgets a domain's issuance retry state.
func (s *BundleStore) DeleteIssueFailure(tenantID, domain string) error {
	return s.store.Delete(issueFailureBucket, issueFailureKey(tenantID, domain))
}

// ListIssueFailuresByTenant returns the issuance retry state of every
// domain of tenantID whose last issuance failed.
func (s *BundleStore) ListIssueFailuresByTenant(tenantID string) ([]*IssueFailure, error) {
	var out []*IssueFailure
	err := s.store.ForEach(issueFailureBucket, func(key, value []byte) error {
		var f IssueFailure
		if err := json.Unmarshal(value, &f); err != nil {
			return fmt.Errorf("unmarshal issuance failure %s: %w", string(key), err)
		}
		if f.TenantID == tenantID {
			out = append(out, &f)
		}
		return nil
	})
	return out, err
}

// DeleteIssueFailuresByTenant forgets the issuance retry state of every
// domain of tenantID.
func (s *BundleStore) DeleteIssueFailuresByTenant(tenantID string) error {
	failures, err := s.ListIssueFailuresByTenant(tenantID)
	if err != nil {
		return err
	}
	var errs []error
	for _, f := range failures {
		if err := s.DeleteIssueFailure(f.TenantID, f.Domain); err != nil {
			errs = append(errs, fmt.Errorf("delete issuance failure %s: %w", f.Domain, err))
		}
	}
	return errors.Join(errs...)
}
