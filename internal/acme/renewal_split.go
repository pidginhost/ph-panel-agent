package acme

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

	legoacme "github.com/go-acme/lego/v5/acme"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// lego's domain error exposes Has without exporting its concrete type.
// Never guess a hostname by parsing the CA's human-readable detail.
type failedIdentifiers interface {
	error
	Has(string) bool
}

func splitValidationFailure(parent *BundleRecord, tenant *agentv1.Tenant, cause error) (*BundleRecord, []*BundleRecord) {
	if len(parent.Domains) < 2 || IsRateLimited(cause) {
		return nil, nil
	}
	failures, ok := errors.AsType[failedIdentifiers](cause)
	if !ok {
		return nil, nil
	}
	problem, ok := errors.AsType[*legoacme.ProblemDetails](cause)
	if !ok {
		return nil, nil
	}
	switch problem.Type {
	case legoacme.DNSErrorType, legoacme.ConnectionErrorType, legoacme.UnauthorizedErrorType:
	default:
		return nil, nil
	}
	aliases := make(map[string][]string)
	for _, d := range tenant.Domains {
		aliases[d.Name] = d.Aliases
	}
	healthy := *parent
	healthy.Domains = nil
	healthy.StaticAliases = nil
	var isolated []*BundleRecord
	for _, name := range parent.Domains {
		a := aliases[name]
		if failures.Has(name) || slices.ContainsFunc(a, failures.Has) {
			child := *parent
			child.Isolated = true
			child.Domains = []string{name}
			child.StaticAliases = slices.Clone(a)
			child.BundleID = BundleID(parent.TenantID, parent.ChallengeType, parent.DNSProvider, slices.Concat(child.Domains, a))
			isolated = append(isolated, &child)
			continue
		}
		healthy.Domains = append(healthy.Domains, name)
		healthy.StaticAliases = append(healthy.StaticAliases, a...)
	}
	if len(isolated) == 0 || len(healthy.Domains) == 0 {
		return nil, nil
	}
	healthy.BundleID = BundleID(parent.TenantID, parent.ChallengeType, parent.DNSProvider, slices.Concat(healthy.Domains, healthy.StaticAliases))
	return &healthy, isolated
}

// All children inherit the old expiry. If the process stops here, nginx
// still serves the old pairs and the next pass can renew each child.
func (s *BundleStore) splitBundle(parent *BundleRecord, children []*BundleRecord) error {
	return s.store.Transact(func(tx *state.Tx) error {
		data, err := tx.Get(bundleBucket, parent.BundleID)
		if err != nil {
			return err
		}
		var current BundleRecord
		if json.Unmarshal(data, &current) != nil || !reflect.DeepEqual(&current, parent) {
			return fmt.Errorf("renewal bundle %s changed before split", parent.BundleID)
		}
		for _, child := range children {
			prior, err := tx.Get(bundleBucket, child.BundleID)
			if err != nil {
				return err
			}
			if prior != nil {
				return fmt.Errorf("renewal bundle %s already exists", child.BundleID)
			}
			raw, err := json.Marshal(child)
			if err != nil {
				return err
			}
			if err := tx.Put(bundleBucket, child.BundleID, raw); err != nil {
				return err
			}
		}
		return tx.Delete(bundleBucket, parent.BundleID)
	})
}
