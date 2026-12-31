package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// staticZoneBucket records the zones a static node was given, one key for
// each name, so that accounts change it without sharing a value. A name is
// recorded before its zone is made and leaves once the dns stage has deleted
// it. A removal reaches the DNS server only for these names, or for a domain
// that still carries records: most accounts have no zone, and removing one
// must not wait for a DNS server it does not use.
const staticZoneBucket = "static_zones"

// WithZoneRecord sets the store a static node with DNS records its zones in.
// Returns the orchestrator for chaining.
func (o *Orchestrator) WithZoneRecord(store *state.Store) *Orchestrator {
	o.zoneRecord = store
	return o
}

// RecordedZones returns the names of the zones a static node was given,
// lower-case without the trailing dot.
func RecordedZones(store *state.Store) (map[string]bool, error) {
	recorded := map[string]bool{}
	err := store.ForEach(staticZoneBucket, func(name, _ []byte) error {
		recorded[string(name)] = true
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read zone record: %w", err)
	}
	return recorded, nil
}

// staticDNSStage is fn as the dns stage of a static node runs it: on the
// zones of that node only, keeping their record.
func (o *Orchestrator) staticDNSStage(kind chainKind, fn provisionFunc) provisionFunc {
	return func(p provisioner.Provisioner, ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
		recorded, err := o.recordedZones(tenant)
		if err != nil {
			return nil, err
		}
		target := staticZones(tenant, recorded, kind)
		if len(target.Domains) == 0 && len(target.RemovedDomains) == 0 {
			return &provisioner.Result{}, nil
		}
		// Intent first: a creation that stops halfway leaves no zone the
		// record does not name.
		if kind != deleteChain {
			if err := o.recordZones(tenant.ID, target.Domains, recorded); err != nil {
				return nil, err
			}
		}
		result, err := fn(p, ctx, target)
		if err != nil {
			return result, err
		}
		return result, o.forgetZones(deletedZones(target, kind))
	}
}

// staticZones returns a copy of t with only the domains the dns stage has
// work for. A zone is made for a domain that came with DNS records, which a
// zone in the panel always has. A deletion also reaches a recorded zone,
// whatever the last state says of it.
func staticZones(t *provisioner.TenantInfo, recorded map[string]bool, kind chainKind) *provisioner.TenantInfo {
	neither := func(d provisioner.DomainInfo) bool {
		return len(d.DNSRecords) == 0 && !recorded[siteName(d.Name)]
	}
	out := *t
	out.RemovedDomains = slices.DeleteFunc(slices.Clone(t.RemovedDomains), neither)
	if kind == deleteChain {
		out.Domains = slices.DeleteFunc(slices.Clone(t.Domains), neither)
	} else {
		out.Domains = slices.DeleteFunc(slices.Clone(t.Domains), func(d provisioner.DomainInfo) bool {
			return len(d.DNSRecords) == 0
		})
	}
	return &out
}

// deletedZones names the zones a successful dns stage deleted for target. A
// domain removed under one spelling and added under another is not one.
func deletedZones(target *provisioner.TenantInfo, kind chainKind) []string {
	gone := map[string]bool{}
	for _, d := range target.RemovedDomains {
		gone[siteName(d.Name)] = true
	}
	for _, d := range target.Domains {
		gone[siteName(d.Name)] = kind == deleteChain
	}
	var names []string
	for name, deleted := range gone {
		if deleted {
			names = append(names, name)
		}
	}
	return names
}

var errNoZoneRecord = errors.New("static node has no zone record")

// recordedZones returns which of t's domains, removed ones included, have a
// recorded zone.
func (o *Orchestrator) recordedZones(t *provisioner.TenantInfo) (map[string]bool, error) {
	if o.zoneRecord == nil {
		return nil, errNoZoneRecord
	}
	recorded := map[string]bool{}
	err := o.zoneRecord.View(func(tx *state.Tx) error {
		for _, d := range slices.Concat(t.Domains, t.RemovedDomains) {
			value, err := tx.Get(staticZoneBucket, siteName(d.Name))
			if err != nil {
				return err
			}
			if value != nil {
				recorded[siteName(d.Name)] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read zone record: %w", err)
	}
	return recorded, nil
}

// recordZones records the zones of domains that are not in recorded.
func (o *Orchestrator) recordZones(tenantID string, domains []provisioner.DomainInfo, recorded map[string]bool) error {
	var names []string
	for _, d := range domains {
		if name := siteName(d.Name); !recorded[name] {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	err := o.zoneRecord.Transact(func(tx *state.Tx) error {
		for _, name := range names {
			if err := tx.Put(staticZoneBucket, name, []byte(tenantID)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("record zones: %w", err)
	}
	return nil
}

func (o *Orchestrator) forgetZones(names []string) error {
	if len(names) == 0 {
		return nil
	}
	err := o.zoneRecord.Transact(func(tx *state.Tx) error {
		for _, name := range names {
			if err := tx.Delete(staticZoneBucket, name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("forget deleted zones: %w", err)
	}
	return nil
}
