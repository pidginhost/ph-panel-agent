package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const pendingAddresses = "pending_addresses"

var ErrAddressConflict = errors.New("dedicated address conflict")

// AddressPlan records withdrawals that must precede another account's
// assignment, and incomplete changes to retry even on an empty diff.
type AddressPlan struct {
	withdraw      map[string]struct{}
	incoming      map[string]bool
	incomingSites map[string]bool
	retry         map[string]bool
}

// addressHoldings includes addresses a failed or in-flight pass may still
// have in nginx or Postfix. Read both sources in the same transaction.
func addressHoldings(tx *state.Tx) (map[string][]string, map[string]bool, error) {
	ds, err := loadDesiredStateFrom(tx)
	if err != nil {
		return nil, nil, err
	}
	held := make(map[string][]string)
	retry := make(map[string]bool)
	for _, t := range ds.GetTenants() {
		if ips := t.GetAddresses().GetIps(); len(ips) > 0 {
			held[t.GetId()] = ips
		}
	}
	err = tx.ForEach(pendingAddresses, func(key, value []byte) error {
		var ips []string
		if err := json.Unmarshal(value, &ips); err != nil {
			return fmt.Errorf("decode pending addresses: %w", err)
		}
		id := string(key)
		held[id] = append(held[id], ips...)
		retry[id] = true
		return nil
	})
	return held, retry, err
}

// DedicatedAddresses excludes both current and pending assignments from
// the shared mail host's DNS records.
func DedicatedAddresses(store *state.Store) (map[netip.Addr]struct{}, error) {
	out := map[netip.Addr]struct{}{}
	if store == nil {
		return out, nil
	}
	err := store.View(func(tx *state.Tx) error {
		held, _, err := addressHoldings(tx)
		if err != nil {
			return err
		}
		for _, ips := range held {
			for _, raw := range ips {
				ip, err := netip.ParseAddr(raw)
				if err != nil {
					return fmt.Errorf("parse stored address: %w", err)
				}
				out[ip] = struct{}{}
			}
		}
		return nil
	})
	return out, err
}

// AdmitAddresses reserves both sides of each change before provisioning.
// Tenant locks cover the participants. The transaction also sees concurrent
// creations and accounts excluded by profile checks, neither of which may
// relinquish an IP as part of this change.
func AdmitAddresses(store *state.Store, current, desired *agentv1.DesiredState, ids ...string) (AddressPlan, error) {
	plan := AddressPlan{withdraw: map[string]struct{}{}, incoming: map[string]bool{}, retry: map[string]bool{}}
	owned := idSet(ids)
	before, after := tenantsByID(current), tenantsByID(desired)
	want := map[string]string{}
	for id := range owned {
		for _, ip := range after[id].GetAddresses().GetIps() {
			if other, ok := want[ip]; ok {
				return plan, fmt.Errorf("%w: %s is held by tenants %s and %s", ErrAddressConflict, ip, other, id)
			}
			want[ip] = id
		}
	}
	// Vhosts, like dedicated listeners, must be withdrawn before another
	// account publishes them. A single-account change cannot give away a
	// site another account is still serving.
	if current != desired {
		wanted := map[string]string{}
		for id := range owned {
			for name := range siteNames(after[id]) {
				if other, ok := wanted[name]; ok && other != id {
					return plan, fmt.Errorf("%w: site requested by multiple tenants", ErrAddressConflict)
				}
				wanted[name] = id
			}
		}
		plan.incomingSites = map[string]bool{}
		for id, t := range before {
			for name := range siteNames(t) {
				// Older agents could record one site for two accounts. Such
				// an overlap must not block every later change of both.
				if next, ok := wanted[name]; !ok || next == id || siteNames(before[next])[name] {
					continue
				}
				if _, ok := owned[id]; !ok {
					return plan, fmt.Errorf("%w: site held by another tenant", ErrAddressConflict)
				}
				plan.withdraw[id] = struct{}{}
				plan.incomingSites[name] = true
			}
		}
	}
	transaction := store.Transact
	if current == desired {
		transaction = store.View // Reconciliation only checks existing claims.
	}
	err := transaction(func(tx *state.Tx) error {
		held, pending, err := addressHoldings(tx)
		if err != nil {
			return err
		}
		for id, ips := range held {
			for _, ip := range ips {
				next, moving := want[ip]
				if !moving || next == id {
					continue
				}
				if _, ok := owned[id]; !ok {
					return fmt.Errorf("%w: %s is held by tenants %s and %s", ErrAddressConflict, ip, id, next)
				}
				plan.withdraw[id] = struct{}{}
				plan.incoming[ip] = true
			}
		}
		for id := range owned {
			unfinished, err := tx.Get(pendingChanges, id)
			if err != nil {
				return fmt.Errorf("load pending changes: %w", err)
			}
			if pending[id] || unfinished != nil {
				plan.retry[id] = true
			}
			old, next := before[id].GetAddresses(), after[id].GetAddresses()
			if proto.Equal(old, next) || len(old.GetIps())+len(next.GetIps()) == 0 {
				continue
			}
			ips := slices.Concat(held[id], next.GetIps())
			slices.Sort(ips)
			raw, err := json.Marshal(slices.Compact(ips))
			if err != nil {
				return fmt.Errorf("encode pending addresses: %w", err)
			}
			if err := tx.Put(pendingAddresses, id, raw); err != nil {
				return fmt.Errorf("reserve dedicated addresses: %w", err)
			}
		}
		return nil
	})
	return plan, err
}

func clearAddressClaims(tx *state.Tx, owned map[string]struct{}) error {
	for id := range owned {
		if err := tx.Delete(pendingAddresses, id); err != nil {
			return fmt.Errorf("clear pending addresses: %w", err)
		}
	}
	return nil
}

// SyncAdmitted applies checked accounts under their tenant locks. Release
// old listeners and transports before any recipient can publish them. In
// a swap, defer just the incoming IPs until both withdrawals succeed.
func (o *Orchestrator) SyncAdmitted(ctx context.Context, current, desired *agentv1.DesiredState, plan AddressPlan) (*agentv1.SyncResult, error) {
	if len(plan.withdraw) == 0 {
		return o.syncChecked(ctx, current, desired, plan.retry)
	}
	before := ownedTenants(current, plan.withdraw)
	interim := proto.Clone(ownedTenants(desired, plan.withdraw)).(*agentv1.DesiredState)
	for _, t := range interim.Tenants {
		t.Domains = slices.DeleteFunc(t.Domains, func(d *agentv1.Domain) bool { return plan.incomingSites[siteName(d.GetName())] })
		t.Subdomains = slices.DeleteFunc(t.Subdomains, func(d *agentv1.Subdomain) bool { return plan.incomingSites[siteName(d.GetName())] })
		if a := t.GetAddresses(); a != nil {
			a.Ips = slices.DeleteFunc(a.Ips, func(ip string) bool { return plan.incoming[ip] })
		}
	}
	first, err := o.syncChecked(ctx, before, interim, plan.retry)
	if err != nil || !first.Success {
		return first, err
	}
	for id := range plan.withdraw {
		delete(plan.retry, id)
	}
	next := &agentv1.DesiredState{Tenants: slices.Clone(current.GetTenants())}
	replaceTenants(next, interim, plan.withdraw)
	result, err := o.syncChecked(ctx, next, desired, plan.retry)
	if err != nil {
		return nil, err
	}
	result.Results = append(first.Results, result.Results...)
	return result, nil
}

// FinishAddressReconcile releases any stale reservations once the stored
// account is fully applied. The caller still holds its tenant lock.
func FinishAddressReconcile(store *state.Store, id string) error {
	pending, err := store.Get(pendingAddresses, id)
	if err != nil {
		return fmt.Errorf("read pending addresses: %w", err)
	}
	if pending == nil {
		return nil
	}
	if err := store.Delete(pendingAddresses, id); err != nil {
		return fmt.Errorf("clear pending addresses: %w", err)
	}
	return nil
}
