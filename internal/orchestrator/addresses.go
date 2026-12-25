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
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const pendingAddresses = "pending_addresses"

var ErrAddressConflict = errors.New("dedicated address conflict")

// AddressPlan records withdrawals that must precede another account's
// assignment, and incomplete changes to retry even on an empty diff.
type AddressPlan struct {
	withdraw        map[string]struct{}
	incoming        map[string]bool
	incomingSites   map[string]bool
	retry           map[string]bool
	restore         map[string]struct{}
	externalKeepers []string
	kept            provisioner.KeptSites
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
	if current != desired {
		if err := plan.admitSites(before, after, owned); err != nil {
			return plan, err
		}
		plan.kept = keptSites(before, after, owned)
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

// A legacy overlap can shrink or stay as it is. Only a new claim needs
// exclusive ownership and withdrawal of every previous holder.
func (plan *AddressPlan) admitSites(before, after map[string]*agentv1.Tenant, owned map[string]struct{}) error {
	held := make(map[string]map[string]bool, len(before))
	for id, t := range before {
		held[id] = siteNames(t)
	}
	wanted := map[string]string{}
	dropped := map[string]bool{}
	for id := range owned {
		next := siteNames(after[id])
		for name := range next {
			if other, ok := wanted[name]; ok {
				if !held[id][name] || !held[other][name] {
					return fmt.Errorf("%w: site requested by multiple tenants", ErrAddressConflict)
				}
				// A failed sync could have withdrawn both copies.
				plan.retry[id], plan.retry[other] = true, true
			}
			wanted[name] = id
		}
		for name := range held[id] {
			if !next[name] {
				dropped[name] = true
				// WithPending can hide the only difference from the web
				// stage. Other stages still need the new list of domains.
				plan.retry[id] = true
			}
		}
	}
	plan.incomingSites = map[string]bool{}
	for id, sites := range held {
		for name := range sites {
			next, ok := wanted[name]
			if !ok || held[next][name] {
				continue
			}
			if _, ok := owned[id]; !ok {
				return fmt.Errorf("%w: site held by another tenant", ErrAddressConflict)
			}
			plan.withdraw[id] = struct{}{}
			plan.incomingSites[name] = true
		}
	}
	if len(dropped) == 0 {
		return nil
	}
	// The vhost may still point at the departing account, or an earlier
	// failed sync may already have removed it. Reapply the keeper even
	// when its own desired state has not changed.
	plan.restore = map[string]struct{}{}
	for id, t := range after {
		if t.GetStatus() == Removing {
			continue
		}
		for name := range siteNames(t) {
			if dropped[name] && held[id][name] {
				if _, ok := owned[id]; ok {
					plan.restore[id] = struct{}{}
					plan.retry[id] = true
				} else {
					plan.externalKeepers = append(plan.externalKeepers, id)
				}
				break
			}
		}
	}
	return nil
}

func clearAddressClaims(tx *state.Tx, owned map[string]struct{}) error {
	for id := range owned {
		if err := tx.Delete(pendingAddresses, id); err != nil {
			return fmt.Errorf("clear pending addresses: %w", err)
		}
	}
	return nil
}

// RestoreSharedSites re-applies co-owners outside a single-account change
// under the locks taken by LockChanges. Do this before recording deletion
// intent so a failed handoff can be retried with the same operation ID.
func (o *Orchestrator) RestoreSharedSites(ctx context.Context, store *state.Store, current *agentv1.DesiredState, plan AddressPlan) error {
	if len(plan.externalKeepers) == 0 {
		return nil
	}
	before := tenantsByID(current)
	for _, id := range plan.externalKeepers {
		if len(before[id].GetAddresses().GetIps()) > 0 {
			if _, err := AdmitAddresses(store, current, current, id); err != nil {
				return err
			}
		}
		result, err := o.ReconcileStoredTenant(ctx, store, current, before[id])
		if err != nil {
			return fmt.Errorf("restore shared site for %s: %w", id, err)
		}
		if !result.GetSuccess() {
			return fmt.Errorf("restore shared site for %s: provisioning failed", id)
		}
	}
	return nil
}

// SyncAdmitted restores kept vhosts before teardown can remove the homes
// they previously used. Both that pass and the remaining withdrawals defer
// incoming sites and addresses until every previous holder has released them.
func (o *Orchestrator) SyncAdmitted(ctx context.Context, current, desired *agentv1.DesiredState, plan AddressPlan) (*agentv1.SyncResult, error) {
	ctx = provisioner.WithKeptSites(ctx, plan.kept)
	if len(plan.restore)+len(plan.withdraw) == 0 {
		return o.syncChecked(ctx, current, desired, plan.retry)
	}
	next := &agentv1.DesiredState{Tenants: slices.Clone(current.GetTenants())}
	var results []*agentv1.ProvisionerResult
	for _, ids := range []map[string]struct{}{plan.restore, plan.withdraw} {
		if len(ids) == 0 {
			continue
		}
		interim := plan.interim(desired, ids)
		pass, err := o.syncChecked(ctx, ownedTenants(next, ids), interim, plan.retry)
		if err != nil {
			return nil, err
		}
		results = append(results, pass.Results...)
		if !pass.Success {
			return &agentv1.SyncResult{Results: results}, nil
		}
		replaceTenants(next, interim, ids)
		for id := range ids {
			delete(plan.retry, id)
			// A keeper also giving up another site has already withdrawn it.
			delete(plan.withdraw, id)
		}
	}
	result, err := o.syncChecked(ctx, next, desired, plan.retry)
	if err != nil {
		return nil, err
	}
	result.Results = append(results, result.Results...)
	return result, nil
}

func (plan AddressPlan) interim(desired *agentv1.DesiredState, ids map[string]struct{}) *agentv1.DesiredState {
	interim := proto.Clone(ownedTenants(desired, ids)).(*agentv1.DesiredState)
	for _, t := range interim.Tenants {
		t.Domains = slices.DeleteFunc(t.Domains, func(d *agentv1.Domain) bool { return plan.incomingSites[siteName(d.GetName())] })
		t.Subdomains = slices.DeleteFunc(t.Subdomains, func(d *agentv1.Subdomain) bool { return plan.incomingSites[siteName(d.GetName())] })
		if a := t.GetAddresses(); a != nil {
			a.Ips = slices.DeleteFunc(a.Ips, func(ip string) bool { return plan.incoming[ip] })
		}
	}
	return interim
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
