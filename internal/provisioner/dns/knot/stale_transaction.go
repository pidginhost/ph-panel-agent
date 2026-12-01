package knot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
)

// agentZone reports a zone the agent manages: a local tenant's zone or a DNS
// cluster zone the agent owns. Only these lose a stale transaction; an
// operator's zone may have an edit in progress. Unknown ownership counts as
// not managed.
func (p *Provisioner) agentZone(zone string) bool {
	zone = normalizeID(zone)
	if p.tenantZone != nil {
		tenant, err := p.tenantZone(zone)
		if err != nil {
			slog.Warn("could not check whether a Knot zone is a tenant zone", "zone", zone, "error", err)
		} else if tenant {
			return true
		}
	}
	if p.ownership == nil {
		return false
	}
	owned, err := p.ownership.Owned()
	if err != nil {
		slog.Warn("could not read dns cluster ownership", "zone", zone, "error", err)
		return false
	}
	return slices.Contains(owned.PrimaryZones, zone) || slices.Contains(owned.SecondaryZones, zone)
}

// AbortStaleZoneTransactions aborts the zone transactions left open on zones
// the agent manages, logging each. Knot keeps them across an agent restart,
// and while one is open every configuration transaction fails.
func (p *Provisioner) AbortStaleZoneTransactions(ctx context.Context) error {
	return p.withConfLock(ctx, func() error { return p.abortStaleZoneTransactionsLocked(ctx) })
}

// abortStaleZoneTransactionsLocked is AbortStaleZoneTransactions for a caller
// holding the configuration gate. No zone transaction of this process can be
// open beside it, so every open one it finds belongs to no live caller.
func (p *Provisioner) abortStaleZoneTransactionsLocked(ctx context.Context) error {
	res, err := p.exec.Run(ctx, "knotc", "zone-status")
	if err != nil {
		return fmt.Errorf("zone-status: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("zone-status failed (exit %d): %s", res.ExitCode, knotctl.Output(res))
	}
	var errs []error
	for _, zone := range openZoneTransactions(res.Stdout) {
		if !p.agentZone(zone) {
			slog.Warn("Knot zone has an open transaction the agent does not manage", "zone", zone)
			continue
		}
		if err := knotctl.AbortZone(ctx, p.exec, zone); err != nil {
			errs = append(errs, err)
			continue
		}
		slog.Warn("aborted a stale Knot zone transaction", "zone", zone)
	}
	return errors.Join(errs...)
}

// openZoneTransactions returns the zones `knotc zone-status` reports with
// "transaction: open", as printed (with the trailing dot).
func openZoneTransactions(out string) []string {
	var zones []string
	for _, line := range strings.Split(out, "\n") {
		name, rest, ok := strings.Cut(strings.TrimSpace(line), "] ")
		if !ok || len(name) < 2 || name[0] != '[' {
			continue
		}
		for _, field := range strings.Split(rest, "|") {
			if strings.TrimSpace(field) == "transaction: open" {
				zones = append(zones, name[1:])
			}
		}
	}
	return zones
}
