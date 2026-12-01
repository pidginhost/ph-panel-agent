package solver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

// ErrUnsupportedLocalChallenge refuses a challenge the local solver cannot
// publish where the CA will look: an owner outside every local zone, an
// alias or a delegated name. The solver never follows them.
var ErrUnsupportedLocalChallenge = errors.New("unsupported local challenge")

// challengeTTL is the TTL of challenge TXT records. A recursive resolver
// caches the value for that long, and a new order for the same name (a SAN
// re-order, the fallback to single certificates, a retry) writes a new
// value. The pre-check polls every DNS01PollInterval, so a value cached
// from the previous order expires before the next poll.
const challengeTTL = DNS01PollInterval

// Knot implements DNSProvider for Knot DNS using knotc zone transactions.
type Knot struct {
	exec    platform.Executor
	roles   SecondaryZones
	pending *PendingChallenges
}

// SecondaryZones reports zones this node holds as DNS cluster secondaries;
// *dnscluster.Applier implements it. It runs while the zone's transaction
// slot is held and must not take Knot locks. A read error refuses the
// challenge.
type SecondaryZones interface {
	IsSecondary(zone string) (bool, error)
}

// NewKnot returns a Knot DNS-01 solver.
func NewKnot(exec platform.Executor) *Knot {
	return &Knot{exec: exec}
}

// WithZoneRoles sets the check that refuses challenges in secondary zones.
// Without it the solver keeps its standalone behaviour. Call it before
// first use.
func (k *Knot) WithZoneRoles(r SecondaryZones) *Knot {
	k.roles = r
	return k
}

// Name returns "knot".
func (k *Knot) Name() string { return "knot" }

// AddTXTRecord adds an _acme-challenge TXT record via a knotc zone transaction.
func (k *Knot) AddTXTRecord(ctx context.Context, fqdn, value string) (err error) {
	zone, err := k.findZone(ctx, fqdn)
	if err != nil {
		return err
	}
	release, err := knotctl.Transactions.Zone(ctx, zone)
	if err != nil {
		return fmt.Errorf("wait for Knot zone %s: %w", zone, err)
	}
	defer release()
	if err := k.refuseSecondary(zone); err != nil {
		return err
	}
	if err := k.checkOwner(ctx, zone, fqdn); err != nil {
		return err
	}
	// Record first: a process killed before its cleanup leaves only values
	// the next start can prove it wrote.
	if k.pending != nil {
		if err := k.pending.Add(fqdn, value); err != nil {
			return err
		}
	}
	if err := k.zoneBegin(ctx, zone); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, knotctl.AbortZone(ctx, k.exec, zone))
		}
	}()
	res, err := k.exec.Run(ctx, "knotc", "zone-set", zone, fqdn,
		strconv.Itoa(int(challengeTTL/time.Second)), "TXT", value)
	if err != nil {
		return fmt.Errorf("zone-set %s: %w", fqdn, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("zone-set %s failed (exit %d): %s", fqdn, res.ExitCode, knotctl.Output(res))
	}
	return k.zoneCommit(ctx, zone)
}

// RemoveTXTRecord removes this challenge's value from the _acme-challenge
// TXT set via a knotc zone transaction. Other values stay: an apex and a
// wildcard name share the owner and may be validated at the same time.
func (k *Knot) RemoveTXTRecord(ctx context.Context, fqdn, value string) error {
	return k.remove(ctx, fqdn, value, false)
}

// remove deletes one value and then forgets it. With onlyServed it first
// checks that the zone serves the value and returns errValueAbsent if not.
func (k *Knot) remove(ctx context.Context, fqdn, value string, onlyServed bool) (err error) {
	zone, err := k.findZone(ctx, fqdn)
	if err != nil {
		return err
	}
	release, err := knotctl.Transactions.Zone(ctx, zone)
	if err != nil {
		return fmt.Errorf("wait for Knot zone %s: %w", zone, err)
	}
	defer release()
	if err := k.refuseSecondary(zone); err != nil {
		return err
	}
	if onlyServed {
		ok, err := k.served(ctx, zone, fqdn, value)
		if err != nil {
			return err
		}
		if !ok {
			return errValueAbsent
		}
	}
	if err := k.zoneBegin(ctx, zone); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, knotctl.AbortZone(ctx, k.exec, zone))
		}
	}()
	res, err := k.exec.Run(ctx, "knotc", "zone-unset", zone, fqdn, "TXT", value)
	if err != nil {
		return fmt.Errorf("zone-unset %s: %w", fqdn, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("zone-unset %s failed (exit %d): %s", fqdn, res.ExitCode, knotctl.Output(res))
	}
	if err := k.zoneCommit(ctx, zone); err != nil {
		return err
	}
	if k.pending != nil {
		// The value is gone; a failed write here only repeats a harmless
		// check at the next start.
		if err := k.pending.Remove(fqdn, value); err != nil {
			slog.Warn("forgetting a removed DNS-01 challenge value failed", "fqdn", fqdn, "error", err)
		}
	}
	return nil
}

// refuseSecondary fails a challenge in a DNS cluster secondary copy: its
// records come only from the primary. The caller holds the zone's
// transaction slot, which a cluster apply waits for.
func (k *Knot) refuseSecondary(zone string) error {
	if k.roles == nil {
		return nil
	}
	owned, err := k.roles.IsSecondary(strings.ToLower(strings.TrimSuffix(zone, ".")))
	if err != nil {
		return fmt.Errorf("read dns cluster role of %s: %w", zone, err)
	}
	if owned {
		return fmt.Errorf("zone %s: %w", zone, dnscluster.ErrSecondaryZone)
	}
	return nil
}

// findZone walks up domain labels to find a Knot zone that contains the FQDN.
func (k *Knot) findZone(ctx context.Context, fqdn string) (string, error) {
	// Strip _acme-challenge prefix if present
	domain := strings.TrimPrefix(fqdn, "_acme-challenge.")
	parts := strings.Split(strings.TrimRight(domain, "."), ".")

	for i := range len(parts) - 1 {
		candidate := strings.Join(parts[i:], ".") + "."
		res, err := k.exec.Run(ctx, "knotc", "zone-status", candidate)
		if err != nil {
			return "", fmt.Errorf("zone-status %s: %w", candidate, err)
		}
		if res.ExitCode == 0 {
			return candidate, nil
		}
		// Only an explicit missing-zone answer permits trying the parent.
		// Recovery must not forget a recorded value on a failed lookup.
		if !strings.Contains(knotctl.Output(res), "no such zone") {
			return "", fmt.Errorf("zone-status %s failed (exit %d): %s", candidate, res.ExitCode, knotctl.Output(res))
		}
	}
	return "", fmt.Errorf("%w: no Knot zone found for %s", ErrUnsupportedLocalChallenge, fqdn)
}

// checkOwner refuses an owner that a CNAME aliases, or that an NS or DNAME
// below the zone apex delegates or redirects: the CA would read another
// zone than the one the record is written to. The caller holds the zone's
// transaction slot.
func (k *Knot) checkOwner(ctx context.Context, zone, fqdn string) error {
	res, err := k.exec.Run(ctx, "knotc", "zone-read", zone)
	if err != nil {
		return fmt.Errorf("zone-read %s: %w", zone, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("zone-read %s failed (exit %d): %s", zone, res.ExitCode, knotctl.Output(res))
	}
	owner := dns.Fqdn(strings.ToLower(fqdn))
	apex := dns.Fqdn(strings.ToLower(zone))
	for _, line := range strings.Split(res.Stdout, "\n") {
		// "[zone.] owner ttl type rdata..."
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		name, rtype := dns.Fqdn(strings.ToLower(fields[1])), strings.ToUpper(fields[3])
		refused := false
		switch rtype {
		case "CNAME":
			refused = name == owner
		case "NS":
			refused = name != apex && dns.IsSubDomain(name, owner)
		case "DNAME":
			refused = name != owner && dns.IsSubDomain(name, owner)
		}
		if refused {
			return fmt.Errorf("%w: %s is covered by the %s record at %s; the local solver does not follow aliases or delegations",
				ErrUnsupportedLocalChallenge, fqdn, rtype, name)
		}
	}
	return nil
}

// zoneBegin opens a zone transaction. The solver cannot tell a tenant zone
// from an operator's, so it never aborts a stale transaction; the DNS
// provisioner recovers tenant zones.
func (k *Knot) zoneBegin(ctx context.Context, zone string) error {
	return knotctl.BeginZone(ctx, k.exec, zone, nil)
}

func (k *Knot) zoneCommit(ctx context.Context, zone string) error {
	res, err := k.exec.Run(ctx, "knotc", "zone-commit", zone)
	if err != nil {
		return fmt.Errorf("zone-commit %s: %w", zone, err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("zone-commit %s failed (exit %d): %s", zone, res.ExitCode, knotctl.Output(res))
	}
	return nil
}
