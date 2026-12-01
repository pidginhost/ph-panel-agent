package solver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// pendingChallengeBucket holds the challenge values the local solver wrote
// and has not removed yet, keyed "<fqdn> <value>".
const pendingChallengeBucket = "acme_dns01_pending"

// PendingChallenge is one challenge value the local solver wrote.
type PendingChallenge struct {
	FQDN, Value string
}

// PendingChallenges persists the challenge values the local solver wrote,
// so a later process can remove the ones a killed process left in Knot.
type PendingChallenges struct {
	store *state.Store
}

// NewPendingChallenges returns the record kept in st.
func NewPendingChallenges(st *state.Store) *PendingChallenges {
	return &PendingChallenges{store: st}
}

func pendingKey(fqdn, value string) string {
	return strings.ToLower(fqdn) + " " + value
}

// Add records a value before it is written.
func (p *PendingChallenges) Add(fqdn, value string) error {
	if err := p.store.Set(pendingChallengeBucket, pendingKey(fqdn, value), []byte{1}); err != nil {
		return fmt.Errorf("record challenge %s: %w", fqdn, err)
	}
	return nil
}

// Remove forgets a value once it is gone from Knot.
func (p *PendingChallenges) Remove(fqdn, value string) error {
	if err := p.store.Delete(pendingChallengeBucket, pendingKey(fqdn, value)); err != nil {
		return fmt.Errorf("forget challenge %s: %w", fqdn, err)
	}
	return nil
}

// List returns every recorded value.
func (p *PendingChallenges) List() ([]PendingChallenge, error) {
	var out []PendingChallenge
	err := p.store.ForEach(pendingChallengeBucket, func(k, _ []byte) error {
		fqdn, value, ok := strings.Cut(string(k), " ")
		if !ok {
			return fmt.Errorf("malformed pending challenge key %q", k)
		}
		out = append(out, PendingChallenge{FQDN: fqdn, Value: value})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list pending challenges: %w", err)
	}
	return out, nil
}

// WithPendingChallenges makes the solver record each value before writing
// it and forget it after removing it. Call it before first use.
func (k *Knot) WithPendingChallenges(p *PendingChallenges) *Knot {
	k.pending = p
	return k
}

// errValueAbsent reports a recorded value Knot no longer serves.
var errValueAbsent = errors.New("challenge value not in zone")

// RemoveLeftChallenges removes the recorded values an earlier process left
// in Knot, typically one killed during a DNS-01 wait. It touches only
// recorded owner and value pairs, never another _acme-challenge record.
// Call it at start, before any issuance. A value that cannot be removed
// stays recorded for the next start.
func (k *Knot) RemoveLeftChallenges(ctx context.Context) error {
	if k.pending == nil {
		return nil
	}
	left, err := k.pending.List()
	if err != nil || len(left) == 0 {
		return err
	}
	// A stopped knotd answers no zone lookup, which would read as a deleted
	// zone; only a running one can prove a value gone.
	res, err := k.exec.Run(ctx, "knotc", "status")
	if err != nil {
		return fmt.Errorf("knotc status: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("knotc status failed (exit %d): %s", res.ExitCode, knotctl.Output(res))
	}
	var errs []error
	for _, c := range left {
		err := k.remove(ctx, c.FQDN, c.Value, true)
		switch {
		case err == nil:
			slog.Info("removed a DNS-01 challenge value an earlier agent process left", "fqdn", c.FQDN)
		case errors.Is(err, errValueAbsent), errors.Is(err, ErrUnsupportedLocalChallenge),
			errors.Is(err, dnscluster.ErrSecondaryZone):
			// Gone with its zone, never committed, or now a secondary copy
			// that only the primary's transfers write.
			err = k.pending.Remove(c.FQDN, c.Value)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("remove left challenge %s: %w", c.FQDN, err))
		}
	}
	return errors.Join(errs...)
}

// served reports whether the zone's TXT set at fqdn holds value. The
// caller holds the zone's transaction slot.
func (k *Knot) served(ctx context.Context, zone, fqdn, value string) (bool, error) {
	res, err := k.exec.Run(ctx, "knotc", "zone-read", zone, fqdn, "TXT")
	if err != nil {
		return false, fmt.Errorf("zone-read %s: %w", fqdn, err)
	}
	if res.ExitCode != 0 {
		// knotc fails the read of an owner without records.
		if strings.Contains(knotctl.Output(res), "no such") {
			return false, nil
		}
		return false, fmt.Errorf("zone-read %s failed (exit %d): %s", fqdn, res.ExitCode, knotctl.Output(res))
	}
	for _, line := range strings.Split(res.Stdout, "\n") {
		// "[zone.] owner ttl TXT "value""
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.EqualFold(fields[1], fqdn) || !strings.EqualFold(fields[3], "TXT") {
			continue
		}
		if strings.Trim(strings.Join(fields[4:], ""), `"`) == value {
			return true, nil
		}
	}
	return false, nil
}
