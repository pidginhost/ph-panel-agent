package usage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// zoneExpiryBucket holds one key per zone reported dns_zone_expiring and
// not reported dns_zone_ok since. It is persisted so a zone that recovers
// while the agent restarts is still reported recovered.
const (
	zoneExpiryBucket  = "dns_zone_expiring"
	zoneExpiryPending = "pending"
)

// zoneExpiryEmitter confirms durable enqueue before reported state advances.
type zoneExpiryEmitter interface {
	EmitWithResult(control.Event) control.EmitResult
}

// ZoneExpiryReporter emits dns_zone_expiring when a secondary zone comes
// within knot.ZoneExpiryWarning of its SOA expire, which means transfers
// from the primary are failing, and dns_zone_ok once the zone is
// refreshed or no longer served.
type ZoneExpiryReporter struct {
	health  func(context.Context) ([]knot.ZoneHealthInfo, error)
	store   *state.Store
	emitter zoneExpiryEmitter

	// Interval bounds tick cadence. Zero defaults to one minute.
	Interval time.Duration

	// Active reports whether this node has secondary zones to watch. It is
	// evaluated on every poll; nil means always. While inactive the reporter
	// still polls until every zone it reported expiring is cleared.
	Active func() bool

	mu sync.Mutex
}

// NewZoneExpiryReporter builds a reporter over health, normally
// knot.Provisioner.ZoneHealth. A nil emitter disables emission.
func NewZoneExpiryReporter(health func(context.Context) ([]knot.ZoneHealthInfo, error), store *state.Store, emitter zoneExpiryEmitter) (*ZoneExpiryReporter, error) {
	if health == nil {
		return nil, errors.New("usage: nil zone health source")
	}
	if store == nil {
		return nil, errors.New("usage: nil state store")
	}
	return &ZoneExpiryReporter{
		health:   health,
		store:    store,
		emitter:  emitter,
		Interval: serviceHealthDefaultInterval,
	}, nil
}

func (r *ZoneExpiryReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = serviceHealthDefaultInterval
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("zone expiry reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("zone expiry reporter: tick failed", "error", err)
			}
		}
	}
}

// CollectAndEmit compares the zones Knot serves with the zones already
// reported expiring and emits one event per change. A failed zone-status
// changes nothing: it says nothing about the zones.
func (r *ZoneExpiryReporter) CollectAndEmit(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.emitter == nil {
		return nil
	}
	reported := make(map[string]bool)
	if err := r.store.ForEach(zoneExpiryBucket, func(key, value []byte) error {
		reported[string(key)] = string(value) != zoneExpiryPending
		return nil
	}); err != nil {
		return fmt.Errorf("read reported zones: %w", err)
	}
	if len(reported) == 0 && r.Active != nil && !r.Active() {
		return nil
	}
	healthCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	zones, err := r.health(healthCtx)
	if err != nil {
		return fmt.Errorf("zone health: %w", err)
	}
	served := make(map[string]knot.ZoneHealthInfo, len(zones))
	for _, z := range zones {
		served[z.Zone] = z
	}

	// Persist a pending recovery record before emitting a failure. If enqueue
	// fails or the agent crashes, retry it while unhealthy or report recovery
	// if the zone has since refreshed; neither transition is forgotten.
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(served)) {
		z := served[name]
		if !z.Expiring() || reported[name] {
			continue
		}
		if err := r.store.Set(zoneExpiryBucket, name, []byte(zoneExpiryPending)); err != nil {
			errs = append(errs, fmt.Errorf("record pending expiring zone %s: %w", name, err))
			continue
		}
		message := fmt.Sprintf("secondary zone %s expires in %s; transfers from the primary are failing",
			name, time.Duration(z.ExpiresIn)*time.Second)
		if z.Empty {
			message = fmt.Sprintf("secondary zone %s has no contents; waiting for a transfer from the primary", name)
		}
		if !r.emitter.EmitWithResult(control.Event{
			Type:         "dns_zone_expiring",
			Severity:     "error",
			ResourceType: "dns_zone",
			ResourceID:   name,
			Message:      message,
			Metadata: map[string]string{
				"zone":               name,
				"expires_in_seconds": strconv.FormatUint(uint64(z.ExpiresIn), 10),
				"serial":             strconv.FormatUint(uint64(z.Serial), 10),
			},
		}).Enqueued {
			errs = append(errs, fmt.Errorf("queue expiring zone %s", name))
			continue
		}
		if err := r.store.Set(zoneExpiryBucket, name, []byte(time.Now().UTC().Format(time.RFC3339))); err != nil {
			errs = append(errs, fmt.Errorf("record expiring zone %s: %w", name, err))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(reported)) {
		z, ok := served[name]
		// A missing/unreadable expiry is not evidence of recovery. Only a
		// loaded primary or a secondary with a fresh expiry can clear it.
		if ok && (z.Empty || (z.Type != "master" &&
			(z.Type != "slave" || z.ExpiryDue || time.Duration(z.ExpiresIn)*time.Second < knot.ZoneExpiryWarning))) {
			continue
		}
		message := fmt.Sprintf("secondary zone %s was refreshed from the primary", name)
		if !ok {
			message = fmt.Sprintf("zone %s is no longer served", name)
		}
		if !r.emitter.EmitWithResult(control.Event{
			Type:         "dns_zone_ok",
			Severity:     "info",
			ResourceType: "dns_zone",
			ResourceID:   name,
			Message:      message,
			Metadata:     map[string]string{"zone": name},
		}).Enqueued {
			errs = append(errs, fmt.Errorf("queue recovered zone %s", name))
			continue
		}
		if err := r.store.Delete(zoneExpiryBucket, name); err != nil {
			errs = append(errs, fmt.Errorf("clear expiring zone %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}
