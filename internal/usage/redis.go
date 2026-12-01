package usage

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/apps"
	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// redisDefaultMaxKeys bounds how many keys a single tenant scan measures. A
// scan that hits this cap returns a lower-bound footprint (Truncated=true); the
// reporter still emits and evicts against the measured-so-far set rather than
// failing. 50k keys is far more than a typical object-cache tenant holds while
// still bounding the work issued against the shared Redis each tick.
const redisDefaultMaxKeys = 50000

// redisUnlinkBatch caps how many keys go into a single UNLINK command. UNLINK
// reclaims memory on a background thread, but a multi-megabyte argument vector
// still has to be parsed synchronously, so batches keep each round-trip bounded
// on the shared instance.
const redisUnlinkBatch = 256

// RedisReporter measures each tenant's Redis footprint against the shared
// multi-tenant instance, emits it to the panel, and evicts the tenant's
// coldest cache keys when the measured footprint exceeds the tenant's quota.
//
// It runs as the Redis admin user (the only credential able to MEMORY USAGE /
// UNLINK across the shared keyspace) but is scoped per-tenant by construction:
// every key it can see or touch comes from a SCAN over that tenant's own glob
// "ph_<tag>_*", so eviction can never reach another tenant's namespace.
//
// Every tick it:
//
//  1. Loads desired state — the single source carrying each tenant's id,
//     username and Redis quota together.
//  2. For each tenant, scans "ph_<tag>_*" and sums the per-key footprint.
//  3. Emits a `tenant_usage` event carrying `redis_used_mb`.
//  4. If a positive quota is set and the footprint exceeds it, UNLINKs the
//     coldest keys (highest OBJECT IDLETIME first) until the running total
//     drops to/under quota.
//
// Isolation note: quota == 0 means Redis is disabled for this tenant (the
// install gate withholds Redis when quota is 0), so there is nothing to
// measure or evict — skip. One tenant's scan failure is logged and skipped
// so it can never abort the rest of the pass; the next tick retries.
type RedisReporter struct {
	store   *state.Store
	cfg     apps.RedisConfig
	emitter Emitter

	// Interval is the tick cadence. Zero defaults to 5 minutes, matching the
	// other per-tenant usage reporters.
	Interval time.Duration

	// maxKeys caps the per-tenant scan (see redisDefaultMaxKeys).
	maxKeys int

	// Injectable seams: the constructor wires the real implementations; tests
	// inject fakes so the reporter is pure-unit testable with no live Redis and
	// no real state store.
	loadDesired func() (*agentv1.DesiredState, error)
	scan        func(cfg apps.RedisConfig, pattern string, maxKeys int) (apps.RedisUsage, error)
	unlink      func(cfg apps.RedisConfig, keys []string) (int, error)

	mu sync.Mutex
}

// NewRedisReporter constructs a reporter wired with the real desired-state
// loader, the read-only scanner, and a chunked admin UNLINK issuer. cfg must
// already carry the ADMIN credentials (see the wiring in cmd/agent/main.go),
// since MEMORY USAGE and UNLINK across the shared keyspace require them.
func NewRedisReporter(store *state.Store, cfg apps.RedisConfig, emitter Emitter) *RedisReporter {
	r := &RedisReporter{
		store:    store,
		cfg:      cfg,
		emitter:  emitter,
		Interval: 5 * time.Minute,
		maxKeys:  redisDefaultMaxKeys,
		scan:     apps.RedisScanUsage,
	}
	r.loadDesired = func() (*agentv1.DesiredState, error) {
		return orchestrator.LoadDesiredState(r.store)
	}
	r.unlink = redisUnlink
	return r
}

// Run drives the periodic loop until ctx is cancelled. The first tick fires
// immediately so a freshly-started agent reports (and enforces) without waiting
// a full interval.
func (r *RedisReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 5 * time.Minute
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("redis reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("redis reporter: tick failed", "error", err)
			}
		}
	}
}

// CollectAndEmit runs one collection pass over every tenant. A per-tenant scan
// failure is logged and skipped — it never aborts the remaining tenants.
// Exposed for tests.
func (r *RedisReporter) CollectAndEmit(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	desired, err := r.loadDesired()
	if err != nil {
		return fmt.Errorf("load desired state: %w", err)
	}
	if desired == nil || len(desired.Tenants) == 0 {
		return nil
	}

	for _, t := range desired.Tenants {
		username := t.Username
		if username == "" {
			// No Linux user provisioned yet — nothing to measure.
			continue
		}
		quota := t.GetLimits().GetRedisMaxMemoryBytes()
		pattern := "ph_" + apps.RedisTenantTag(username) + "_*"

		usage, err := r.scan(r.cfg, pattern, r.maxKeys)
		if err != nil {
			// One tenant's scan failure must not abort the others.
			slog.Warn("redis reporter: scan failed",
				"tenant_id", t.Id, "username", username, "error", err)
			continue
		}

		r.emit(t.Id, username, usage.TotalBytes)

		if usage.Truncated {
			slog.Warn("redis reporter: scan truncated, footprint is a lower bound",
				"tenant_id", t.Id, "username", username, "max_keys", r.maxKeys)
		}

		// quota == 0 means Redis is disabled for this tenant (the install gate
		// withholds Redis when quota is 0), so there is nothing to measure or evict — skip.
		if quota == 0 || nonNegU64(usage.TotalBytes) <= quota {
			continue
		}
		r.evict(t.Id, username, usage, quota)
	}
	return nil
}

// evict UNLINKs the tenant's coldest keys (highest IdleSeconds first) until the
// running footprint drops to/under quota. It only ever touches keys returned by
// the scan, every one of which matched "ph_<tag>_*" — so it can never reach
// another tenant's namespace.
func (r *RedisReporter) evict(tenantID, username string, usage apps.RedisUsage, quota uint64) {
	// Coldest-first: sort a copy by idle time descending so the keys least
	// recently touched are evicted before any warm key. SliceStable keeps the
	// ordering deterministic for keys with equal idle times.
	keys := make([]apps.RedisKeyStat, len(usage.Keys))
	copy(keys, usage.Keys)
	sort.SliceStable(keys, func(i, j int) bool {
		return keys[i].IdleSeconds > keys[j].IdleSeconds
	})

	running := nonNegU64(usage.TotalBytes)
	var evict []string
	var freed uint64
	for _, k := range keys {
		if running <= quota {
			break
		}
		evict = append(evict, k.Key)
		kb := nonNegU64(k.Bytes)
		freed += kb
		// Guard against a hostile/negative byte count underflowing running.
		if running >= kb {
			running -= kb
		} else {
			running = 0
		}
	}
	if len(evict) == 0 {
		return
	}

	n, err := r.unlink(r.cfg, evict)
	if err != nil {
		slog.Warn("redis reporter: eviction failed",
			"tenant_id", tenantID, "username", username,
			"keys_targeted", len(evict), "error", err)
		return
	}
	slog.Info("redis reporter: evicted over-quota keys",
		"tenant_id", tenantID, "username", username,
		"keys_evicted", n, "bytes_freed_approx", freed,
		"quota_bytes", quota)
}

// emit publishes a `tenant_usage` event carrying the tenant's measured Redis
// footprint in whole MiB. A nil emitter (tests, Redis-disabled) is a no-op.
func (r *RedisReporter) emit(tenantID, username string, totalBytes int64) {
	if r.emitter == nil {
		return
	}
	usedMB := totalBytes / (1024 * 1024)
	r.emitter.Emit(control.Event{
		Type:         "tenant_usage",
		Severity:     "info",
		ResourceType: "tenant",
		ResourceID:   tenantID,
		Message:      fmt.Sprintf("tenant %s: redis %d MiB", username, usedMB),
		Metadata: map[string]string{
			"tenant_id":     tenantID,
			"username":      username,
			"redis_used_mb": strconv.FormatInt(usedMB, 10),
			"sample_id":     uuid.NewString(),
		},
	})
}

// nonNegU64 converts a measured byte count to uint64, clamping any negative
// value to 0. Redis MEMORY USAGE only ever returns non-negative integers, but
// clamping here keeps a hostile or buggy server from underflowing the running
// total during eviction (and avoids an unchecked int64→uint64 conversion).
func nonNegU64(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// redisUnlink deletes keys in batches via the admin connection and returns the
// total number of keys reported deleted. UNLINK reclaims memory asynchronously,
// so it is preferred over DEL on a shared instance. An error on any batch is
// returned immediately (best-effort: the next tick retries the still-present
// keys); the count reflects whatever batches succeeded before the failure.
func redisUnlink(cfg apps.RedisConfig, keys []string) (int, error) {
	total := 0
	for start := 0; start < len(keys); start += redisUnlinkBatch {
		end := start + redisUnlinkBatch
		if end > len(keys) {
			end = len(keys)
		}
		batch := keys[start:end]
		args := append([]string{"UNLINK"}, batch...)
		reply, err := apps.RedisDo(cfg, args...)
		if err != nil {
			return total, fmt.Errorf("redis UNLINK: %w", err)
		}
		n, err := strconv.Atoi(reply)
		if err != nil {
			return total, fmt.Errorf("redis UNLINK reply %q: %w", reply, err)
		}
		total += n
	}
	return total, nil
}
