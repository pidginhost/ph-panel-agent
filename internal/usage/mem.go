package usage

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// MemoryReporter emits per-tenant memory usage by reading the cgroup
// v2 `memory.current` gauge (and `memory.max` for the ceiling) from
// each tenant's `tenant-<username>` cgroup — the same subtree the
// runtime provisioner writes limits to. Memory is an absolute
// gauge, so unlike CPU there is no persisted baseline: every tick
// reads and emits the live value.
type MemoryReporter struct {
	store      *state.Store
	cgroupBase string
	emitter    Emitter

	// Interval is the tick cadence. Zero defaults to 5 minutes,
	// matching the CPU reporter.
	Interval time.Duration

	mu sync.Mutex
}

// NewMemoryReporter constructs a reporter. A nil store is a
// programming error and surfaces here. cgroupBase defaults to
// `/sys/fs/cgroup/phpanel`.
func NewMemoryReporter(store *state.Store, cgroupBase string, emitter Emitter) (*MemoryReporter, error) {
	if store == nil {
		return nil, errors.New("usage: nil state store")
	}
	if strings.TrimSpace(cgroupBase) == "" {
		cgroupBase = "/sys/fs/cgroup/phpanel"
	}
	return &MemoryReporter{
		store:      store,
		cgroupBase: cgroupBase,
		emitter:    emitter,
		Interval:   5 * time.Minute,
	}, nil
}

// Run drives the periodic loop until ctx is cancelled.
func (r *MemoryReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 5 * time.Minute
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("memory reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("memory reporter: tick failed", "error", err)
			}
		}
	}
}

// CollectAndEmit runs one collection pass. Exposed for tests.
func (r *MemoryReporter) CollectAndEmit(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	desired, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		return fmt.Errorf("load desired state: %w", err)
	}
	if desired == nil || len(desired.Tenants) == 0 {
		return nil
	}

	var collectionErrors []error
	for _, t := range desired.Tenants {
		if err := ctx.Err(); err != nil {
			collectionErrors = append(collectionErrors, err)
			break
		}
		username := t.GetUsername()
		if username == "" {
			continue
		}
		tenantID := t.GetId()
		current, err := r.readUint(username, "memory.current")
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				collectionErrors = append(collectionErrors,
					fmt.Errorf("read memory.current for tenant %s: %w", tenantID, err))
			}
			// A missing cgroup is expected while a tenant is being
			// provisioned. Any other failure is returned after the pass.
			continue
		}
		limit, err := r.readMemoryMax(username)
		if err != nil {
			collectionErrors = append(collectionErrors,
				fmt.Errorf("read memory.max for tenant %s: %w", tenantID, err))
			// Preserve the valid usage sample, but omit the invalid limit
			// instead of falsely changing it to the unlimited sentinel.
			r.emit(tenantID, username, current, nil)
			continue
		}
		r.emit(tenantID, username, current, &limit)
	}
	return errors.Join(collectionErrors...)
}

// readUint reads a single unsigned integer from a cgroup control file.
func (r *MemoryReporter) readUint(username, file string) (uint64, error) {
	path, err := tenantCgroupFile(r.cgroupBase, username, file)
	if err != nil {
		return 0, err
	}
	body, err := os.ReadFile(path) // #nosec G304 -- agent-controlled cgroup path
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(body)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", file, err)
	}
	return v, nil
}

// readMemoryMax reads memory.max, returning 0 only for the kernel's "max"
// sentinel. Unreadable or malformed limits remain errors so callers cannot
// mistake a failed sample for an unlimited tenant.
func (r *MemoryReporter) readMemoryMax(username string) (uint64, error) {
	path, err := tenantCgroupFile(r.cgroupBase, username, "memory.max")
	if err != nil {
		return 0, err
	}
	body, err := os.ReadFile(path) // #nosec G304 -- agent-controlled cgroup path
	if err != nil {
		return 0, err
	}
	raw := strings.TrimSpace(string(body))
	if raw == "max" {
		return 0, nil
	}
	if raw == "" {
		return 0, errors.New("empty memory.max")
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse memory.max: %w", err)
	}
	return v, nil
}

// emit publishes one tenant_usage event carrying memory_used_mb and
// memory_limit_mb. The panel's applyTenantUsage handler reads these
// alongside cpu_pct_5min / concurrent_procs.
func (r *MemoryReporter) emit(tenantID, username string, usedBytes uint64, limitBytes *uint64) {
	if r.emitter == nil {
		return
	}
	usedMB := usedBytes / (1024 * 1024)
	metadata := map[string]string{
		"tenant_id":      tenantID,
		"username":       username,
		"memory_used_mb": strconv.FormatUint(usedMB, 10),
		"sample_id":      uuid.NewString(),
	}
	limitMessage := "unknown"
	if limitBytes != nil {
		limitMB := *limitBytes / (1024 * 1024)
		metadata["memory_limit_mb"] = strconv.FormatUint(limitMB, 10)
		limitMessage = strconv.FormatUint(limitMB, 10) + " MB"
	}
	r.emitter.Emit(control.Event{
		Type:         "tenant_usage",
		Severity:     "info",
		ResourceType: "tenant",
		ResourceID:   tenantID,
		Message:      fmt.Sprintf("tenant %s: memory %d MB / %s", username, usedMB, limitMessage),
		Metadata:     metadata,
	})
}
