package usage

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// cpuBucket holds per-tenant CPU samples used to compute the
// since-last-tick delta. We persist `usage_usec` rather than a
// running average so a reporter restart doesn't have to wait a
// full interval before emitting useful numbers — the next sample
// uses the persisted value as its baseline.
const cpuBucket = "cpu_usage_state"

// cpuSample is the persisted (timestamp, total-usage) pair the
// reporter compares the next read against to compute %.
type cpuSample struct {
	UsageUsec uint64    `json:"usage_usec"`
	SampledAt time.Time `json:"sampled_at"`
}

// CPUReporter emits per-tenant CPU utilisation + concurrent
// process count by reading cgroup v2 control files. Every tick
// it:
//
//  1. Walks the desired-state tenant list.
//  2. For each, reads `cpu.stat` (`usage_usec`) and `cgroup.procs`
//     (one PID per line).
//  3. Computes %-of-one-core utilisation since the last persisted
//     sample (delta_usage / delta_wall_time / 10000).
//  4. Persists the new sample.
//  5. Emits a `tenant_usage` event carrying `cpu_pct_5min` and
//     `concurrent_procs` so the panel rolls them into the
//     account row's per-tenant view.
//
// Restart safety: the persisted sample carries the wall-clock at
// the moment of read, so a reboot's "missing window" never
// shows up as a giant % spike — the gap is amortised over the
// real elapsed time.
//
// Skipped paths: tenants without a cgroup directory yet (just
// provisioned, not yet running) are skipped without warnings,
// matching the disk reporter's "no data is fine".
type CPUReporter struct {
	store      *state.Store
	cgroupBase string
	emitter    Emitter
	now        func() time.Time

	// Interval is the tick cadence. Zero defaults to 5 minutes
	// — short enough that admins investigating a slow tenant
	// see a recent number, long enough that a 30-second spike
	// gets averaged into a meaningful %.
	Interval time.Duration

	mu sync.Mutex
}

// NewCPUReporter constructs a reporter. nil store is a programming
// error and surfaces here. cgroupBase defaults to
// `/sys/fs/cgroup/phpanel` matching what the runtime provisioner
// writes to.
func NewCPUReporter(store *state.Store, cgroupBase string, emitter Emitter) (*CPUReporter, error) {
	if store == nil {
		return nil, errors.New("usage: nil state store")
	}
	if strings.TrimSpace(cgroupBase) == "" {
		cgroupBase = "/sys/fs/cgroup/phpanel"
	}
	return &CPUReporter{
		store:      store,
		cgroupBase: cgroupBase,
		emitter:    emitter,
		now:        time.Now,
		Interval:   5 * time.Minute,
	}, nil
}

// Run drives the periodic loop until ctx is cancelled. The first
// tick fires immediately to seed the persisted sample so the next
// real comparison has something to diff against.
func (r *CPUReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 5 * time.Minute
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("cpu reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("cpu reporter: tick failed", "error", err)
			}
		}
	}
}

// CollectAndEmit runs one collection pass. Exposed for tests.
func (r *CPUReporter) CollectAndEmit(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	desired, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		return fmt.Errorf("load desired state: %w", err)
	}
	if desired == nil || len(desired.Tenants) == 0 {
		return nil
	}

	now := r.now()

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
		usageUsec, err := r.readUsageUsec(username)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				collectionErrors = append(collectionErrors,
					fmt.Errorf("read cpu.stat for tenant %s: %w", tenantID, err))
			}
			// A missing cgroup is expected while a tenant is being
			// provisioned. Any other failure is returned after the pass.
			continue
		}
		procs, err := r.readProcCount(username)
		var processCount *int
		if err != nil {
			collectionErrors = append(collectionErrors,
				fmt.Errorf("read cgroup.procs for tenant %s: %w", tenantID, err))
		} else {
			processCount = &procs
		}

		prev, err := r.loadSample(tenantID)
		if err != nil {
			collectionErrors = append(collectionErrors,
				fmt.Errorf("load CPU baseline for tenant %s: %w", tenantID, err))
			continue
		}
		var pct float64
		hasBaseline := !prev.SampledAt.IsZero() && now.After(prev.SampledAt) && usageUsec >= prev.UsageUsec
		if hasBaseline {
			deltaUsec := float64(usageUsec - prev.UsageUsec)
			deltaWall := now.Sub(prev.SampledAt).Seconds() * 1_000_000 // wall time in usec
			if deltaWall > 0 {
				// 100% == one full core. A tenant with cpu.max
				// granting 2 cores can legitimately read 200%.
				pct = (deltaUsec / deltaWall) * 100
			}
		}

		if err := r.saveSample(tenantID, cpuSample{UsageUsec: usageUsec, SampledAt: now}); err != nil {
			collectionErrors = append(collectionErrors,
				fmt.Errorf("persist CPU baseline for tenant %s: %w", tenantID, err))
			continue
		}

		// First tick (no persisted baseline): skip the emit. We
		// just persisted the first sample; the next tick has a
		// real %. Emitting 0% on the first tick would be
		// misleading for an active tenant whose history we just
		// don't have yet — usage_usec=0 happens legitimately for
		// a freshly-provisioned tenant whose php-fpm hasn't
		// started, and emitting that would also be wrong.
		if !hasBaseline {
			continue
		}
		r.emit(tenantID, username, pct, processCount)
	}
	return errors.Join(collectionErrors...)
}

func (r *CPUReporter) readUsageUsec(username string) (uint64, error) {
	path, err := tenantCgroupFile(r.cgroupBase, username, "cpu.stat")
	if err != nil {
		return 0, err
	}
	f, err := os.Open(path) // #nosec G304 -- agent-controlled cgroup path
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "usage_usec ") {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, "usage_usec "))
		return strconv.ParseUint(raw, 10, 64)
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("cpu.stat missing usage_usec")
}

// readProcCount counts how many PIDs are in the tenant's cgroup (one PID per
// line). Atomic launcher placement and cgexec keep runtime and cron processes
// in this leaf; agent-run tenant commands run in the child cgroups directly
// below it, which tenants cannot create themselves. Empty cgroups return 0.
func (r *CPUReporter) readProcCount(username string) (int, error) {
	path, err := tenantCgroupFile(r.cgroupBase, username, "cgroup.procs")
	if err != nil {
		return 0, err
	}
	body, err := os.ReadFile(path) // #nosec G304 -- validated agent-owned cgroup path
	if err != nil {
		return 0, err
	}
	count := countProcLines(body)
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		child, err := os.ReadFile(filepath.Join(dir, entry.Name(), "cgroup.procs")) // #nosec G304 -- child of a validated agent-owned cgroup path
		if errors.Is(err, os.ErrNotExist) {
			// The command ended and its cgroup is gone.
			continue
		}
		if err != nil {
			return 0, err
		}
		count += countProcLines(child)
	}
	return count, nil
}

func countProcLines(body []byte) int {
	count := 0
	for _, line := range strings.Split(strings.TrimRight(string(body), "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count
}

func (r *CPUReporter) loadSample(tenantID string) (cpuSample, error) {
	data, err := r.store.Get(cpuBucket, tenantID)
	if err != nil {
		return cpuSample{}, err
	}
	if data == nil {
		return cpuSample{}, nil
	}
	var s cpuSample
	if err := json.Unmarshal(data, &s); err != nil {
		// Corrupt entry: start fresh; the next tick produces a
		// real number once the new baseline is laid down.
		slog.Warn("cpu reporter: corrupt sample, resetting",
			"tenant_id", tenantID, "error", err)
		return cpuSample{}, nil
	}
	return s, nil
}

func (r *CPUReporter) saveSample(tenantID string, s cpuSample) error {
	body, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return r.store.Set(cpuBucket, tenantID, body)
}

func (r *CPUReporter) emit(tenantID, username string, cpuPct float64, procs *int) {
	if r.emitter == nil {
		return
	}
	metadata := map[string]string{
		"tenant_id":    tenantID,
		"username":     username,
		"cpu_pct_5min": strconv.FormatFloat(cpuPct, 'f', 2, 64),
		"sample_id":    uuid.NewString(),
	}
	message := fmt.Sprintf("tenant %s: cpu %.1f%%", username, cpuPct)
	if procs != nil {
		metadata["concurrent_procs"] = strconv.Itoa(*procs)
		message += fmt.Sprintf(" concurrent %d", *procs)
	}
	r.emitter.Emit(control.Event{
		Type:         "tenant_usage",
		Severity:     "info",
		ResourceType: "tenant",
		ResourceID:   tenantID,
		Message:      message,
		Metadata:     metadata,
	})
}
