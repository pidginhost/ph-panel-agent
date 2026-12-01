package usage

import (
	"bytes"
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
	"github.com/pidginhost/phpanel-server-agent/internal/domlogs"
	"github.com/pidginhost/phpanel-server-agent/internal/files"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// bandwidthBucket holds two key shapes:
//
//	file:<absolute-log-path>     JSON fileState {offset, fingerprint}
//	tenant:<tenant-id>           JSON tenantState {month, total_bytes}
//
// The two shapes share a bucket because they are read/written
// together in every tick; splitting them would only save one
// bbolt-bucket open per tick.
const bandwidthBucket = "bandwidth_state"

// fingerprintSize is how many bytes from the head of the bandwidth
// log we capture as a rotation-detection fingerprint. 64 is enough
// to make false-positive collisions vanishingly rare for the
// timestamped line format we emit, while staying small enough that
// the per-tick read overhead is negligible.
const fingerprintSize = 64

// fileState pairs the persisted offset with a fingerprint over the
// first `fingerprintSize` bytes of the file at the moment we
// recorded the offset. The fingerprint catches every rotation mode
// the offset alone misses:
//
//   - copytruncate followed by a rewrite that happens to land at
//     the same size as before (size and offset would otherwise
//     match, hiding the truncation),
//   - rename rotation that recreates the file at the same path
//     with different starting content,
//   - any in-place rewrite an operator might attempt manually.
//
// On a mismatch the offset is reset to zero and the new content is
// counted from the start of the file.
type fileState struct {
	Offset      uint64 `json:"offset"`
	Fingerprint []byte `json:"fingerprint"`
	DiscardLine bool   `json:"discard_line,omitempty"`
	Initialized bool   `json:"initialized,omitempty"`
}

// tenantState is what the collector persists per tenant. Reset to
// zero on the first tick of each new month; the panel side reads
// the latest emitted value and writes it verbatim into
// `accounts.bandwidth_used_mb`, so the column reflects the current
// month's running total.
type tenantState struct {
	Month      string `json:"month"`       // "YYYY-MM" UTC
	TotalBytes uint64 `json:"total_bytes"` // running this-month sum
}

// BandwidthReporter aggregates per-tenant bandwidth from the
// `bandwidth.log` file each tenant's nginx vhosts append to. One
// file per tenant means we don't need to walk per-vhost logs and the
// per-tenant aggregation is naturally serialised by nginx's atomic
// append semantics. Every tick:
//
//  1. Enumerate tenants from local desired state.
//  2. For each tenant, open <domlogsDir>/<username>/bandwidth.log
//     (root-owned, see internal/domlogs) without following symlinks
//     or blocking, and read the complete lines appended since the
//     persisted offset, at most maxLogReadBytes per pass.
//  3. Sum the bytes_sent column; bump or reset the tenant's
//     month-bucketed accumulator depending on the wall clock.
//  4. Persist the new offset + head fingerprint and the
//     accumulator to bbolt.
//  5. Emit a `tenant_usage` event carrying bandwidth_used_mb so the
//     panel rolls the figure into accounts.bandwidth_used_mb.
//
// Restart safety: offsets and accumulators live in bbolt so a
// process restart doesn't double-count or zero a partial month.
type BandwidthReporter struct {
	store      *state.Store
	domlogsDir string
	emitter    Emitter
	now        func() time.Time

	// Interval bounds tick cadence. Zero defaults to 5 minutes — a
	// shorter interval than the disk reporter because bandwidth
	// accumulates in real time and operators want recent figures
	// when investigating sudden spikes. Smaller values are fine
	// (the read is incremental from the persisted offset, not a
	// full re-scan).
	Interval time.Duration

	// maxReadBytes bounds the bytes read from one log per pass.
	maxReadBytes int64

	mu sync.Mutex
}

// NewBandwidthReporter constructs a reporter reading the per-tenant
// bandwidth logs below domlogsDir (domlogs.DefaultBaseDir when empty).
// nil store is a programming error and surfaces here rather than at the
// first tick.
func NewBandwidthReporter(store *state.Store, domlogsDir string, emitter Emitter) (*BandwidthReporter, error) {
	if store == nil {
		return nil, errors.New("usage: nil state store")
	}
	if strings.TrimSpace(domlogsDir) == "" {
		domlogsDir = domlogs.DefaultBaseDir
	}
	return &BandwidthReporter{
		store:        store,
		domlogsDir:   domlogsDir,
		emitter:      emitter,
		now:          time.Now,
		Interval:     5 * time.Minute,
		maxReadBytes: maxLogReadBytes,
	}, nil
}

// Run drives the periodic loop until ctx is cancelled. Fires once
// at startup so freshly-booted agents emit a baseline rather than
// waiting a full interval before the panel sees any number.
func (r *BandwidthReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 5 * time.Minute
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("bandwidth reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("bandwidth reporter: tick failed", "error", err)
			}
		}
	}
}

// CollectAndEmit runs one collection pass. Exposed for tests.
func (r *BandwidthReporter) CollectAndEmit(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	desired, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		return fmt.Errorf("load desired state: %w", err)
	}
	if desired == nil || len(desired.Tenants) == 0 {
		return nil
	}

	month := r.now().UTC().Format("2006-01")

	for _, t := range desired.Tenants {
		if t.Username == "" {
			continue
		}
		logDir, err := domlogs.TenantDir(r.domlogsDir, t.Username)
		if err != nil {
			slog.Warn("bandwidth: invalid tenant", "tenant", t.Username, "error", err)
			continue
		}
		newBytes, err := r.consumeNewBytes(logDir)
		if err != nil {
			slog.Warn("bandwidth: read failed",
				"dir", logDir, "tenant", t.Username, "error", err)
			continue
		}

		st, err := r.loadTenantState(t.Id)
		if err != nil {
			slog.Warn("bandwidth: load tenant state failed",
				"tenant_id", t.Id, "error", err)
			continue
		}
		// Month rollover: drop last month's accumulator entirely.
		// The panel stamps in whatever we emit, so a fresh "0" on
		// the 1st gives the right column value.
		if st.Month != month {
			st.Month = month
			st.TotalBytes = 0
		}
		st.TotalBytes += newBytes

		if err := r.saveTenantState(t.Id, st); err != nil {
			slog.Warn("bandwidth: persist tenant state failed",
				"tenant_id", t.Id, "error", err)
			continue
		}

		mb := int64(st.TotalBytes / (1024 * 1024)) // #nosec G115 -- bytes count, divisor cap keeps result well under int64 max
		r.emit(t.Id, t.Username, mb)
	}
	return nil
}

// consumeNewBytes sums the `$bytes_sent` column of every complete line
// appended to logDir's bandwidth.log since the persisted offset, and
// persists the new offset + fingerprint. Returns 0 (no error) when the
// file does not exist: a tenant with zero traffic has no bandwidth.log on
// disk yet. A symlink, FIFO, or other non-regular file is an error.
func (r *BandwidthReporter) consumeNewBytes(logDir string) (uint64, error) {
	f, info, err := files.OpenConfinedRegular(logDir, domlogs.BandwidthLogName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()

	stateKey := "file:" + filepath.Join(logDir, domlogs.BandwidthLogName)
	prev, err := r.loadFileState(stateKey)
	if err != nil {
		return 0, fmt.Errorf("load file state: %w", err)
	}

	var sum uint64
	next, err := readAppendedLines(f, info.Size(), prev, r.maxReadBytes, func(line []byte) {
		// Format: "<msec>|<bytes_sent>". Lines that don't match are
		// silently skipped: operators with a custom log_format on a
		// non-managed vhost would otherwise spam warns.
		idx := bytes.LastIndexByte(line, '|')
		if idx < 0 || idx == len(line)-1 {
			return
		}
		n, err := strconv.ParseUint(string(bytes.TrimSpace(line[idx+1:])), 10, 64)
		if err != nil {
			return
		}
		sum += n
	})
	if err != nil {
		return 0, fmt.Errorf("read: %w", err)
	}

	if err := r.saveFileState(stateKey, next); err != nil {
		return 0, fmt.Errorf("save file state: %w", err)
	}
	return sum, nil
}

func (r *BandwidthReporter) loadFileState(key string) (fileState, error) {
	data, err := r.store.Get(bandwidthBucket, key)
	if err != nil {
		return fileState{}, err
	}
	if data == nil {
		return fileState{}, nil
	}
	var st fileState
	// Corrupt entry: start fresh rather than block. The underlying
	// bandwidth.log still has the raw bytes if the operator wants to
	// reconstruct.
	if err := json.Unmarshal(data, &st); err != nil {
		slog.Warn("bandwidth: corrupt file state, resetting", "error", err)
		return fileState{}, nil
	}
	return st, nil
}

func (r *BandwidthReporter) saveFileState(key string, st fileState) error {
	body, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return r.store.Set(bandwidthBucket, key, body)
}

func (r *BandwidthReporter) loadTenantState(tenantID string) (tenantState, error) {
	data, err := r.store.Get(bandwidthBucket, "tenant:"+tenantID)
	if err != nil {
		return tenantState{}, err
	}
	if data == nil {
		return tenantState{}, nil
	}
	var st tenantState
	if err := json.Unmarshal(data, &st); err != nil {
		slog.Warn("bandwidth: corrupt tenant state, resetting", "tenant_id", tenantID, "error", err)
		return tenantState{}, nil
	}
	return st, nil
}

func (r *BandwidthReporter) saveTenantState(tenantID string, st tenantState) error {
	body, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return r.store.Set(bandwidthBucket, "tenant:"+tenantID, body)
}

// emit publishes one tenant_usage event carrying bandwidth_used_mb.
// Returns silently when the emitter is nil. The metadata vocabulary
// matches what panel/internal/control.applyTenantUsage reads:
// `tenant_id` plus `bandwidth_used_mb` rolls forward
// `accounts.bandwidth_used_mb`.
func (r *BandwidthReporter) emit(tenantID, username string, bandwidthMB int64) {
	if r.emitter == nil {
		return
	}
	r.emitter.Emit(control.Event{
		Type:         "tenant_usage",
		Severity:     "info",
		ResourceType: "tenant",
		ResourceID:   tenantID,
		Message:      fmt.Sprintf("tenant %s: bandwidth %d MB this month", username, bandwidthMB),
		Metadata: map[string]string{
			"tenant_id":         tenantID,
			"username":          username,
			"bandwidth_used_mb": strconv.FormatInt(bandwidthMB, 10),
			"sample_id":         uuid.NewString(),
		},
	})
}
