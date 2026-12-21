package usage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// A tenant record includes every associated log cursor. Legacy file:
// records are consulted only during the first successful upgrade pass.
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

type tenantState struct {
	Month      string            `json:"month"`
	TotalBytes uint64            `json:"total_bytes"`
	Sites      map[string]uint64 `json:"sites,omitempty"`
	PriorMonth string            `json:"prior_month,omitempty"`
	PriorBytes uint64            `json:"prior_bytes,omitempty"`
	Cursors    []trafficCursor   `json:"cursors"`
}

// BandwidthReporter snapshots per-tenant nginx response bytes by UTC month.
// The current and previous month travel together so a late line updates
// history without changing the new month's quota.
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

	for _, t := range desired.Tenants {
		if t.Username == "" || t.Id == "" {
			continue
		}
		st, err := r.collectTenant(t.Id, t.Username, r.now().UTC())
		if errors.Is(err, errTrafficRollover) {
			// Retry once from the unchanged durable offsets in the new month.
			st, err = r.collectTenant(t.Id, t.Username, r.now().UTC())
		}
		if err != nil {
			slog.Warn("bandwidth: collect failed", "tenant_id", t.Id, "error", err)
			continue
		}
		r.emit(t.Id, t.Username, st)
	}
	return nil
}

var errTrafficRollover = errors.New("UTC month changed during collection")

func (r *BandwidthReporter) collectTenant(id, user string, now time.Time) (tenantState, error) {
	dir, err := domlogs.TenantDir(r.domlogsDir, user)
	if err != nil {
		return tenantState{}, err
	}
	st, err := r.loadTenantState(id)
	if err != nil {
		return st, err
	}
	month := now.Format("2006-01")
	if st.Month > month {
		return st, errors.New("bandwidth clock moved backwards")
	}
	if st.Month != month {
		prior := now.AddDate(0, 0, -now.Day()).Format("2006-01")
		st.PriorMonth = prior
		st.PriorBytes = 0
		if st.Month == prior {
			st.PriorBytes = st.TotalBytes
		}
		st.Month, st.TotalBytes, st.Sites = month, 0, nil
	}
	if st.PriorMonth == "" {
		st.PriorMonth = now.AddDate(0, 0, -now.Day()).Format("2006-01")
	}
	var old fileState
	if st.Cursors == nil {
		old, err = r.loadFileState("file:" + filepath.Join(dir, domlogs.BandwidthLogName))
		if err != nil {
			return st, err
		}
		st.Cursors = []trafficCursor{}
	}
	if err = st.consume(dir, r.maxReadBytes, old); err != nil {
		return st, err
	}
	if st.TotalBytes > math.MaxInt64 || st.PriorBytes > math.MaxInt64 {
		return st, errors.New("bandwidth counter overflow")
	}
	// Lines can arrive after midnight between sampling the clock and
	// opening the log. They belong to the next snapshot, so do not
	// commit a cursor that could have skipped them.
	if r.now().UTC().Format("2006-01") != month {
		return st, errTrafficRollover
	}
	return st, r.saveTenantState(id, st)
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
	if err := json.Unmarshal(data, &st); err != nil {
		return fileState{}, fmt.Errorf("read prior bandwidth cursor: %w", err)
	}
	return st, nil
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
		return tenantState{}, fmt.Errorf("read bandwidth state: %w", err)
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

func (r *BandwidthReporter) emit(tenantID, username string, st tenantState) {
	bandwidthMB := st.TotalBytes >> 20
	sites, _ := json.Marshal(st.Sites) // string keys and integer counters only
	if st.Sites == nil {
		sites = []byte("{}")
	}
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
			"tenant_id":                tenantID,
			"username":                 username,
			"bandwidth_used_mb":        strconv.FormatUint(bandwidthMB, 10),
			"bandwidth_month":          st.Month,
			"bandwidth_used_bytes":     strconv.FormatUint(st.TotalBytes, 10),
			"bandwidth_previous_bytes": strconv.FormatUint(st.PriorBytes, 10),
			"bandwidth_sites":          string(sites),
			"sample_id":                uuid.NewString(),
		},
	})
}
