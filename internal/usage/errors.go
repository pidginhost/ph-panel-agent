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
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// errorBucket holds per-error-log file state. Reuses the offset +
// fingerprint pattern from bandwidth.go: one entry per file path,
// each tracking the last byte we read up to plus a fingerprint
// over the first `fingerprintSize` bytes so rotation (rename or
// copytruncate) is detected and the offset gets reset.
const errorBucket = "error_log_state"

// ErrorReporter counts error_log lines per tenant per tick. Every
// vhost's nginx error log lands at `<domlogsDir>/<user>/<domain>-
// error.log` (root-owned, see internal/domlogs); the agent walks all
// such files for each tenant on every tick, sums new lines (each line
// == one error event in nginx's format), and emits a `tenant_usage`
// event with the 5-minute count.
//
// Why count lines and not bytes: nginx writes one line per error,
// regardless of severity. A single 5xx burst could blow byte
// counts up by orders of magnitude without changing the line
// count proportionally. Operators care about "how many errors"
// more than "how many bytes of error output."
//
// Includes the php-fpm error log when present (the tenant-owned
// `<home>/<user>/logs/php-fpm.log` the pool's error_log names) on the same per-line
// counting basis. Every file is opened without following symlinks or
// blocking on a FIFO, and at most maxLogReadBytes are read per file
// per pass.
type ErrorReporter struct {
	store      *state.Store
	homeBase   string
	domlogsDir string
	emitter    Emitter
	now        func() time.Time

	// Interval bounds tick cadence. Zero defaults to 5 minutes;
	// each tick produces a fresh "errors since last tick" count
	// so the column always reads "errors in the last interval".
	Interval time.Duration

	// maxReadBytes bounds the bytes read from one log per pass.
	maxReadBytes int64

	mu sync.Mutex
}

// NewErrorReporter constructs the reporter. homeBase holds tenant homes
// ("/home" when empty) and domlogsDir the per-tenant nginx logs
// (domlogs.DefaultBaseDir when empty). Mirrors the other usage
// reporters' shapes; nil store is rejected up front.
func NewErrorReporter(store *state.Store, homeBase, domlogsDir string, emitter Emitter) (*ErrorReporter, error) {
	if store == nil {
		return nil, errors.New("usage: nil state store")
	}
	if strings.TrimSpace(homeBase) == "" {
		homeBase = "/home"
	}
	if strings.TrimSpace(domlogsDir) == "" {
		domlogsDir = domlogs.DefaultBaseDir
	}
	return &ErrorReporter{
		store:        store,
		homeBase:     homeBase,
		domlogsDir:   domlogsDir,
		emitter:      emitter,
		now:          time.Now,
		Interval:     5 * time.Minute,
		maxReadBytes: maxLogReadBytes,
	}, nil
}

// Run drives the periodic loop until ctx is cancelled. Skips the
// emit on the very first tick: with no persisted offsets the
// reporter would otherwise count every existing line as "new"
// and report a wildly inflated number; a quiet first tick lays
// the baseline so the second tick starts measuring deltas.
func (r *ErrorReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 5 * time.Minute
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("error reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("error reporter: tick failed", "error", err)
			}
		}
	}
}

// CollectAndEmit runs one collection pass. Exposed for tests.
func (r *ErrorReporter) CollectAndEmit(_ context.Context) error {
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
		if t.Username == "" {
			continue
		}
		count, anyBaseline, err := r.countNewErrors(t.Username)
		if err != nil {
			slog.Warn("error reporter: read failed",
				"tenant", t.Username, "error", err)
			continue
		}
		// Skip the emit until the tenant has at least one
		// baseline-recorded file. The first time we see a tenant's
		// logs we just stamp offsets; the next tick sees real
		// deltas. Without this guard the reporter would emit a
		// huge "every existing log line counts as new" spike on
		// every fresh agent install or every newly-onboarded
		// tenant.
		if !anyBaseline {
			continue
		}
		r.emit(t.Id, t.Username, count)
	}
	return nil
}

// phpFPMLogRelPath returns the php-fpm error log below a tenant home: the
// file the pool's error_log names, provisioner.PHPFPMLogPath.
func phpFPMLogRelPath(home string) (string, error) {
	return filepath.Rel(home, provisioner.PHPFPMLogPath(home))
}

// errorLogSource is one log file, named relative to the directory it must
// stay confined beneath.
type errorLogSource struct {
	baseDir             string
	relPath             string
	baselineOnFirstRead bool
}

// countNewErrors walks every nginx error log in the tenant's domlogs dir
// plus the php-fpm error log under the tenant home, sums new lines since
// the persisted offset of each, and persists the post-scan offsets.
// Returns:
//
//   - count: total new lines across all files
//   - anyBaseline: true when at least one file already had a
//     persisted offset before this tick (i.e., we're past the
//     first sight of this tenant's logs)
//   - err: only failures to list the tenant's log dir; per-file
//     read failures are logged and skipped
func (r *ErrorReporter) countNewErrors(username string) (int, bool, error) {
	logDir, err := domlogs.TenantDir(r.domlogsDir, username)
	if err != nil {
		return 0, false, err
	}
	home := filepath.Join(r.homeBase, username)
	fpmLog, err := phpFPMLogRelPath(home)
	if err != nil {
		return 0, false, fmt.Errorf("php-fpm log path: %w", err)
	}
	// The PHP log can predate this reporter's support for its filename.
	// Its first read must only establish a baseline, even if nginx already
	// has persisted offsets; otherwise an upgrade emits historical errors.
	sources := []errorLogSource{{baseDir: home, relPath: fpmLog, baselineOnFirstRead: true}}
	entries, err := os.ReadDir(logDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, false, fmt.Errorf("readdir %s: %w", logDir, err)
	}
	for _, e := range entries {
		// Only nginx writes here, but a non-regular entry is still
		// refused by consumeFile rather than trusted from the listing.
		if e.IsDir() || !domlogs.IsErrorLogName(e.Name()) {
			continue
		}
		sources = append(sources, errorLogSource{baseDir: logDir, relPath: e.Name()})
	}

	total := 0
	anyBaseline := false
	for _, src := range sources {
		count, hadBaseline, err := r.consumeFile(src.baseDir, src.relPath)
		if err != nil {
			slog.Warn("error reporter: file read failed",
				"path", filepath.Join(src.baseDir, src.relPath), "error", err)
			continue
		}
		if src.baselineOnFirstRead && !hadBaseline {
			continue
		}
		if hadBaseline {
			anyBaseline = true
		}
		total += count
	}
	return total, anyBaseline, nil
}

// consumeFile counts the non-empty lines appended to relPath beneath
// baseDir since the persisted offset. A missing file counts as zero.
func (r *ErrorReporter) consumeFile(baseDir, relPath string) (int, bool, error) {
	f, info, err := files.OpenConfinedRegular(baseDir, relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()

	stateKey := "file:" + filepath.Join(baseDir, relPath)
	prev, err := r.loadFileState(stateKey)
	if err != nil {
		return 0, false, fmt.Errorf("load state: %w", err)
	}
	hadBaseline := prev.Initialized || prev.Offset > 0 || len(prev.Fingerprint) > 0

	count := 0
	next, err := readAppendedLines(f, info.Size(), fileState(prev), r.maxReadBytes, func(line []byte) {
		// Each non-empty line counts as one error. Blank lines
		// between request logs (rare in nginx error_log but
		// possible from stack traces in php-fpm output) are
		// skipped so a single multi-line trace doesn't inflate
		// the number out of proportion.
		if len(bytes.TrimSpace(line)) > 0 {
			count++
		}
	})
	if err != nil {
		return 0, hadBaseline, fmt.Errorf("read: %w", err)
	}

	if !hadBaseline {
		// Skip the rest of a historical backlog after the bounded scan.
		// Otherwise it would leak into later ticks as newly appended errors.
		// Still return this pass's count: another log may already have a
		// baseline, in which case a newly discovered log is live traffic.
		next.Offset = uint64(info.Size()) // #nosec G115 -- regular file sizes are non-negative
		next.DiscardLine = false
		if info.Size() > 0 {
			var last [1]byte
			if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
				return 0, false, fmt.Errorf("read baseline boundary: %w", err)
			}
			next.DiscardLine = last[0] != '\n'
		}
	}

	if err := r.saveFileState(stateKey, errorFileState(next)); err != nil {
		return 0, hadBaseline, fmt.Errorf("save state: %w", err)
	}
	return count, hadBaseline, nil
}

// errorFileState mirrors fileState in bandwidth.go but lives in
// its own bucket. The two collectors track distinct files so
// sharing the bucket would only confuse the diagnostic story.
type errorFileState = fileState

func (r *ErrorReporter) loadFileState(key string) (errorFileState, error) {
	data, err := r.store.Get(errorBucket, key)
	if err != nil {
		return errorFileState{}, err
	}
	if data == nil {
		return errorFileState{}, nil
	}
	var st errorFileState
	if err := json.Unmarshal(data, &st); err != nil {
		slog.Warn("error reporter: corrupt state, resetting",
			"key", key, "error", err)
		return errorFileState{}, nil
	}
	return st, nil
}

func (r *ErrorReporter) saveFileState(key string, st errorFileState) error {
	body, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return r.store.Set(errorBucket, key, body)
}

func (r *ErrorReporter) emit(tenantID, username string, count int) {
	if r.emitter == nil {
		return
	}
	r.emitter.Emit(control.Event{
		Type:         "tenant_usage",
		Severity:     "info",
		ResourceType: "tenant",
		ResourceID:   tenantID,
		Message:      fmt.Sprintf("tenant %s: %d errors in last interval", username, count),
		Metadata: map[string]string{
			"tenant_id":        tenantID,
			"username":         username,
			"error_count_5min": strconv.Itoa(count),
			"sample_id":        uuid.NewString(),
		},
	})
}
