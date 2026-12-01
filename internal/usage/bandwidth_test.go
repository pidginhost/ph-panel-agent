package usage

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
)

// fifoBlockBound separates a pass that finished from one stuck in a FIFO
// open, which never returns on its own. It is generous because a -race run
// on a loaded CI runner can take seconds for the whole pass.
const fifoBlockBound = 30 * time.Second

// writeBandwidthLog writes the tenant's nginx bandwidth log into the
// root-owned domlogs tree the reporter reads.
func writeBandwidthLog(t *testing.T, domlogsBase, username string, lines ...string) string {
	t.Helper()
	dir := filepath.Join(domlogsBase, username)
	require.NoError(t, os.MkdirAll(dir, 0755))
	path := filepath.Join(dir, "bandwidth.log")
	body := ""
	for _, l := range lines {
		body += l + "\n"
	}
	require.NoError(t, os.WriteFile(path, []byte(body), 0644))
	return path
}

func appendBandwidthLog(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	for _, l := range lines {
		_, err := f.WriteString(l + "\n")
		require.NoError(t, err)
	}
}

func TestNewBandwidthReporter_RejectsNilStore(t *testing.T) {
	_, err := NewBandwidthReporter(nil, "/var/log/phpanel/domlogs", nil)
	assert.Error(t, err)
}

func TestBandwidthReporter_BasicAggregation(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)

	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t-alice", Username: "alice"},
		},
	}))

	// 6 MB total: three 2 MB requests. Exact MB values (no
	// rounding) keep the assertion stable; bytes/MB truncates,
	// so a non-aligned total would assert on a stale ratio.
	writeBandwidthLog(t, domlogsBase, "alice",
		"1714000000.000|"+strconv.Itoa(2*1024*1024),
		"1714000001.500|"+strconv.Itoa(2*1024*1024),
		"1714000002.250|"+strconv.Itoa(2*1024*1024),
	)

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) }

	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "tenant_usage", events[0].Type)
	assert.Equal(t, "t-alice", events[0].Metadata["tenant_id"])
	assert.Equal(t, "6", events[0].Metadata["bandwidth_used_mb"])
}

func TestBandwidthReporter_IncrementalAcrossTicks(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))

	path := writeBandwidthLog(t, domlogsBase, "alice",
		"1714000000.000|"+strconv.Itoa(1024*1024), // 1 MB
	)

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) }

	require.NoError(t, r.CollectAndEmit(context.Background()))
	require.Len(t, emitter.snapshot(), 1)
	assert.Equal(t, "1", emitter.snapshot()[0].Metadata["bandwidth_used_mb"])

	// Next tick: append 2 MB. Total this-month should be 3 MB.
	appendBandwidthLog(t, path, "1714000001.000|"+strconv.Itoa(2*1024*1024))
	require.NoError(t, r.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "3", events[1].Metadata["bandwidth_used_mb"])
}

func TestBandwidthReporter_MonthRolloverResets(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))

	path := writeBandwidthLog(t, domlogsBase, "alice",
		"1714000000.000|"+strconv.Itoa(2*1024*1024), // 2 MB in May
	)

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 31, 23, 59, 0, 0, time.UTC) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Equal(t, "2", emitter.snapshot()[0].Metadata["bandwidth_used_mb"])

	// Append 1 MB and tick into June: total resets, new month is 1 MB.
	appendBandwidthLog(t, path, "1714000001.000|"+strconv.Itoa(1024*1024))
	r.now = func() time.Time { return time.Date(2026, 6, 1, 0, 1, 0, 0, time.UTC) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "1", events[1].Metadata["bandwidth_used_mb"])
}

func TestBandwidthReporter_LogTruncationResetsOffset(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))

	path := writeBandwidthLog(t, domlogsBase, "alice",
		"1714000000.000|"+strconv.Itoa(2*1024*1024),
	)

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Equal(t, "2", emitter.snapshot()[0].Metadata["bandwidth_used_mb"])

	// Truncate (copytruncate-style rotation) and write fresh. Use
	// three lines so the post-truncation file is larger than the
	// pre-truncation file; that way the size>offset path is
	// reached on the next tick. (The exact-same-size case is the
	// pathological gap copytruncate-only tracking can't close
	// without inspecting bytes; logrotate in practice writes far
	// more data per cycle than this synthetic edge case.)
	require.NoError(t, os.WriteFile(path, []byte(""), 0644))
	appendBandwidthLog(t, path,
		"1714000100.000|"+strconv.Itoa(1024*1024),
		"1714000101.000|"+strconv.Itoa(1024*1024),
		"1714000102.000|"+strconv.Itoa(1024*1024),
	)
	require.NoError(t, r.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 2)
	// Same month: 2 MB seen + 3 MB new = 5 MB. Offset reset on
	// truncation lets the new bytes count without re-counting the
	// (now-gone) old ones.
	assert.Equal(t, "5", events[1].Metadata["bandwidth_used_mb"])
}

func TestBandwidthReporter_MissingFileIsZero(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	require.Len(t, emitter.snapshot(), 1)
	assert.Equal(t, "0", emitter.snapshot()[0].Metadata["bandwidth_used_mb"])
}

func TestBandwidthReporter_MalformedLinesIgnored(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))

	writeBandwidthLog(t, domlogsBase, "alice",
		"garbage line",
		"1714000000.000|"+strconv.Itoa(1024*1024),
		"1714000001.000|notanumber",
		"|1024",                 // missing msec — still valid (LastIndex picks the |)
		"1714000002.000|empty|", // empty trailing — skipped
	)

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	// "1024" + 1 MB = 1024 + 1048576 = 1049600 bytes = 1 MB rounded down.
	assert.Equal(t, "1", emitter.snapshot()[0].Metadata["bandwidth_used_mb"])
}

func TestBandwidthReporter_RestartPersistsOffset(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))

	path := writeBandwidthLog(t, domlogsBase, "alice",
		"1714000000.000|"+strconv.Itoa(1024*1024),
	)

	emitter1 := &captureEmitter{}
	r1, err := NewBandwidthReporter(store, domlogsBase, emitter1)
	require.NoError(t, err)
	r1.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }
	require.NoError(t, r1.CollectAndEmit(context.Background()))
	assert.Equal(t, "1", emitter1.snapshot()[0].Metadata["bandwidth_used_mb"])

	// Simulate process restart: new reporter against same store.
	emitter2 := &captureEmitter{}
	r2, err := NewBandwidthReporter(store, domlogsBase, emitter2)
	require.NoError(t, err)
	r2.now = func() time.Time { return time.Date(2026, 5, 15, 12, 5, 0, 0, time.UTC) }

	// No new bytes appended yet.
	require.NoError(t, r2.CollectAndEmit(context.Background()))
	// Same month, no new bytes: total stays at 1 MB.
	assert.Equal(t, "1", emitter2.snapshot()[0].Metadata["bandwidth_used_mb"])

	// Now append 2 MB and tick again. Should be 3 MB total this
	// month; the offset persisted across the restart, so the prior
	// 1 MB isn't double-counted.
	appendBandwidthLog(t, path, "1714000050.000|"+strconv.Itoa(2*1024*1024))
	require.NoError(t, r2.CollectAndEmit(context.Background()))
	events := emitter2.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "3", events[1].Metadata["bandwidth_used_mb"])
}

// TestBandwidthReporter_IgnoresTenantHomeLog proves the reporter no longer
// trusts a bandwidth.log under the tenant-owned home dir.
func TestBandwidthReporter_IgnoresTenantHomeLog(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	homeLogs := filepath.Join(tmp, "home", "alice", "logs")
	require.NoError(t, os.MkdirAll(homeLogs, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(homeLogs, "bandwidth.log"),
		[]byte("1714000000.000|"+strconv.Itoa(5*1024*1024)+"\n"), 0o644))

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	require.Len(t, emitter.snapshot(), 1)
	assert.Equal(t, "0", emitter.snapshot()[0].Metadata["bandwidth_used_mb"])
}

// TestBandwidthReporter_FIFOIsSkippedWithoutBlocking proves a FIFO in
// place of a log cannot park the collection pass (and its lock) in
// open(2); the pass skips that tenant and still reports the others.
func TestBandwidthReporter_FIFOIsSkippedWithoutBlocking(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t-alice", Username: "alice"},
			{Id: "t-bob", Username: "bob"},
		},
	}))
	require.NoError(t, os.MkdirAll(filepath.Join(domlogsBase, "alice"), 0o750))
	require.NoError(t, syscall.Mkfifo(filepath.Join(domlogsBase, "alice", "bandwidth.log"), 0o600))
	writeBandwidthLog(t, domlogsBase, "bob", "1714000000.000|"+strconv.Itoa(2*1024*1024))

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }

	done := make(chan error, 1)
	go func() { done <- r.CollectAndEmit(context.Background()) }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(fifoBlockBound):
		t.Fatal("bandwidth pass blocked on a FIFO log")
	}
	events := emitter.snapshot()
	require.Len(t, events, 1, "the FIFO tenant is skipped, the others still report")
	assert.Equal(t, "t-bob", events[0].Metadata["tenant_id"])
	assert.Equal(t, "2", events[0].Metadata["bandwidth_used_mb"])
}

func TestBandwidthReporter_SymlinkedLogIsNotFollowed(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	target := filepath.Join(tmp, "elsewhere.log")
	require.NoError(t, os.WriteFile(target, []byte("1714000000.000|"+strconv.Itoa(5*1024*1024)+"\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(domlogsBase, "alice"), 0o750))
	require.NoError(t, os.Symlink(target, filepath.Join(domlogsBase, "alice", "bandwidth.log")))

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Empty(t, emitter.snapshot(), "a symlinked log is refused, not read")
}

// TestBandwidthReporter_BoundsReadPerPass proves one pass reads at most
// the configured window, stops on a line boundary, and later passes pick
// up the rest without counting anything twice.
func TestBandwidthReporter_BoundsReadPerPass(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	line := "1714000000.000|" + strconv.Itoa(1024*1024) // 22 bytes + newline
	writeBandwidthLog(t, domlogsBase, "alice", line, line, line, line, line)

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }
	r.maxReadBytes = 50 // two complete lines per pass

	var got []string
	for range 4 {
		require.NoError(t, r.CollectAndEmit(context.Background()))
		events := emitter.snapshot()
		got = append(got, events[len(events)-1].Metadata["bandwidth_used_mb"])
	}
	assert.Equal(t, []string{"2", "4", "5", "5"}, got)
}

// TestBandwidthReporter_WaitsForPartialTrailingLine proves an append that
// is still in flight is not parsed until its newline lands.
func TestBandwidthReporter_WaitsForPartialTrailingLine(t *testing.T) {
	tmp := t.TempDir()
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	path := writeBandwidthLog(t, domlogsBase, "alice", "1714000000.000|"+strconv.Itoa(1024*1024))
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	require.NoError(t, err)
	_, err = f.WriteString("1714000001.000|2097")
	require.NoError(t, err)
	require.NoError(t, f.Close())

	emitter := &captureEmitter{}
	r, err := NewBandwidthReporter(store, domlogsBase, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Equal(t, "1", emitter.snapshot()[0].Metadata["bandwidth_used_mb"])

	appendBandwidthLog(t, path, "152") // completes "...|2097152"
	require.NoError(t, r.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "3", events[1].Metadata["bandwidth_used_mb"])
}
