package usage

import (
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
)

func TestUsageEdges(t *testing.T) {
	for _, tc := range []string{"rotation", "month", "ordinary"} {
		t.Run(tc, func(t *testing.T) {
			base := t.TempDir()
			store := openTestStore(t)
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}}}))
			out := &captureEmitter{}
			r, err := NewBandwidthReporter(store, base, out)
			require.NoError(t, err)
			now := time.Date(2026, 12, 31, 23, 56, 0, 0, time.UTC)
			if tc != "month" {
				now = now.Add(-24 * time.Hour)
			}
			r.now = func() time.Time { return now }
			line := func(d time.Duration, n int) string {
				return strconv.FormatInt(now.Add(d).Unix(), 10) + ".000|" + strconv.Itoa(n*1048576)
			}
			path := writeBandwidthLog(t, base, "alice", line(-time.Minute, 1))
			require.NoError(t, r.CollectAndEmit(context.Background()))
			appendBandwidthLog(t, path, line(2*time.Minute, 2))
			if tc == "rotation" {
				data, e := os.ReadFile(path)
				require.NoError(t, e)
				require.NoError(t, os.WriteFile(path+".1", data, 0644))
				require.NoError(t, os.Truncate(path, 0))
			}
			appendBandwidthLog(t, path, line(4*time.Minute+time.Second, 4))
			now = now.Add(5 * time.Minute)
			require.NoError(t, r.CollectAndEmit(context.Background()))
			got := out.snapshot()[1].Metadata["bandwidth_used_mb"]
			expected := "7"
			if tc == "month" {
				expected = "4"
			}
			t.Logf("calendar month expected %s MiB, agent reported %s MiB", expected, got)
			require.Equal(t, expected, got)
		})
	}
}

func TestBandwidthCompressedRestart(t *testing.T) {
	dir := t.TempDir()
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}}}))
	out := &captureEmitter{}
	tick := func() map[string]string {
		r, e := NewBandwidthReporter(store, dir, out)
		require.NoError(t, e)
		r.now = func() time.Time { return time.Date(2026, 5, 4, 0, 0, 0, 0, time.UTC) }
		require.NoError(t, r.CollectAndEmit(context.Background()))
		events := out.snapshot()
		return events[len(events)-1].Metadata
	}
	path := writeBandwidthLog(t, dir, "alice", "1777593600.000|1")
	require.Equal(t, "1", tick()["bandwidth_used_bytes"])
	appendBandwidthLog(t, path, "1777593601.000|one.example|35")
	data, e := os.ReadFile(path)
	require.NoError(t, e)
	f, e := os.Create(path + ".1.gz")
	require.NoError(t, e)
	gz := gzip.NewWriter(f)
	_, e = gz.Write(data)
	require.NoError(t, e)
	require.NoError(t, gz.Close())
	require.NoError(t, f.Close())
	require.NoError(t, os.Truncate(path, 0))
	appendBandwidthLog(t, path, "1777593602.000|two.example|17")
	for range 2 {
		m := tick()
		require.Equal(t, "53", m["bandwidth_used_bytes"])
		require.Equal(t, "2026-05", m["bandwidth_month"])
		require.JSONEq(t, `{"one.example":35,"two.example":17}`, m["bandwidth_sites"])
	}
}

func TestBandwidthUpgradeAtReadLimit(t *testing.T) {
	dir := t.TempDir()
	first := "1777593600.000|1\n"
	second := "1777593601.000|2\n"
	path := writeBandwidthLog(t, dir, "alice", "1777593600.000|1", "1777593601.000|2")
	require.NoError(t, os.WriteFile(path+".1", []byte("1777593599.000|5\n"), 0600))
	old := fileState{Offset: uint64(len(first)), Fingerprint: []byte(first), Initialized: true}
	st := tenantState{Month: "2026-05", TotalBytes: 6, PriorMonth: "2026-04"}
	require.NoError(t, st.consume(filepath.Dir(path), int64(len(second)), old))
	require.NoError(t, st.consume(filepath.Dir(path), maxLogReadBytes, fileState{}))
	require.Equal(t, uint64(8), st.TotalBytes)
	require.Zero(t, st.PriorBytes)
}

func TestBandwidthDelayedWriterAndArchiveGap(t *testing.T) {
	dir := t.TempDir()
	path := writeBandwidthLog(t, dir, "alice", "1777593600.000|A.Example|1")
	st := tenantState{Month: "2026-05", PriorMonth: "2026-04"}
	tick := func() { require.NoError(t, st.consume(filepath.Dir(path), maxLogReadBytes, fileState{})) }
	tick()
	require.NoError(t, os.Rename(path, path+".1"))
	writeBandwidthLog(t, dir, "alice", "1777593601.000|b.example|2")
	tick()
	appendBandwidthLog(t, path+".1", "1777593602.000|a.example|3")
	require.NoError(t, os.WriteFile(path+".3", []byte("1777593599.000|5\n"), 0600))
	tick()
	tick()
	require.Equal(t, uint64(6), st.TotalBytes)
	require.Equal(t, uint64(5), st.PriorBytes)
	require.Equal(t, uint64(4), st.Sites["a.example"])
}

// A collection can start before UTC midnight, then open a log containing
// new-month responses. Never advance offsets past those responses.
func TestBandwidthMonthChangesDuringRead(t *testing.T) {
	dir := t.TempDir()
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}}}))
	out := &captureEmitter{}
	r, err := NewBandwidthReporter(store, dir, out)
	require.NoError(t, err)
	before := time.Date(2026, 4, 30, 23, 59, 59, 0, time.UTC)
	now := before
	r.now = func() time.Time { sample := now; now = before.Add(time.Second); return sample }
	writeBandwidthLog(t, dir, "alice", "1777593599.900|5", "1777593600.000|a.example|9")
	for range 2 {
		require.NoError(t, r.CollectAndEmit(context.Background()))
	}
	events := out.snapshot()
	require.NotEmpty(t, events)
	m := events[len(events)-1].Metadata
	require.Equal(t, "9", m["bandwidth_used_bytes"])
	require.Equal(t, "5", m["bandwidth_previous_bytes"])
}
