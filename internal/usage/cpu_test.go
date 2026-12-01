package usage

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
)

// writeCgroup creates a fake cgroup directory with cpu.stat +
// cgroup.procs. usageUsec is what cpu.stat reports; pids is the
// count of process lines we render in cgroup.procs. The dir uses the
// production "tenant-<username>" leaf the runtime and cron provisioners
// use (WriteCgroupLimits + cgexec place processes there).
func writeCgroup(t *testing.T, base, username string, usageUsec uint64, pids int) {
	t.Helper()
	dir := filepath.Join(base, "tenant-"+username)
	require.NoError(t, os.MkdirAll(dir, 0755))
	body := "usage_usec " + strconv.FormatUint(usageUsec, 10) + "\n" +
		"user_usec " + strconv.FormatUint(usageUsec/2, 10) + "\n" +
		"system_usec " + strconv.FormatUint(usageUsec/2, 10) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cpu.stat"), []byte(body), 0644))
	procs := ""
	for i := 0; i < pids; i++ {
		procs += strconv.Itoa(1000+i) + "\n"
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(procs), 0644))
}

func TestNewCPUReporter_RejectsNilStore(t *testing.T) {
	_, err := NewCPUReporter(nil, "/sys/fs/cgroup/phpanel", nil)
	assert.Error(t, err)
}

func TestCPUReporter_RejectsUnsafeCgroupUsernames(t *testing.T) {
	tests := []struct {
		name     string
		username string
	}{
		{name: "path traversal", username: "../../../outside"},
		{name: "nested path", username: "team/alice"},
		{name: "whitespace", username: "bad user"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "cgroup", "nested")
			store := openTestStore(t)
			r, err := NewCPUReporter(store, base, nil)
			require.NoError(t, err)

			// Put a valid-looking file at the traversal target. The reader
			// must reject the username before opening anything outside base.
			if tt.name == "path traversal" {
				path := filepath.Join(base, "tenant-"+tt.username, "cpu.stat")
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
				require.NoError(t, os.WriteFile(path, []byte("usage_usec 42\n"), 0644))
			}

			_, err = r.readUsageUsec(tt.username)
			require.ErrorContains(t, err, "invalid tenant username")
		})
	}
}

func TestCPUReporter_InvalidStatsReturnsError(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeCgroup(t, base, "alice", 42, 1)
	require.NoError(t, os.WriteFile(
		filepath.Join(base, "tenant-alice", "cpu.stat"),
		[]byte("user_usec 42\n"), 0644,
	))

	r, err := NewCPUReporter(store, base, &captureEmitter{})
	require.NoError(t, err)
	err = r.CollectAndEmit(context.Background())
	require.ErrorContains(t, err, "cpu.stat")
}

func TestCPUReporter_ProcessReadFailureOmitsOnlyProcessCount(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeCgroup(t, base, "alice", 0, 1)

	emitter := &captureEmitter{}
	r, err := NewCPUReporter(store, base, emitter)
	require.NoError(t, err)
	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return t0 }
	require.NoError(t, r.CollectAndEmit(context.Background()))

	writeCgroup(t, base, "alice", 30_000_000, 1)
	procsPath := filepath.Join(base, "tenant-alice", "cgroup.procs")
	require.NoError(t, os.Remove(procsPath))
	require.NoError(t, os.Mkdir(procsPath, 0755))
	r.now = func() time.Time { return t0.Add(time.Minute) }

	err = r.CollectAndEmit(context.Background())
	require.ErrorContains(t, err, "cgroup.procs")
	events := emitter.snapshot()
	require.Len(t, events, 1, "valid CPU usage must survive a process-count failure")
	assert.Equal(t, "50.00", events[0].Metadata["cpu_pct_5min"])
	assert.NotContains(t, events[0].Metadata, "concurrent_procs")
}

func TestCPUReporter_StopsOnCanceledContext(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeCgroup(t, base, "alice", 42, 1)

	r, err := NewCPUReporter(store, base, &captureEmitter{})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err = r.CollectAndEmit(ctx)
	require.ErrorIs(t, err, context.Canceled)
	sample, err := r.loadSample("t-alice")
	require.NoError(t, err)
	assert.True(t, sample.SampledAt.IsZero(), "a canceled pass must not advance the baseline")
}

func TestCPUReporter_InvalidDesiredUsernameReturnsError(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-unsafe", Username: "../unsafe"}},
	}))

	r, err := NewCPUReporter(store, base, &captureEmitter{})
	require.NoError(t, err)
	err = r.CollectAndEmit(context.Background())
	require.ErrorContains(t, err, "invalid tenant username")
}

func TestCPUReporter_NoEmitOnFirstTick(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeCgroup(t, base, "alice", 1_000_000_000, 3)

	emitter := &captureEmitter{}
	r, err := NewCPUReporter(store, base, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) }

	require.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Empty(t, emitter.snapshot())
}

func TestCPUReporter_SecondTickEmitsPercent(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeCgroup(t, base, "alice", 0, 2)

	emitter := &captureEmitter{}
	r, err := NewCPUReporter(store, base, emitter)
	require.NoError(t, err)

	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return t0 }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	require.Empty(t, emitter.snapshot())

	writeCgroup(t, base, "alice", 30_000_000, 4)
	r.now = func() time.Time { return t0.Add(60 * time.Second) }
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "tenant_usage", events[0].Type)
	assert.Equal(t, "t-alice", events[0].Metadata["tenant_id"])
	pct, err := strconv.ParseFloat(events[0].Metadata["cpu_pct_5min"], 64)
	require.NoError(t, err)
	assert.InDelta(t, 50.0, pct, 0.5)
	assert.Equal(t, "4", events[0].Metadata["concurrent_procs"])
}

func TestCPUReporter_RestartUsesPersistedBaseline(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeCgroup(t, base, "alice", 0, 1)

	r1, err := NewCPUReporter(store, base, &captureEmitter{})
	require.NoError(t, err)
	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	r1.now = func() time.Time { return t0 }
	require.NoError(t, r1.CollectAndEmit(context.Background()))

	emitter2 := &captureEmitter{}
	r2, err := NewCPUReporter(store, base, emitter2)
	require.NoError(t, err)
	writeCgroup(t, base, "alice", 60_000_000, 2)
	r2.now = func() time.Time { return t0.Add(60 * time.Second) }
	require.NoError(t, r2.CollectAndEmit(context.Background()))

	events := emitter2.snapshot()
	require.Len(t, events, 1)
	pct, err := strconv.ParseFloat(events[0].Metadata["cpu_pct_5min"], 64)
	require.NoError(t, err)
	assert.InDelta(t, 100.0, pct, 0.5)
}

func TestCPUReporter_CounterResetSeedsNewBaseline(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeCgroup(t, base, "alice", 100_000_000, 1)

	emitter := &captureEmitter{}
	r, err := NewCPUReporter(store, base, emitter)
	require.NoError(t, err)
	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return t0 }
	require.NoError(t, r.CollectAndEmit(context.Background()))

	// Recreated cgroups restart usage_usec from zero. That sample must seed a
	// new baseline rather than publishing a misleading 0% interval.
	writeCgroup(t, base, "alice", 10_000_000, 1)
	r.now = func() time.Time { return t0.Add(time.Minute) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Empty(t, emitter.snapshot())

	writeCgroup(t, base, "alice", 40_000_000, 1)
	r.now = func() time.Time { return t0.Add(2 * time.Minute) }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "50.00", events[0].Metadata["cpu_pct_5min"])
}

func TestCPUReporter_MissingCgroupSilentlySkipped(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{
			{Id: "t-alice", Username: "alice"},
		},
	}))

	emitter := &captureEmitter{}
	r, err := NewCPUReporter(store, base, emitter)
	require.NoError(t, err)
	r.now = func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) }

	assert.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Empty(t, emitter.snapshot())
}

// Agent-run tenant commands (wp-cli, git, setup scripts) run in child
// cgroups of the tenant's leaf; their processes are the tenant's too.
func TestCPUReporter_CountsCommandCgroupProcesses(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeCgroup(t, base, "alice", 0, 2)
	child := filepath.Join(base, "tenant-alice", "agent-cmd-1")
	require.NoError(t, os.Mkdir(child, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(child, "cgroup.procs"), []byte("2001\n2002\n2003\n"), 0o644))

	emitter := &captureEmitter{}
	r, err := NewCPUReporter(store, base, emitter)
	require.NoError(t, err)
	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return t0 }
	require.NoError(t, r.CollectAndEmit(context.Background()))
	writeCgroup(t, base, "alice", 30_000_000, 2)
	r.now = func() time.Time { return t0.Add(60 * time.Second) }
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "5", events[0].Metadata["concurrent_procs"])
}
