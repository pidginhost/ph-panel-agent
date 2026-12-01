package usage

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
)

// writeErrorLog writes an nginx-written log into the tenant's root-owned
// domlogs dir.
func writeErrorLog(t *testing.T, domlogsBase, username, name string, lines ...string) string {
	t.Helper()
	return writeLogFile(t, filepath.Join(domlogsBase, username), name, lines...)
}

// writeHomeLog writes a tenant-written log into <home>/logs.
// phpFPMLogName is the log php-fpm writes in the tenant's logs dir: the
// pool's error_log, provisioner.PHPFPMLogPath.
func phpFPMLogName() string {
	return filepath.Base(provisioner.PHPFPMLogPath("/home/alice"))
}

func writeHomeLog(t *testing.T, homeBase, username, name string, lines ...string) string {
	t.Helper()
	return writeLogFile(t, filepath.Join(homeBase, username, "logs"), name, lines...)
}

func writeLogFile(t *testing.T, dir, name string, lines ...string) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0755))
	path := filepath.Join(dir, name)
	body := ""
	for _, l := range lines {
		body += l + "\n"
	}
	require.NoError(t, os.WriteFile(path, []byte(body), 0644))
	return path
}

func appendErrorLog(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	require.NoError(t, err)
	defer f.Close() //nolint:errcheck
	for _, l := range lines {
		_, err := f.WriteString(l + "\n")
		require.NoError(t, err)
	}
}

func TestNewErrorReporter_RejectsNilStore(t *testing.T) {
	_, err := NewErrorReporter(nil, "/home", "/var/log/phpanel/domlogs", nil)
	assert.Error(t, err)
}

func TestErrorReporter_FirstTickEstablishesBaseline(t *testing.T) {
	tmp := t.TempDir()
	homeBase := filepath.Join(tmp, "home")
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeErrorLog(t, domlogsBase, "alice", "example.com-error.log",
		"old error 1",
		"old error 2",
	)

	emitter := &captureEmitter{}
	r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
	require.NoError(t, err)

	require.NoError(t, r.CollectAndEmit(context.Background()))
	// First tick: no emit. The 2 existing lines are baseline,
	// not "new errors since last tick".
	assert.Empty(t, emitter.snapshot())
}

func TestErrorReporter_SecondTickCountsNewLines(t *testing.T) {
	tmp := t.TempDir()
	homeBase := filepath.Join(tmp, "home")
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	path := writeErrorLog(t, domlogsBase, "alice", "example.com-error.log",
		"old error 1",
	)

	emitter := &captureEmitter{}
	r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
	require.NoError(t, err)

	require.NoError(t, r.CollectAndEmit(context.Background()))
	require.Empty(t, emitter.snapshot())

	appendErrorLog(t, path,
		"new error 1",
		"new error 2",
		"new error 3",
	)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "tenant_usage", events[0].Type)
	assert.Equal(t, "3", events[0].Metadata["error_count_5min"])
}

func TestErrorReporter_AggregatesAcrossVhostLogs(t *testing.T) {
	tmp := t.TempDir()
	homeBase := filepath.Join(tmp, "home")
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	// Two vhosts + the php-fpm log all baseline-empty.
	pathA := writeErrorLog(t, domlogsBase, "alice", "a.com-error.log", "")
	pathB := writeErrorLog(t, domlogsBase, "alice", "b.com-error.log", "")
	pathFPM := writeHomeLog(t, homeBase, "alice", phpFPMLogName(), "")

	emitter := &captureEmitter{}
	r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
	require.NoError(t, err)

	// Baseline tick.
	require.NoError(t, r.CollectAndEmit(context.Background()))
	require.Empty(t, emitter.snapshot())

	appendErrorLog(t, pathA, "[error] in a.com 1", "[error] in a.com 2")
	appendErrorLog(t, pathB, "[error] in b.com 1")
	appendErrorLog(t, pathFPM, "[error] from php-fpm 1", "[error] from php-fpm 2", "[error] from php-fpm 3")
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	// 2 + 1 + 3 = 6 errors.
	assert.Equal(t, "6", events[0].Metadata["error_count_5min"])
}

func TestErrorReporter_NonErrorLogsIgnored(t *testing.T) {
	tmp := t.TempDir()
	homeBase := filepath.Join(tmp, "home")
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	// access.log + bandwidth.log must NOT count toward errors.
	writeErrorLog(t, domlogsBase, "alice", "example.com-access.log", "GET / 200")
	writeErrorLog(t, domlogsBase, "alice", "bandwidth.log", "1714000000.000|1024")
	writeErrorLog(t, domlogsBase, "alice", "example.com-error.log", "real error")

	emitter := &captureEmitter{}
	r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))
	require.Empty(t, emitter.snapshot())

	appendErrorLog(t, filepath.Join(domlogsBase, "alice", "example.com-access.log"),
		"GET /admin 200")
	appendErrorLog(t, filepath.Join(domlogsBase, "alice", "bandwidth.log"),
		"1714000001.000|2048")
	appendErrorLog(t, filepath.Join(domlogsBase, "alice", "example.com-error.log"),
		"another error")

	require.NoError(t, r.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 1)
	// Only the error log line counts.
	assert.Equal(t, "1", events[0].Metadata["error_count_5min"])
}

func TestErrorReporter_NoLogsDirIsZero(t *testing.T) {
	tmp := t.TempDir()
	homeBase := filepath.Join(tmp, "home")
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))

	emitter := &captureEmitter{}
	r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
	require.NoError(t, err)

	// No log dirs at all (fresh tenant). No emit, no error.
	assert.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Empty(t, emitter.snapshot())
}

// TestErrorReporter_IgnoresNginxLogsPlantedInHome proves per-vhost error
// counts come from the root-owned domlogs dir; *-error.log files under
// the tenant home are no longer nginx's and are not counted.
func TestErrorReporter_IgnoresNginxLogsPlantedInHome(t *testing.T) {
	tmp := t.TempDir()
	homeBase := filepath.Join(tmp, "home")
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	real := writeErrorLog(t, domlogsBase, "alice", "example.com-error.log", "")
	planted := writeHomeLog(t, homeBase, "alice", "example.com-error.log", "")

	emitter := &captureEmitter{}
	r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	appendErrorLog(t, planted, "fake 1", "fake 2", "fake 3")
	appendErrorLog(t, real, "real error")
	require.NoError(t, r.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "1", events[0].Metadata["error_count_5min"])
}

// TestErrorReporter_FIFOIsSkippedWithoutBlocking proves FIFOs in either log
// location cannot park the pass in open(2).
func TestErrorReporter_FIFOIsSkippedWithoutBlocking(t *testing.T) {
	tmp := t.TempDir()
	homeBase := filepath.Join(tmp, "home")
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	real := writeErrorLog(t, domlogsBase, "alice", "a.com-error.log", "")
	require.NoError(t, syscall.Mkfifo(filepath.Join(domlogsBase, "alice", "b.com-error.log"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(homeBase, "alice", "logs"), 0o755))
	require.NoError(t, syscall.Mkfifo(filepath.Join(homeBase, "alice", "logs", phpFPMLogName()), 0o600))

	emitter := &captureEmitter{}
	r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
	require.NoError(t, err)

	collect := func() {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- r.CollectAndEmit(context.Background()) }()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(fifoBlockBound):
			t.Fatal("error pass blocked on a FIFO log")
		}
	}
	collect()
	appendErrorLog(t, real, "one", "two")
	collect()
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "2", events[0].Metadata["error_count_5min"])
}

func TestErrorReporter_SymlinkedFPMLogIsNotFollowed(t *testing.T) {
	tmp := t.TempDir()
	homeBase := filepath.Join(tmp, "home")
	domlogsBase := filepath.Join(tmp, "domlogs")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	real := writeErrorLog(t, domlogsBase, "alice", "example.com-error.log", "")
	target := filepath.Join(tmp, "root-only.log")
	require.NoError(t, os.WriteFile(target, []byte("x\n"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(homeBase, "alice", "logs"), 0o755))
	require.NoError(t, os.Symlink(target, filepath.Join(homeBase, "alice", "logs", phpFPMLogName())))

	emitter := &captureEmitter{}
	r, err := NewErrorReporter(store, homeBase, domlogsBase, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	appendErrorLog(t, target, "a", "b", "c")
	appendErrorLog(t, real, "real error")
	require.NoError(t, r.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "1", events[0].Metadata["error_count_5min"], "a symlinked tenant log is refused, not read")
}

func TestErrorReporterLargeBaselineDoesNotLeakIntoLaterTicks(t *testing.T) {
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "alice", Username: "alice"}}}))
	base := t.TempDir()
	path := writeErrorLog(t, base, "alice", "example.com-error.log", "old 1", "old 2", "old 3")
	emitter := &captureEmitter{}
	reporter, err := NewErrorReporter(store, t.TempDir(), base, emitter)
	require.NoError(t, err)
	reporter.maxReadBytes = 6
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	require.Empty(t, emitter.snapshot())
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "0", events[0].Metadata["error_count_5min"], "historical backlog is not a new error")
	appendErrorLog(t, path, "new")
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	events = emitter.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, "1", events[1].Metadata["error_count_5min"])
}

func TestErrorReporterCountsNewLogAlongsideExistingBaseline(t *testing.T) {
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{Id: "alice", Username: "alice"}}}))
	base := t.TempDir()
	writeErrorLog(t, base, "alice", "one.example-error.log", "")
	emitter := &captureEmitter{}
	reporter, err := NewErrorReporter(store, t.TempDir(), base, emitter)
	require.NoError(t, err)
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	writeErrorLog(t, base, "alice", "two.example-error.log", "new error")
	require.NoError(t, reporter.CollectAndEmit(context.Background()))
	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "1", events[0].Metadata["error_count_5min"])
}
