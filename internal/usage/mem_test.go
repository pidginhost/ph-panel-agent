package usage

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
)

// writeMemCgroup lays down memory.current (+ memory.max) at the
// production "tenant-<username>" leaf.
func writeMemCgroup(t *testing.T, base, username string, current uint64, max string) {
	t.Helper()
	dir := filepath.Join(base, "tenant-"+username)
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.current"), []byte(strconv.FormatUint(current, 10)+"\n"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "memory.max"), []byte(max+"\n"), 0644))
}

func TestNewMemoryReporter_RejectsNilStore(t *testing.T) {
	_, err := NewMemoryReporter(nil, "/sys/fs/cgroup/phpanel", nil)
	assert.Error(t, err)
}

func TestMemoryReporter_RejectsUnsafeCgroupUsernames(t *testing.T) {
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
			r, err := NewMemoryReporter(store, base, nil)
			require.NoError(t, err)

			// Put a valid-looking file at the traversal target. The reader
			// must reject the username before opening anything outside base.
			if tt.name == "path traversal" {
				path := filepath.Join(base, "tenant-"+tt.username, "memory.current")
				require.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
				require.NoError(t, os.WriteFile(path, []byte("42\n"), 0644))
			}

			_, err = r.readUint(tt.username, "memory.current")
			require.ErrorContains(t, err, "invalid tenant username")
		})
	}
}

func TestMemoryReporter_EmitsUsedAndLimit(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	// 256 MiB used, 512 MiB limit.
	writeMemCgroup(t, base, "alice", 256*1024*1024, strconv.FormatUint(512*1024*1024, 10))

	emitter := &captureEmitter{}
	r, err := NewMemoryReporter(store, base, emitter)
	require.NoError(t, err)

	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "tenant_usage", events[0].Type)
	assert.Equal(t, "t-alice", events[0].Metadata["tenant_id"])
	assert.Equal(t, "256", events[0].Metadata["memory_used_mb"])
	assert.Equal(t, "512", events[0].Metadata["memory_limit_mb"])
}

// TestMemoryReporter_UnlimitedMaxOmitsLimit pins that memory.max="max"
// (no ceiling) reports usage but a zero limit, not a parse error.
func TestMemoryReporter_UnlimitedMaxOmitsLimit(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-bob", Username: "bob"}},
	}))
	writeMemCgroup(t, base, "bob", 100*1024*1024, "max")

	emitter := &captureEmitter{}
	r, err := NewMemoryReporter(store, base, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))

	events := emitter.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "100", events[0].Metadata["memory_used_mb"])
	assert.Equal(t, "0", events[0].Metadata["memory_limit_mb"])
}

func TestMemoryReporter_InvalidLimitDoesNotReportUnlimited(t *testing.T) {
	tests := []struct {
		name      string
		max       string
		removeMax bool
	}{
		{name: "empty", max: ""},
		{name: "malformed", max: "not-a-number"},
		{name: "overflow", max: "18446744073709551616"},
		{name: "missing", max: "max", removeMax: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := filepath.Join(t.TempDir(), "cgroup")
			store := openTestStore(t)
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
				Tenants: []*agentv1.Tenant{{Id: "t-bad-limit", Username: "alice"}},
			}))
			writeMemCgroup(t, base, "alice", 64*1024*1024, tt.max)
			if tt.removeMax {
				require.NoError(t, os.Remove(filepath.Join(base, "tenant-alice", "memory.max")))
			}

			emitter := &captureEmitter{}
			r, err := NewMemoryReporter(store, base, emitter)
			require.NoError(t, err)

			err = r.CollectAndEmit(context.Background())
			require.ErrorContains(t, err, "memory.max")

			events := emitter.snapshot()
			require.Len(t, events, 1, "valid usage must survive a bad limit sample")
			assert.Equal(t, "64", events[0].Metadata["memory_used_mb"])
			assert.NotContains(t, events[0].Metadata, "memory_limit_mb",
				"a bad limit must not be converted into the unlimited sentinel")
		})
	}
}

func TestMemoryReporter_InvalidCurrentReturnsError(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-bad-current", Username: "alice"}},
	}))
	writeMemCgroup(t, base, "alice", 64*1024*1024, "max")
	require.NoError(t, os.WriteFile(
		filepath.Join(base, "tenant-alice", "memory.current"),
		[]byte("not-a-number\n"), 0644,
	))

	emitter := &captureEmitter{}
	r, err := NewMemoryReporter(store, base, emitter)
	require.NoError(t, err)

	err = r.CollectAndEmit(context.Background())
	require.ErrorContains(t, err, "memory.current")
	assert.Empty(t, emitter.snapshot())
}

func TestMemoryReporter_StopsOnCanceledContext(t *testing.T) {
	base := filepath.Join(t.TempDir(), "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-alice", Username: "alice"}},
	}))
	writeMemCgroup(t, base, "alice", 64*1024*1024, "max")

	emitter := &captureEmitter{}
	r, err := NewMemoryReporter(store, base, emitter)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err = r.CollectAndEmit(ctx)
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, emitter.snapshot())
}

// TestMemoryReporter_SkipsTenantWithoutCgroup pins that a
// freshly-provisioned tenant (no cgroup yet) is skipped silently
// rather than emitting a bogus zero or erroring.
func TestMemoryReporter_SkipsTenantWithoutCgroup(t *testing.T) {
	tmp := t.TempDir()
	base := filepath.Join(tmp, "cgroup")
	store := openTestStore(t)
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "t-none", Username: "none"}},
	}))

	emitter := &captureEmitter{}
	r, err := NewMemoryReporter(store, base, emitter)
	require.NoError(t, err)
	require.NoError(t, r.CollectAndEmit(context.Background()))
	assert.Empty(t, emitter.snapshot())
}
