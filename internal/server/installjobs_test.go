package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func openJobsTestStore(t *testing.T) *state.Store {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestInstallJobs_StartReturnsUniqueRunningID(t *testing.T) {
	store := openJobsTestStore(t)
	jobs := newInstallJobs(store)

	id1 := jobs.Start()
	id2 := jobs.Start()

	assert.NotEmpty(t, id1, "Start must return a non-empty id")
	assert.NotEmpty(t, id2, "Start must return a non-empty id")
	assert.NotEqual(t, id1, id2, "Start must return unique ids")

	js1, ok1 := jobs.Get(id1)
	require.True(t, ok1, "Get must find the job after Start")
	assert.Equal(t, agentv1.InstallJobState_RUNNING, js1.State, "newly started job must be RUNNING")

	js2, ok2 := jobs.Get(id2)
	require.True(t, ok2, "Get must find the second job after Start")
	assert.Equal(t, agentv1.InstallJobState_RUNNING, js2.State)
}

func TestInstallJobs_SetGetRoundTrip(t *testing.T) {
	store := openJobsTestStore(t)
	jobs := newInstallJobs(store)

	id := jobs.Start()
	now := time.Now()
	want := jobStatus{
		State:            agentv1.InstallJobState_SUCCEEDED,
		Message:          "install complete",
		URL:              "https://example.com/welcome",
		AlreadyInstalled: false,
		UpdatedAt:        now,
	}
	jobs.Set(id, want)

	got, ok := jobs.Get(id)
	require.True(t, ok, "Get must find the job after Set")
	assert.Equal(t, want.State, got.State)
	assert.Equal(t, want.Message, got.Message)
	assert.Equal(t, want.URL, got.URL)
	assert.Equal(t, want.AlreadyInstalled, got.AlreadyInstalled)
}

func TestInstallJobs_GetUnknownIDReturnsFalse(t *testing.T) {
	store := openJobsTestStore(t)
	jobs := newInstallJobs(store)

	_, ok := jobs.Get("no-such-id")
	assert.False(t, ok, "Get must return false for an unknown id")
}

func TestInstallJobs_SetUpdatesState(t *testing.T) {
	store := openJobsTestStore(t)
	jobs := newInstallJobs(store)

	id := jobs.Start()

	// Verify it starts as RUNNING.
	got, ok := jobs.Get(id)
	require.True(t, ok)
	assert.Equal(t, agentv1.InstallJobState_RUNNING, got.State)

	// Transition to FAILED.
	jobs.Set(id, jobStatus{
		State:   agentv1.InstallJobState_FAILED,
		Message: "something went wrong",
	})

	got2, ok2 := jobs.Get(id)
	require.True(t, ok2)
	assert.Equal(t, agentv1.InstallJobState_FAILED, got2.State)
	assert.Equal(t, "something went wrong", got2.Message)
}

func TestInstallJobs_NilStoreSafe(t *testing.T) {
	// newInstallJobs must be safe with a nil store (no panic).
	jobs := newInstallJobs(nil)

	id := jobs.Start()
	assert.NotEmpty(t, id)

	jobs.Set(id, jobStatus{State: agentv1.InstallJobState_SUCCEEDED, Message: "ok"})
	got, ok := jobs.Get(id)
	require.True(t, ok)
	assert.Equal(t, agentv1.InstallJobState_SUCCEEDED, got.State)
}

// TestInstallJobs_PrunesTerminalAfterTTL verifies that a terminal job whose
// UpdatedAt is older than jobRetention is evicted from the map on the next Set
// call, while:
//   - a fresh terminal job (updated just now) is retained;
//   - a RUNNING job (regardless of age) is never pruned.
func TestInstallJobs_PrunesTerminalAfterTTL(t *testing.T) {
	store := openJobsTestStore(t)
	jobs := newInstallJobs(store)

	// Insert a stale terminal job by bypassing Set (which prunes) and writing
	// directly into the map with a past timestamp.
	staleID := "stale-terminal"
	jobs.mu.Lock()
	jobs.jobs[staleID] = jobStatus{
		State:     agentv1.InstallJobState_SUCCEEDED,
		UpdatedAt: time.Now().Add(-(jobRetention + time.Minute)),
	}
	jobs.mu.Unlock()

	// Insert a RUNNING job that is also old — must NOT be pruned.
	oldRunningID := "old-running"
	jobs.mu.Lock()
	jobs.jobs[oldRunningID] = jobStatus{
		State:     agentv1.InstallJobState_RUNNING,
		UpdatedAt: time.Now().Add(-(jobRetention + time.Minute)),
	}
	jobs.mu.Unlock()

	// Insert a fresh terminal job via Start+Set — must survive the prune sweep.
	freshTerminalID := jobs.Start()
	jobs.Set(freshTerminalID, jobStatus{
		State:     agentv1.InstallJobState_FAILED,
		Message:   "fresh failure",
		UpdatedAt: time.Now(),
	})

	// Trigger a Set on a new job — this is what drives the prune sweep.
	triggerID := jobs.Start()
	jobs.Set(triggerID, jobStatus{
		State:     agentv1.InstallJobState_SUCCEEDED,
		UpdatedAt: time.Now(),
	})

	// Stale terminal job must be gone.
	_, staleFound := jobs.Get(staleID)
	assert.False(t, staleFound, "stale terminal job must be pruned after TTL")

	// Old RUNNING job must still be present.
	oldRunning, oldRunningFound := jobs.Get(oldRunningID)
	require.True(t, oldRunningFound, "RUNNING job must never be pruned")
	assert.Equal(t, agentv1.InstallJobState_RUNNING, oldRunning.State)

	// Fresh terminal job must still be present.
	freshTerminal, freshFound := jobs.Get(freshTerminalID)
	require.True(t, freshFound, "fresh terminal job must not be pruned")
	assert.Equal(t, agentv1.InstallJobState_FAILED, freshTerminal.State)

	// The trigger job itself must be present.
	_, triggerFound := jobs.Get(triggerID)
	assert.True(t, triggerFound, "the job that triggered the sweep must remain")
}
