package server

import (
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

const installJobsBucket = "install_jobs"

// jobRetention is how long a terminal (non-RUNNING) job is kept before being
// pruned from the in-memory map and the state-store bucket.
const jobRetention = time.Hour

// jobStatus holds the current state of a single async install job.
type jobStatus struct {
	State            agentv1.InstallJobState
	Message          string
	URL              string
	AlreadyInstalled bool
	UpdatedAt        time.Time
}

// installJobs is an in-process tracker for async install jobs. It stores job
// state in memory (primary) and writes through to a bbolt state bucket on every
// Set call for persistence across panel queries (best-effort; store errors are
// logged and ignored so the in-memory map remains authoritative).
type installJobs struct {
	mu    sync.Mutex
	jobs  map[string]jobStatus
	store *state.Store
}

func newInstallJobs(store *state.Store) *installJobs {
	return &installJobs{
		jobs:  make(map[string]jobStatus),
		store: store,
	}
}

// Start allocates a new job in RUNNING state, stores it, and returns the job id.
func (j *installJobs) Start() string {
	id := uuid.New().String()
	js := jobStatus{
		State:     agentv1.InstallJobState_RUNNING,
		UpdatedAt: time.Now(),
	}
	j.mu.Lock()
	j.jobs[id] = js
	j.mu.Unlock()
	j.persist(id, js)
	return id
}

// Set updates the stored status for id, prunes stale terminal jobs, and writes
// through to the state store. Pruning runs while holding the lock: any terminal
// (non-RUNNING) job whose UpdatedAt is older than jobRetention is deleted from
// the in-memory map and removed from the state-store bucket best-effort. RUNNING
// jobs are never pruned regardless of age. The job being set (id) is always
// written even if it would otherwise be eligible for pruning.
func (j *installJobs) Set(id string, js jobStatus) {
	j.mu.Lock()
	j.jobs[id] = js
	var staleIDs []string
	cutoff := time.Now().Add(-jobRetention)
	for jid, jst := range j.jobs {
		if jid == id {
			continue // never prune the job we just wrote
		}
		if jst.State != agentv1.InstallJobState_RUNNING && jst.UpdatedAt.Before(cutoff) {
			staleIDs = append(staleIDs, jid)
			delete(j.jobs, jid)
		}
	}
	j.mu.Unlock()
	j.persist(id, js)
	for _, staleID := range staleIDs {
		j.delete(staleID)
	}
}

// Get returns the current status for id. The second return value is false when
// the id is unknown (never started, or the agent restarted and the job was lost).
func (j *installJobs) Get(id string) (jobStatus, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	js, ok := j.jobs[id]
	return js, ok
}

// persist serialises js as JSON and writes it to the state store bucket.
// Errors are logged and swallowed: the in-memory map is always authoritative.
func (j *installJobs) persist(id string, js jobStatus) {
	if j.store == nil {
		return
	}
	b, err := json.Marshal(js)
	if err != nil {
		slog.Warn("install_jobs: failed to marshal job status", "id", id, "err", err)
		return
	}
	if err := j.store.Set(installJobsBucket, id, b); err != nil {
		slog.Warn("install_jobs: write-through to state store failed", "id", id, "err", err)
	}
}

// delete removes a pruned terminal job from the state store bucket best-effort.
// Errors are logged and swallowed — the entry is already gone from the in-memory map.
func (j *installJobs) delete(id string) {
	if j.store == nil {
		return
	}
	if err := j.store.Delete(installJobsBucket, id); err != nil {
		slog.Warn("install_jobs: failed to delete stale job from state store", "id", id, "err", err)
	}
}
