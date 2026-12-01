package restore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// JobStatus is the lifecycle phase of a granular restore job. The
// status moves running → succeeded | failed and is terminal once
// it leaves running. The panel polls (or subscribes via an event
// stream once D-side wiring lands) and renders the picker UI off
// these values.
type JobStatus string

const (
	JobStatusPending   JobStatus = "pending"
	JobStatusRunning   JobStatus = "running"
	JobStatusSucceeded JobStatus = "succeeded"
	JobStatusFailed    JobStatus = "failed"
)

// Job captures the in-memory state of one granular restore. ID
// is opaque (16 hex chars from crypto/rand) and stable for the
// life of the agent process; the tracker is not persisted across
// restarts because a granular restore is an interactive operator
// action — losing job state on agent bounce is acceptable, the
// operator simply re-runs.
type Job struct {
	ID         string
	TenantID   string
	SnapshotID string
	Paths      []string
	Kind       string
	Mode       string
	Target     string
	Status     JobStatus
	Error      string
	StartedAt  time.Time
	FinishedAt time.Time
}

// JobStore is a tiny in-memory tracker for granular restore jobs.
// Concurrent-safe via a single RWMutex; the working set is
// bounded by the goroutine pool's max concurrency plus whatever
// completed jobs the operator hasn't acknowledged yet, so a flat
// map is sufficient.
type JobStore struct {
	mu   sync.RWMutex
	jobs map[string]*Job
}

// NewJobStore builds an empty tracker. Callers usually wire one
// per agent process; tests build a fresh one per test to keep
// state isolated.
func NewJobStore() *JobStore {
	return &JobStore{jobs: make(map[string]*Job)}
}

// Create inserts a new job and returns the job id. The id is
// generated server-side so the panel never has to guess
// collisions; reusing the same id across distinct operator
// clicks would conflate two restores into one tracker entry.
func (s *JobStore) Create(j *Job) (string, error) {
	if j == nil {
		return "", errors.New("restore: nil job")
	}
	id, err := newJobID()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	j.ID = id
	j.Status = JobStatusPending
	j.Error = ""
	j.StartedAt = now
	j.FinishedAt = time.Time{}
	stored := cloneJob(*j)
	s.mu.Lock()
	s.jobs[id] = &stored
	s.mu.Unlock()
	return id, nil
}

// MarkRunning transitions a pending job to running. Idempotent
// no-op when the job is already running; refuses transition for
// terminal jobs so a worker that ran late after cancellation
// cannot resurrect a failed job.
func (s *JobStore) MarkRunning(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return
	}
	if j.Status == JobStatusSucceeded || j.Status == JobStatusFailed {
		return
	}
	j.Status = JobStatusRunning
}

// MarkSucceeded flips a running job to succeeded and stamps
// FinishedAt. No-op when the job is unknown.
func (s *JobStore) MarkSucceeded(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return
	}
	j.Status = JobStatusSucceeded
	j.FinishedAt = time.Now().UTC()
}

// MarkFailed flips a job to failed and records the error. Even
// if the job was already terminal (succeeded), the transition
// goes through — a late-arriving failure from the worker should
// surface even though it implies a logic bug somewhere upstream.
func (s *JobStore) MarkFailed(id string, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return
	}
	j.Status = JobStatusFailed
	j.Error = errMsg
	j.FinishedAt = time.Now().UTC()
}

// Get returns a defensive copy of the job by id. The copy
// shields callers from concurrent mutation of the underlying
// entry as the worker advances it.
func (s *JobStore) Get(id string) (Job, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	j, ok := s.jobs[id]
	if !ok {
		return Job{}, false
	}
	return cloneJob(*j), true
}

// List returns a snapshot of every tracked job, ordered by
// StartedAt descending so the most recent runs are first.
func (s *JobStore) List() []Job {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Job, 0, len(s.jobs))
	for _, j := range s.jobs {
		out = append(out, cloneJob(*j))
	}
	// Insertion order isn't preserved by a map; sort newest first
	// so the caller's display order is deterministic regardless
	// of map iteration randomness.
	sortByStartedDesc(out)
	return out
}

func cloneJob(j Job) Job {
	j.Paths = append([]string(nil), j.Paths...)
	return j
}

func sortByStartedDesc(xs []Job) {
	// Tiny n — insertion sort is faster than slice.Sort's
	// overhead for the working-set sizes the granular tracker
	// holds (usually <50 jobs).
	for i := 1; i < len(xs); i++ {
		j := i
		for j > 0 && xs[j-1].StartedAt.Before(xs[j].StartedAt) {
			xs[j-1], xs[j] = xs[j], xs[j-1]
			j--
		}
	}
}

// newJobID returns 16 hex chars (64 bits of entropy) — collision
// probability is negligible at the granular-restore call rate
// the agent sees (operator-driven, bursts of <10/minute).
func newJobID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// Pool serialises restic-heavy restore and archive work onto a bounded
// concurrency. A burst of operator-driven restores or downloads cannot
// saturate the node's S3 bandwidth or CPU; each operation waits its turn on
// the semaphore before starting.
type Pool struct {
	sem chan struct{}
}

// NewPool builds a worker pool with `max` concurrent slots. max
// must be > 0; tests typically use 1 so a single worker test
// observes deterministic ordering, production uses 2 to keep
// restic + post-restore application steps from contending.
func NewPool(maxConcurrency int) *Pool {
	if maxConcurrency <= 0 {
		maxConcurrency = 1
	}
	return &Pool{sem: make(chan struct{}, maxConcurrency)}
}

// Submit runs fn in its own goroutine, blocking on the
// concurrency semaphore. Returns immediately after enqueuing —
// the caller's RPC handler uses this to fire-and-forget the job
// so the panel gets job_id without waiting for the restore.
//
// fn receives a fresh background context decoupled from the
// caller's RPC context: cancelling the RPC must not abort an
// in-progress restore (the operator's browser closing the SPA
// tab shouldn't roll back a 5-minute restic restore mid-stream).
func (p *Pool) Submit(fn func(ctx context.Context)) {
	go func() {
		p.sem <- struct{}{}
		defer func() { <-p.sem }()
		fn(context.Background())
	}()
}

// Run executes a synchronous operation while holding one pool slot. Waiting
// is context-aware so a disconnected streaming client does not remain queued
// or start expensive restic work after its RPC has already ended.
func (p *Pool) Run(ctx context.Context, fn func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case p.sem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-p.sem
			return err
		}
		defer func() { <-p.sem }()
		return fn(ctx)
	case <-ctx.Done():
		return ctx.Err()
	}
}
