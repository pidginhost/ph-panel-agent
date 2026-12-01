package restore

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJobStore_LifecycleMovesRunningToSucceeded(t *testing.T) {
	s := NewJobStore()
	id, err := s.Create(&Job{TenantID: "tenant-1", SnapshotID: "snap-1", Paths: []string{"/home/alice/notes.txt"}})
	require.NoError(t, err)
	require.NotEmpty(t, id)

	got, ok := s.Get(id)
	require.True(t, ok)
	assert.Equal(t, JobStatusPending, got.Status)

	s.MarkRunning(id)
	got, _ = s.Get(id)
	assert.Equal(t, JobStatusRunning, got.Status)

	s.MarkSucceeded(id)
	got, _ = s.Get(id)
	assert.Equal(t, JobStatusSucceeded, got.Status)
	assert.False(t, got.FinishedAt.IsZero())
}

func TestJobStore_MarkFailedRecordsError(t *testing.T) {
	s := NewJobStore()
	id, err := s.Create(&Job{TenantID: "tenant-1", SnapshotID: "snap-1"})
	require.NoError(t, err)

	s.MarkRunning(id)
	s.MarkFailed(id, "restic exit 1: oh no")
	got, _ := s.Get(id)
	assert.Equal(t, JobStatusFailed, got.Status)
	assert.Contains(t, got.Error, "restic exit 1")
	assert.False(t, got.FinishedAt.IsZero())
}

func TestJobStore_ListReturnsNewestFirst(t *testing.T) {
	s := NewJobStore()
	id1, err := s.Create(&Job{TenantID: "tenant-1"})
	require.NoError(t, err)
	// Force the second job's StartedAt to land strictly after the
	// first — wall clock resolution on some hosts is coarse enough
	// that two back-to-back time.Now().UTC() calls return the same
	// value, which would make the sort order non-deterministic.
	time.Sleep(2 * time.Millisecond)
	id2, err := s.Create(&Job{TenantID: "tenant-2"})
	require.NoError(t, err)

	list := s.List()
	require.Len(t, list, 2)
	assert.Equal(t, id2, list[0].ID, "newest job must appear first")
	assert.Equal(t, id1, list[1].ID)
}

func TestJobStore_MarkRunningRefusesTerminalTransitions(t *testing.T) {
	s := NewJobStore()
	id, err := s.Create(&Job{TenantID: "tenant-1"})
	require.NoError(t, err)
	s.MarkRunning(id)
	s.MarkSucceeded(id)
	// A late MarkRunning must not resurrect a succeeded job.
	s.MarkRunning(id)
	got, _ := s.Get(id)
	assert.Equal(t, JobStatusSucceeded, got.Status)
}

func TestJobStore_ReturnsDefensivePathCopies(t *testing.T) {
	s := NewJobStore()
	id, err := s.Create(&Job{TenantID: "tenant-1", Paths: []string{"/home/alice/a.txt"}})
	require.NoError(t, err)

	got, ok := s.Get(id)
	require.True(t, ok)
	got.Paths[0] = "/home/alice/mutated.txt"

	list := s.List()
	require.Len(t, list, 1)
	list[0].Paths[0] = "/home/alice/list-mutated.txt"

	again, ok := s.Get(id)
	require.True(t, ok)
	assert.Equal(t, []string{"/home/alice/a.txt"}, again.Paths)
}

func TestPool_LimitsConcurrency(t *testing.T) {
	p := NewPool(2)
	var (
		mu        sync.Mutex
		active    int
		maxActive int
	)
	const total = 6
	var wg sync.WaitGroup
	wg.Add(total)
	for i := 0; i < total; i++ {
		p.Submit(func(_ context.Context) {
			defer wg.Done()
			mu.Lock()
			active++
			if active > maxActive {
				maxActive = active
			}
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			mu.Lock()
			active--
			mu.Unlock()
		})
	}
	wg.Wait()
	assert.LessOrEqual(t, maxActive, 2, "concurrency must be capped at pool size")
}

func TestPool_RunDoesNotStartWithCanceledContext(t *testing.T) {
	p := NewPool(1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for range 100 {
		called := false
		err := p.Run(ctx, func(context.Context) error {
			called = true
			return nil
		})
		require.ErrorIs(t, err, context.Canceled)
		assert.False(t, called, "canceled work must never acquire an available slot")
	}
}
