package state

import (
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A consumer that never acks must not grow the state database without
// limit: a full queue drops its oldest events to admit a new one.
func TestQueuePushDropsOldestAtCapacity(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	q := newQueue(store, 2)
	for _, typ := range []string{"a", "b", "c", "d"} {
		require.NoError(t, q.Push(QueuedEvent{Type: typ, Timestamp: time.Now()}))
	}

	events, err := q.Peek(10)
	require.NoError(t, err)
	require.Len(t, events, 2)
	assert.Equal(t, "c", events[0].Type)
	assert.Equal(t, "d", events[1].Type)
	assert.Equal(t, 2, q.Len())
}

// A backlog written before the cap existed is trimmed by the next push.
func TestQueuePushTrimsBacklogPastCapacity(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	unbounded := newQueue(store, 10)
	for _, typ := range []string{"a", "b", "c", "d"} {
		require.NoError(t, unbounded.Push(QueuedEvent{Type: typ, Timestamp: time.Now()}))
	}

	q := newQueue(store, 2)
	require.NoError(t, q.Push(QueuedEvent{Type: "e", Timestamp: time.Now()}))

	events, err := q.Peek(10)
	require.NoError(t, err)
	require.Len(t, events, 2)
	assert.Equal(t, "d", events[0].Type)
	assert.Equal(t, "e", events[1].Type)
}

func TestNewQueueIsBounded(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "test.db"))
	require.NoError(t, err)
	defer store.Close()

	assert.Equal(t, eventQueueCapacity, NewQueue(store).capacity)
	assert.Positive(t, eventQueueCapacity)
}

func TestQueueTrimWithoutNewEvents(t *testing.T) {
	for _, size := range []int{0, 1, 2, 5} {
		t.Run(fmt.Sprintf("size=%d", size), func(t *testing.T) {
			store, err := Open(filepath.Join(t.TempDir(), "test.db"))
			require.NoError(t, err)
			defer store.Close()
			old := newQueue(store, 10)
			for i := range size {
				require.NoError(t, old.Push(QueuedEvent{Type: strconv.Itoa(i)}))
			}
			q := newQueue(store, 2)
			require.NoError(t, q.Trim())
			require.NoError(t, q.Trim())
			events, err := q.Peek(10)
			require.NoError(t, err)
			require.Len(t, events, min(size, 2))
			for i, event := range events {
				assert.Equal(t, strconv.Itoa(max(0, size-2)+i), event.Type)
			}
		})
	}
}
