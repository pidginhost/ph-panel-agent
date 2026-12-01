package state_test

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestQueuePushPeekAck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	store, err := state.Open(path)
	require.NoError(t, err)
	defer store.Close()

	q := state.NewQueue(store)

	require.NoError(t, q.Push(state.QueuedEvent{
		Type:      "cert_renewed",
		Payload:   []byte(`{"domain":"example.com"}`),
		Timestamp: time.Now(),
	}))
	require.NoError(t, q.Push(state.QueuedEvent{
		Type:      "disk_alert",
		Payload:   []byte(`{"usage":95}`),
		Timestamp: time.Now(),
	}))

	events, err := q.Peek(10)
	require.NoError(t, err)
	require.Len(t, events, 2)
	assert.Equal(t, "cert_renewed", events[0].Type)
	assert.Equal(t, "disk_alert", events[1].Type)

	require.NoError(t, q.Ack(events[0].ID))

	events, err = q.Peek(10)
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, "disk_alert", events[0].Type)
}

func TestQueueEmptyPeek(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	store, err := state.Open(path)
	require.NoError(t, err)
	defer store.Close()

	q := state.NewQueue(store)
	events, err := q.Peek(10)
	require.NoError(t, err)
	assert.Empty(t, events)
}

func TestQueueLen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	store, err := state.Open(path)
	require.NoError(t, err)
	defer store.Close()

	q := state.NewQueue(store)
	assert.Equal(t, 0, q.Len())

	require.NoError(t, q.Push(state.QueuedEvent{Type: "a", Timestamp: time.Now()}))
	require.NoError(t, q.Push(state.QueuedEvent{Type: "b", Timestamp: time.Now()}))
	assert.Equal(t, 2, q.Len())
}
