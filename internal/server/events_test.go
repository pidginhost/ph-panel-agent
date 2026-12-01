package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func openTestStore(t *testing.T) *state.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestEventService_GetAndAck(t *testing.T) {
	store := openTestStore(t)
	queue := state.NewQueue(store)
	svc := NewEventService(queue)
	ctx := context.Background()

	// Push 2 events.
	now := time.Now()
	err := queue.Push(state.QueuedEvent{Type: "acme.renewed", Payload: []byte("{}"), Timestamp: now})
	require.NoError(t, err)
	err = queue.Push(state.QueuedEvent{Type: "dns.updated", Payload: []byte(`{"zone":"example.com"}`), Timestamp: now})
	require.NoError(t, err)

	// GetEvents returns both.
	resp, err := svc.GetEvents(ctx, &agentv1.GetEventsRequest{})
	require.NoError(t, err)
	require.Len(t, resp.Events, 2)
	assert.Equal(t, "acme.renewed", resp.Events[0].Type)
	assert.Equal(t, "dns.updated", resp.Events[1].Type)

	// GetEvents again returns same events (peek, not delete).
	resp2, err := svc.GetEvents(ctx, &agentv1.GetEventsRequest{})
	require.NoError(t, err)
	require.Len(t, resp2.Events, 2)

	// Ack the first event.
	firstID := resp.Events[0].Id
	_, err = svc.AckEvents(ctx, &agentv1.AckEventsRequest{EventIds: []uint64{firstID}})
	require.NoError(t, err)

	// GetEvents now returns only 1.
	resp3, err := svc.GetEvents(ctx, &agentv1.GetEventsRequest{})
	require.NoError(t, err)
	require.Len(t, resp3.Events, 1)
	assert.Equal(t, "dns.updated", resp3.Events[0].Type)
}

func TestEventService_EmptyQueue(t *testing.T) {
	store := openTestStore(t)
	queue := state.NewQueue(store)
	svc := NewEventService(queue)

	resp, err := svc.GetEvents(context.Background(), &agentv1.GetEventsRequest{})
	require.NoError(t, err)
	assert.Empty(t, resp.Events)
}
