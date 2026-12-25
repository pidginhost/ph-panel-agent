package control

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	panelv1 "github.com/pidginhost/ph-panel-agent/gen/proto/panel/v1"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// fakeEventSender records received batches and can simulate failures.
type fakeEventSender struct {
	mu        sync.Mutex
	batches   [][]*panelv1.Event
	nodeIDs   []string
	err       error
	acceptAll bool
	callCount atomic.Int64
}

func newFakeEventSender() *fakeEventSender {
	return &fakeEventSender{acceptAll: true}
}

func (f *fakeEventSender) ReportEvents(ctx context.Context, req *panelv1.ReportEventsRequest, _ ...grpc.CallOption) (*panelv1.ReportEventsResponse, error) {
	f.callCount.Add(1)

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.err != nil {
		return nil, f.err
	}

	f.nodeIDs = append(f.nodeIDs, req.NodeId)
	batch := make([]*panelv1.Event, len(req.Events))
	copy(batch, req.Events)
	f.batches = append(f.batches, batch)

	resp := &panelv1.ReportEventsResponse{}
	if f.acceptAll {
		for _, e := range req.Events {
			resp.AcceptedEventIds = append(resp.AcceptedEventIds, e.EventId)
		}
	}
	return resp, nil
}

func (f *fakeEventSender) snapshotBatches() [][]*panelv1.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]*panelv1.Event, len(f.batches))
	copy(out, f.batches)
	return out
}

func (f *fakeEventSender) totalEvents() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, b := range f.batches {
		total += len(b)
	}
	return total
}

func (f *fakeEventSender) setError(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func openControlOutbox(t *testing.T, cap int) *state.Outbox {
	t.Helper()
	s, err := state.Open(filepath.Join(t.TempDir(), "outbox.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	ob, err := state.NewOutbox(s, cap)
	require.NoError(t, err)
	return ob
}

// newEmitterT builds a test emitter backed by a fresh outbox of the
// given capacity. Wraps openControlOutbox + NewEmitter for brevity.
func newEmitterT(t *testing.T, cap int) *Emitter {
	t.Helper()
	ob := openControlOutbox(t, cap)
	em, err := NewEmitter(ob, quietLogger())
	require.NoError(t, err)
	return em
}

// newEmitterWithOutboxT is like newEmitterT but also returns the
// underlying outbox so tests can assert on its size after draining.
func newEmitterWithOutboxT(t *testing.T, cap int) (*Emitter, *state.Outbox) {
	t.Helper()
	ob := openControlOutbox(t, cap)
	em, err := NewEmitter(ob, quietLogger())
	require.NoError(t, err)
	return em, ob
}

func defaultEventConfig() EventLoopConfig {
	return EventLoopConfig{
		DrainInterval: 20 * time.Millisecond,
		BatchSize:     10,
		Timeout:       200 * time.Millisecond,
		MaxBackoff:    100 * time.Millisecond,
	}
}

func TestNewEventLoop_RejectsInvalidConfig(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cfg  EventLoopConfig
	}{
		{"zero drain interval", EventLoopConfig{DrainInterval: 0, BatchSize: 10, Timeout: time.Second, MaxBackoff: time.Second}},
		{"zero batch size", EventLoopConfig{DrainInterval: time.Second, BatchSize: 0, Timeout: time.Second, MaxBackoff: time.Second}},
		{"zero timeout", EventLoopConfig{DrainInterval: time.Second, BatchSize: 10, Timeout: 0, MaxBackoff: time.Second}},
		{"zero max backoff", EventLoopConfig{DrainInterval: time.Second, BatchSize: 10, Timeout: time.Second, MaxBackoff: 0}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewEventLoop(newFakeEventSender(), newEmitterT(t, 100), tc.cfg, testIdentity(), quietLogger())
			require.Error(t, err)
		})
	}
}

func TestNewEventLoop_RejectsNilDependencies(t *testing.T) {
	t.Parallel()
	cfg := defaultEventConfig()
	ident := testIdentity()

	_, err := NewEventLoop(nil, newEmitterT(t, 100), cfg, ident, quietLogger())
	require.Error(t, err, "nil sender must be rejected")

	_, err = NewEventLoop(newFakeEventSender(), nil, cfg, ident, quietLogger())
	require.Error(t, err, "nil emitter must be rejected")
}

func TestEventLoop_EmittedEventIsDelivered(t *testing.T) {
	t.Parallel()
	sender := newFakeEventSender()
	em, ob := newEmitterWithOutboxT(t, 100)
	loop, err := NewEventLoop(sender, em, defaultEventConfig(), testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	loop.Emit(Event{
		Type:     "cert_renewed",
		Severity: "info",
		Message:  "hello",
	})

	require.Eventually(t, func() bool {
		return sender.totalEvents() >= 1
	}, 1*time.Second, 5*time.Millisecond)

	batches := sender.snapshotBatches()
	require.NotEmpty(t, batches)
	first := batches[0]
	require.Len(t, first, 1)
	assert.Equal(t, "cert_renewed", first[0].EventType)
	assert.Equal(t, "info", first[0].Severity)
	assert.Equal(t, "hello", first[0].Message)
	assert.NotEmpty(t, first[0].EventId, "event_id must be populated on the wire")

	cancel()
	<-done

	// Outbox must now be empty — the ack path cleaned it up.
	size, err := ob.Size()
	require.NoError(t, err)
	assert.Equal(t, 0, size)
}

func TestEventLoop_CarriesNodeID(t *testing.T) {
	t.Parallel()
	sender := newFakeEventSender()
	loop, err := NewEventLoop(sender, newEmitterT(t, 100), defaultEventConfig(), testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	loop.Emit(Event{Type: "x", Severity: "info"})

	require.Eventually(t, func() bool {
		return sender.totalEvents() >= 1
	}, 1*time.Second, 5*time.Millisecond)

	sender.mu.Lock()
	require.NotEmpty(t, sender.nodeIDs)
	assert.Equal(t, "node-42", sender.nodeIDs[0])
	sender.mu.Unlock()

	cancel()
	<-done
}

func TestEventLoop_RetriesOnRPCFailure(t *testing.T) {
	t.Parallel()
	sender := newFakeEventSender()
	sender.setError(errors.New("panel unavailable"))
	em, ob := newEmitterWithOutboxT(t, 100)
	loop, err := NewEventLoop(sender, em, defaultEventConfig(), testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	loop.Emit(Event{Type: "t", Severity: "info"})

	// Wait for at least 2 failed send attempts — confirms retry is real.
	require.Eventually(t, func() bool {
		return sender.callCount.Load() >= 2
	}, 1*time.Second, 10*time.Millisecond)

	// Event should still be in the outbox because none were acked.
	size, err := ob.Size()
	require.NoError(t, err)
	assert.Equal(t, 1, size)

	cancel()
	<-done
}

func TestEventLoop_UnacceptedEventsRemainInOutbox(t *testing.T) {
	t.Parallel()
	sender := newFakeEventSender()
	sender.acceptAll = false // panel accepts nothing
	em, ob := newEmitterWithOutboxT(t, 100)
	loop, err := NewEventLoop(sender, em, defaultEventConfig(), testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	loop.Emit(Event{Type: "x", Severity: "info"})

	// Wait for at least one attempt.
	require.Eventually(t, func() bool { return sender.callCount.Load() >= 1 },
		1*time.Second, 5*time.Millisecond)

	time.Sleep(40 * time.Millisecond)

	// Because the fake panel ack'd nothing, the event must still be queued.
	size, err := ob.Size()
	require.NoError(t, err)
	assert.Equal(t, 1, size)

	cancel()
	<-done
}

func TestEventLoop_StopsOnContextCancel(t *testing.T) {
	t.Parallel()
	loop, err := NewEventLoop(newFakeEventSender(), newEmitterT(t, 100), defaultEventConfig(), testIdentity(), quietLogger())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	cancel()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("event loop did not exit within 500ms of cancel")
	}
}

func TestEventLoop_EmitDoesNotBlockOnFullOutbox(t *testing.T) {
	t.Parallel()
	// Build an already-full outbox; any further Emit must still return
	// promptly (oldest entries get evicted, no blocking).
	em, ob := newEmitterWithOutboxT(t, 4)
	loop, err := NewEventLoop(newFakeEventSender(), em, defaultEventConfig(), testIdentity(), quietLogger())
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 20 {
			loop.Emit(Event{Type: "spam", Severity: "info", Message: string(rune('a' + i))})
		}
	}()

	// Each Emit is a synchronous bbolt transaction, so the flood is
	// disk-bound, not instantaneous. The deadline only has to catch a
	// true deadlock (a full outbox that fails to evict would block
	// forever); it is generous so a slow CI runner under -race does not
	// trip it.
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Emit blocked; must be non-blocking")
	}

	// Outbox must not exceed its cap even after flood.
	size, err := ob.Size()
	require.NoError(t, err)
	assert.LessOrEqual(t, size, 4)
}

func TestEventLoop_BatchesMultipleEvents(t *testing.T) {
	t.Parallel()
	sender := newFakeEventSender()
	cfg := defaultEventConfig()
	cfg.DrainInterval = time.Hour // effectively disable ticker so batching is driven by the initial drain
	cfg.BatchSize = 10
	loop, err := NewEventLoop(sender, newEmitterT(t, 100), cfg, testIdentity(), quietLogger())
	require.NoError(t, err)

	// Emit before starting Run — events land in the outbox and will be
	// picked up in the single initial drain on startup.
	for i := range 5 {
		loop.Emit(Event{Type: "t", Severity: "info", Message: string(rune('a' + i))})
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()

	require.Eventually(t, func() bool { return sender.totalEvents() >= 5 },
		2*time.Second, 10*time.Millisecond)

	// The initial drain should carry all queued events in a single batch.
	batches := sender.snapshotBatches()
	require.NotEmpty(t, batches)
	assert.Equal(t, 5, len(batches[0]),
		"expected initial batch to carry all 5 queued events, got %d", len(batches[0]))

	cancel()
	<-done
}

// A batch over the panel's message limit fails whole on every retry, so the
// loop splits by size and drops an event no batch can carry.
func TestEventLoop_BoundsBatchBytes(t *testing.T) {
	em, ob := newEmitterWithOutboxT(t, 100)
	big := func(bytes int) Event {
		return Event{Type: "test.big", Severity: "info", Message: strings.Repeat("x", bytes)}
	}
	for range 5 {
		em.Emit(big(1 << 20))
	}
	em.Emit(big(5 << 20))
	em.Emit(Event{Type: "service_down", Severity: "error", Message: "after"})

	sender := newFakeEventSender()
	loop, err := NewEventLoop(sender, em, defaultEventConfig(), Identity{NodeID: "n1"}, quietLogger())
	require.NoError(t, err)
	for range 5 {
		require.NoError(t, loop.drainOnce(context.Background()))
	}

	var types []string
	for _, batch := range sender.snapshotBatches() {
		size := proto.Size(&panelv1.ReportEventsRequest{NodeId: "n1", Events: batch})
		assert.Less(t, size, 4<<20, "over the panel's receive limit")
		for _, evt := range batch {
			types = append(types, evt.EventType)
		}
	}
	assert.Equal(t, []string{"test.big", "test.big", "test.big", "test.big", "test.big", "service_down"}, types)
	left, err := ob.Size()
	require.NoError(t, err)
	assert.Zero(t, left)
}

func TestEventLoopLegacyQueue(t *testing.T) {
	em, ob := newEmitterWithOutboxT(t, 10)
	for _, evt := range []*panelv1.Event{
		{EventType: "legacy", Metadata: map[string]string{"subject": "a\x00b"}},
		{EventType: "deliverable", Message: strings.Repeat("x", (3<<20)+1)},
		{EventType: "after"},
	} {
		raw, err := proto.Marshal(evt)
		require.NoError(t, err)
		_, err = ob.Enqueue(raw)
		require.NoError(t, err)
	}
	sender := newFakeEventSender()
	loop, err := NewEventLoop(sender, em, defaultEventConfig(), testIdentity(), quietLogger())
	require.NoError(t, err)
	for range 3 {
		require.NoError(t, loop.drainOnce(t.Context()))
	}
	var types []string
	for _, batch := range sender.snapshotBatches() {
		require.LessOrEqual(t, proto.Size(&panelv1.ReportEventsRequest{NodeId: testIdentity().NodeID, Events: batch}), 4<<20)
		for _, evt := range batch {
			assert.NotContains(t, evt.Metadata["subject"], "\x00")
			types = append(types, evt.EventType)
		}
	}
	assert.Equal(t, []string{"legacy", "deliverable", "after"}, types)
}
