package control

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
)

func drainIDs(t *testing.T, em *Emitter, accept bool) []string {
	t.Helper()
	sender := newFakeEventSender()
	sender.acceptAll = accept
	loop, err := NewEventLoop(sender, em, defaultEventConfig(), testIdentity(), quietLogger())
	require.NoError(t, err)
	require.NoError(t, loop.drainOnce(context.Background()))
	var ids []string
	for _, batch := range sender.snapshotBatches() {
		for _, evt := range batch {
			ids = append(ids, evt.EventId)
		}
	}
	return ids
}

// A restored state file or a re-enrolled node starts the outbox sequence
// over. The panel drops an event whose (node, event_id) it has seen, so ids
// must not come from that sequence.
func TestEventIDsDoNotRepeatAfterTheOutboxRewinds(t *testing.T) {
	before := newEmitterT(t, 10)
	before.Emit(Event{Type: "cert_renewed", Severity: "info"})
	after := newEmitterT(t, 10)
	after.Emit(Event{Type: "cert_renewal_failed", Severity: "error"})

	first, second := drainIDs(t, before, true), drainIDs(t, after, true)
	require.Len(t, first, 1)
	require.Len(t, second, 1)
	assert.NotEqual(t, first[0], second[0])
}

// The panel breaks equal occurred_at ties by event_id, so ids sort in emit
// order, after the sequence ids older agents queued, even when the clock
// does not advance between events.
func TestEventIDsSortInEmitOrder(t *testing.T) {
	em := newEmitterT(t, 10)
	frozen := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	em.now = func() time.Time { return frozen }
	for range 3 {
		em.Emit(Event{Type: "service_down", Severity: "warn", ResourceID: "nginx"})
	}
	ids := drainIDs(t, em, true)
	require.Len(t, ids, 3)
	assert.Less(t, fmt.Sprintf("%016x", uint64(1)<<40), ids[0])
	assert.Less(t, ids[0], ids[1])
	assert.Less(t, ids[1], ids[2])
}

func TestEventIDsSortInConcurrentEnqueueOrder(t *testing.T) {
	const count = 64
	em, ob := newEmitterWithOutboxT(t, count)
	frozen := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	em.now = func() time.Time { return frozen }
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			<-start
			message := "small"
			if i%2 == 0 {
				message = strings.Repeat("x", 1<<20)
			}
			assert.True(t, em.EmitWithResult(Event{Type: "service_down", Message: message}).Enqueued)
		})
	}
	close(start)
	wg.Wait()
	entries, err := ob.Drain(count)
	require.NoError(t, err)
	require.Len(t, entries, count)
	var ids []string
	for _, entry := range entries {
		var event panelv1.Event
		require.NoError(t, proto.Unmarshal(entry.Data, &event))
		ids = append(ids, event.EventId)
	}
	assert.True(t, slices.IsSorted(ids), "event IDs must follow durable enqueue order")
}

// Retries of an unacknowledged batch must present the same ids.
func TestEventIDsAreStableAcrossRetries(t *testing.T) {
	em := newEmitterT(t, 10)
	em.Emit(Event{Type: "cert_renewed", Severity: "info"})
	first := drainIDs(t, em, false)
	again := drainIDs(t, em, false)
	require.Len(t, first, 1)
	assert.Equal(t, first, again)
}

// Entries an older agent queued carry no id; they keep the id that agent
// would have sent.
func TestDrainDerivesIDsForLegacyEntries(t *testing.T) {
	em, ob := newEmitterWithOutboxT(t, 10)
	data, err := proto.Marshal(&panelv1.Event{EventType: "cert_renewed", Severity: "info"})
	require.NoError(t, err)
	seq, err := ob.Enqueue(data)
	require.NoError(t, err)
	assert.Equal(t, []string{fmt.Sprintf("%016x", seq)}, drainIDs(t, em, true))
}

// Usage telemetry fills only its own bound, so a short panel outage keeps
// the alerts that were queued before the samples.
func TestEmitterKeepsAlertsBehindTelemetry(t *testing.T) {
	em := newEmitterT(t, 5)
	em.Emit(Event{Type: "cert_renewal_failed", Severity: "error"})
	for range 50 {
		em.Emit(Event{Type: "tenant_usage", Severity: "info", ResourceID: "t1"})
	}
	sender := newFakeEventSender()
	loop, err := NewEventLoop(sender, em, EventLoopConfig{DrainInterval: time.Second, BatchSize: 100, Timeout: time.Second, MaxBackoff: time.Second}, testIdentity(), quietLogger())
	require.NoError(t, err)
	require.NoError(t, loop.drainOnce(context.Background()))
	var types []string
	for _, batch := range sender.snapshotBatches() {
		for _, evt := range batch {
			types = append(types, evt.EventType)
		}
	}
	assert.Equal(t, []string{"cert_renewal_failed", "tenant_usage", "tenant_usage", "tenant_usage", "tenant_usage", "tenant_usage"}, types)
}
