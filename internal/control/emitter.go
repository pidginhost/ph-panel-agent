package control

import (
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Emitter is the producer side of the agent→panel event pipeline.
// Callers — typically background workers like the ACME renewer — hand
// it Events; it serialises them and enqueues them into a persistent
// outbox for later delivery.
//
// Emitter is usable as soon as its constructor returns; it does not
// require the EventLoop (the consumer side) to be running. Events
// emitted before the loop starts simply accumulate in the outbox and
// are picked up by the loop's initial drain. This decoupling is what
// lets main.go wire the renewer's Emitter very early in startup,
// before the panel gRPC connection is established.
//
// Emitter is safe for concurrent use by any number of goroutines.
type Emitter struct {
	outbox *state.Outbox
	logger *slog.Logger
	now    func() time.Time

	// idMu covers ID allocation through enqueue, so concurrent producers
	// cannot publish IDs in a different order from the durable sequence.
	idMu   sync.Mutex
	lastID int64

	// notify is a buffered (size 1) channel the EventLoop reads from
	// to learn when new events are available. Emit performs a
	// non-blocking send: when the channel already holds a pending
	// signal, additional signals are dropped — one pending notify is
	// enough to make the loop drain.
	notify chan struct{}
}

// EmitResult reports what happened to the persistent outbox for one
// emitted event. Most callers ignore it; loss-sensitive producers use
// Evicted to enqueue a higher-level resync marker.
type EmitResult struct {
	Enqueued bool
	Seq      uint64
	Evicted  int
}

// NewEmitter constructs an Emitter. outbox and logger are required;
// passing either as nil is a programming error.
func NewEmitter(outbox *state.Outbox, logger *slog.Logger) (*Emitter, error) {
	if outbox == nil {
		return nil, errors.New("control: emitter requires a non-nil outbox")
	}
	if logger == nil {
		return nil, errors.New("control: emitter requires a non-nil logger")
	}
	return &Emitter{
		outbox: outbox,
		logger: logger,
		now:    time.Now,
		notify: make(chan struct{}, 1),
	}, nil
}

// Emit queues e for eventual delivery. It is non-blocking: enqueue is
// a fast bbolt write, and any failure (marshal error, disk error) is
// logged but not returned. Emitters are observability producers; they
// should not be forced to handle delivery mechanics.
func (e *Emitter) Emit(evt Event) {
	_ = e.EmitWithResult(evt)
}

// EmitWithResult is Emit plus enqueue status for producers that need
// to react to bounded-outbox eviction.
func (e *Emitter) EmitWithResult(evt Event) EmitResult {
	e.idMu.Lock()
	defer e.idMu.Unlock()
	if evt.OccurredAt.IsZero() {
		evt.OccurredAt = e.now()
	}
	wire := &panelv1.Event{
		// The id is stored with the event, so retries present the same
		// one. It does not come from the outbox sequence, which a state
		// restore or a re-enrolled node starts over; the panel would take
		// a reused id for a retry and drop the new event.
		EventId:      e.newEventID(),
		EventType:    evt.Type,
		Severity:     evt.Severity,
		ResourceType: evt.ResourceType,
		ResourceId:   evt.ResourceID,
		Message:      evt.Message,
		Metadata:     evt.Metadata,
		OccurredAt:   timestamppb.New(evt.OccurredAt),
	}
	data, err := proto.Marshal(wire)
	if err != nil {
		e.logger.Warn("event marshal failed; event dropped",
			"error", err, "type", evt.Type)
		return EmitResult{}
	}
	enqueue := e.outbox.EnqueueWithResult
	if TelemetryEventType(evt.Type) {
		enqueue = e.outbox.EnqueueTelemetryWithResult
	}
	result, err := enqueue(data)
	if err != nil {
		e.logger.Warn("event enqueue failed; event dropped",
			"error", err, "type", evt.Type)
		return EmitResult{}
	}
	select {
	case e.notify <- struct{}{}:
	default:
	}
	return EmitResult{Enqueued: true, Seq: result.Seq, Evicted: result.Evicted}
}

// newEventID returns 16 hex digits of the emit time in nanoseconds, kept
// strictly increasing within the process, then 26 random base32 digits.
// The panel breaks equal occurred_at ties by event_id, so ids sort in emit
// order, and after the sequence ids older agents queued (16 hex digits
// counting from zero). The random part keeps ids unique across agents and
// across a clock stepped backwards.
func (e *Emitter) newEventID() string {
	ts := e.now().UnixNano()
	if ts <= e.lastID {
		ts = e.lastID + 1
	}
	e.lastID = ts
	return fmt.Sprintf("%016x", ts) + strings.ToLower(rand.Text())
}

// TelemetryEventType reports whether events of eventType are periodic
// samples: the panel keeps no event row for them, or files them as node
// metrics, and a newer sample supersedes an older one. They get their own
// outbox bound (see state.Outbox).
func TelemetryEventType(eventType string) bool {
	switch eventType {
	case "tenant_usage", "mailbox_usage", "mail_queue_metrics", "mail_queue_message", "rspamd_metrics":
		return true
	}
	return false
}

// outboxRef exposes the underlying outbox for the EventLoop's drain
// loop. Unexported so the package-external surface stays Emit-only.
func (e *Emitter) outboxRef() *state.Outbox { return e.outbox }

// notifyRef exposes the notify channel for the EventLoop. Same
// unexported rationale as outboxRef.
func (e *Emitter) notifyRef() <-chan struct{} { return e.notify }
