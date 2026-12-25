package control

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	panelv1 "github.com/pidginhost/ph-panel-agent/gen/proto/panel/v1"
)

// Event is the agent-facing shape of a runtime event. The drain loop
// converts it to the wire-format panelv1.Event before shipping.
//
// Emitters construct Events from observable conditions (cert expiry,
// service state change, drift correction, …) and hand them to
// EventLoop.Emit; they do not need to know anything about outbox
// sequencing, retries, or batching.
type Event struct {
	// Type is a machine-readable category. See control.proto for the
	// well-known vocabulary; new values are allowed and the panel
	// treats unknowns as informational.
	Type string

	// Severity: "info", "warn", or "error".
	Severity string

	// Optional resource this event is about. Empty for agent-wide events.
	ResourceType string
	ResourceID   string

	// Human-readable summary.
	Message string

	// Structured key-value context.
	Metadata map[string]string

	// Wall-clock time the condition was observed. If zero, Emit fills
	// it in from the loop's clock.
	OccurredAt time.Time
}

// EventSender is the subset of panelv1.ControlServiceClient consumed
// by the drain loop. Narrow on purpose — tests substitute a fake
// without spinning up gRPC.
type EventSender interface {
	ReportEvents(ctx context.Context, req *panelv1.ReportEventsRequest, opts ...grpc.CallOption) (*panelv1.ReportEventsResponse, error)
}

// EventLoopConfig controls drain cadence, batch size, RPC timeout,
// and retry backoff. All fields are required — a zero value is always
// a misconfiguration and is rejected by NewEventLoop.
type EventLoopConfig struct {
	// DrainInterval is the maximum idle time between drain attempts.
	// When events are emitted, the loop also drains on-demand via a
	// non-blocking notify channel, so effective latency is the smaller
	// of this interval and the emit→drain handoff.
	DrainInterval time.Duration

	// BatchSize is the maximum number of events sent in a single
	// ReportEvents call. Larger batches reduce RPC count at the cost
	// of per-call latency when ack'ing; 32–128 is typical.
	BatchSize int

	// Timeout is the per-RPC deadline. Long-running panels should not
	// block the drain loop; a call that exceeds Timeout is aborted
	// and the events stay queued for the next attempt.
	Timeout time.Duration

	// MaxBackoff caps the exponential backoff after ReportEvents
	// failures. The loop doubles the current backoff on each failure
	// starting at 1s.
	MaxBackoff time.Duration
}

// EventLoop drains queued events to the panel. It is the consumer
// side of the event pipeline: the Emitter is the producer side; they
// communicate through the same outbox and notify channel.
type EventLoop struct {
	sender   EventSender
	emitter  *Emitter
	config   EventLoopConfig
	identity Identity
	logger   *slog.Logger
}

// NewEventLoop constructs an EventLoop. The emitter must already be
// constructed — typically very early in startup, before any gRPC
// plumbing exists — so that other subsystems can emit events into it
// while the panel connection is still being set up. The loop picks up
// anything already queued on its first drain pass.
func NewEventLoop(sender EventSender, emitter *Emitter, cfg EventLoopConfig, ident Identity, logger *slog.Logger) (*EventLoop, error) {
	if sender == nil {
		return nil, errors.New("control: event sender is required")
	}
	if emitter == nil {
		return nil, errors.New("control: event emitter is required")
	}
	if logger == nil {
		return nil, errors.New("control: logger is required")
	}
	if cfg.DrainInterval <= 0 {
		return nil, fmt.Errorf("control: drain_interval must be positive, got %s", cfg.DrainInterval)
	}
	if cfg.BatchSize <= 0 {
		return nil, fmt.Errorf("control: batch_size must be positive, got %d", cfg.BatchSize)
	}
	if cfg.Timeout <= 0 {
		return nil, fmt.Errorf("control: timeout must be positive, got %s", cfg.Timeout)
	}
	if cfg.MaxBackoff <= 0 {
		return nil, fmt.Errorf("control: max_backoff must be positive, got %s", cfg.MaxBackoff)
	}
	if ident.NodeID == "" {
		return nil, errors.New("control: identity.NodeID is required")
	}
	return &EventLoop{
		sender:   sender,
		emitter:  emitter,
		config:   cfg,
		identity: ident,
		logger:   logger,
	}, nil
}

// Emit is a pass-through to the underlying Emitter. Provided so
// callers that already hold an *EventLoop do not need a separate
// *Emitter reference.
func (l *EventLoop) Emit(e Event) { l.emitter.Emit(e) }

// Run drains the outbox to the panel until ctx is canceled. It logs
// and continues on every error class (RPC failure, marshal error,
// cache glitch) so the single call site in main.go can fire-and-forget
// it in a goroutine.
//
// The first action on entry is a drain attempt, so events queued by
// the previous process (or by emitters that ran before Run was
// called) are shipped promptly without waiting for a ticker tick.
func (l *EventLoop) Run(ctx context.Context) {
	// Initial backoff is a tenth of MaxBackoff (bounded to 100ms so
	// we never sleep too long on the first failure). Each failure
	// doubles it, capped at MaxBackoff. Each success resets it.
	initialBackoff := l.config.MaxBackoff / 10
	if initialBackoff <= 0 {
		initialBackoff = 10 * time.Millisecond
	}
	if initialBackoff > 100*time.Millisecond {
		initialBackoff = 100 * time.Millisecond
	}
	backoff := initialBackoff

	if err := l.drainOnce(ctx); err != nil {
		l.logger.Warn("initial event drain failed", "error", err)
	}

	ticker := time.NewTicker(l.config.DrainInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-l.emitter.notifyRef():
		}

		if err := l.drainOnce(ctx); err != nil {
			l.logger.Warn("event drain attempt failed",
				"error", err, "backoff", backoff)
			if !sleepWithCancel(ctx, backoff) {
				return
			}
			backoff *= 2
			if backoff > l.config.MaxBackoff {
				backoff = l.config.MaxBackoff
			}
			continue
		}
		backoff = initialBackoff
	}
}

// Include the envelope and any legacy event IDs in the panel's receive limit.
const maxBatchBytes = 4 << 20

// Events queued before an upgrade can still carry NUL in a draft header.
// The panel cannot persist those strings. Keep the event and its stable ID.
func cleanEventText(evt *panelv1.Event) {
	clean := func(s string) string { return strings.ReplaceAll(s, "\x00", "") }
	evt.EventType = clean(evt.EventType)
	evt.Severity = clean(evt.Severity)
	evt.ResourceType = clean(evt.ResourceType)
	evt.ResourceId = clean(evt.ResourceId)
	evt.Message = clean(evt.Message)
	for k, v := range evt.Metadata {
		if strings.ContainsRune(k, 0) {
			delete(evt.Metadata, k)
			continue
		}
		evt.Metadata[k] = clean(v)
	}
}

// drainOnce reads one batch, sends it, and acks the accepted events.
// Returns an error only for transient conditions worth retrying with
// backoff (RPC failure). Malformed and oversized outbox entries are cleaned up
// inline without surfacing an error.
func (l *EventLoop) drainOnce(ctx context.Context) error {
	entries, err := l.emitter.outboxRef().Drain(l.config.BatchSize)
	if err != nil {
		return fmt.Errorf("drain outbox: %w", err)
	}
	if len(entries) == 0 {
		return nil
	}

	req := &panelv1.ReportEventsRequest{NodeId: l.identity.NodeID}
	idToSeq := make(map[string]uint64, len(entries))

	var undeliverable []uint64
	size := proto.Size(req)
	for _, e := range entries {
		if len(e.Data) > maxBatchBytes {
			l.logger.Warn("oversized event in outbox, will be ack'd away",
				"seq", e.Seq, "bytes", len(e.Data))
			undeliverable = append(undeliverable, e.Seq)
			continue
		}
		var evt panelv1.Event
		if err := proto.Unmarshal(e.Data, &evt); err != nil {
			l.logger.Warn("malformed event in outbox, will be ack'd away",
				"seq", e.Seq, "error", err)
			undeliverable = append(undeliverable, e.Seq)
			continue
		}
		// Events queued by an older agent carry no id; derive it from the
		// outbox sequence as that agent did.
		if evt.EventId == "" || strings.ContainsRune(evt.EventId, 0) {
			evt.EventId = fmt.Sprintf("%016x", e.Seq)
		}
		cleanEventText(&evt)
		added := proto.Size(&panelv1.ReportEventsRequest{Events: []*panelv1.Event{&evt}})
		if size+added > maxBatchBytes {
			if len(req.Events) > 0 {
				break
			}
			l.logger.Warn("event exceeds panel receive limit", "seq", e.Seq)
			undeliverable = append(undeliverable, e.Seq)
			continue
		}
		size += added
		idToSeq[evt.EventId] = e.Seq
		req.Events = append(req.Events, &evt)
	}
	// Clean up undeliverable entries even on an otherwise empty batch.
	if len(undeliverable) > 0 {
		if err := l.emitter.outboxRef().Ack(undeliverable); err != nil {
			return fmt.Errorf("discard undeliverable events: %w", err)
		}
	}
	if len(req.Events) == 0 {
		return nil
	}

	sendCtx, cancel := context.WithTimeout(ctx, l.config.Timeout)
	defer cancel()
	resp, err := l.sender.ReportEvents(sendCtx, req)
	if err != nil {
		return fmt.Errorf("report events: %w", err)
	}

	if len(resp.AcceptedEventIds) == 0 {
		return nil
	}
	acceptedSeqs := make([]uint64, 0, len(resp.AcceptedEventIds))
	for _, id := range resp.AcceptedEventIds {
		if seq, ok := idToSeq[id]; ok {
			acceptedSeqs = append(acceptedSeqs, seq)
		}
	}
	if err := l.emitter.outboxRef().Ack(acceptedSeqs); err != nil {
		l.logger.Warn("ack outbox entries failed; events will be re-sent",
			"error", err)
	}
	return nil
}

// sleepWithCancel sleeps for d or until ctx is canceled, whichever
// comes first. Returns false if ctx was canceled.
func sleepWithCancel(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
