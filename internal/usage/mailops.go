package usage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// MailOpsReporter emits host-level mail operations snapshots:
// Postfix queue depth from `postqueue -j` and rspamd action counters
// from `rspamc stat --json`. The panel stores these as node_events,
// giving operators queue/rspamd visibility without a new RPC surface.
type MailOpsReporter struct {
	exec    platform.Executor
	emitter Emitter

	// Interval bounds tick cadence. Zero defaults to 5 minutes:
	// frequent enough to make a growing deferred queue visible,
	// light enough for cheap host-level commands.
	Interval time.Duration

	// QueueMessageLimit caps per-message detail events emitted per
	// tick. Zero defaults to 50; negative disables detail events.
	QueueMessageLimit int

	mu sync.Mutex
}

func NewMailOpsReporter(exec platform.Executor, emitter Emitter) (*MailOpsReporter, error) {
	if exec == nil {
		return nil, errors.New("usage: nil executor")
	}
	return &MailOpsReporter{
		exec:     exec,
		emitter:  emitter,
		Interval: 5 * time.Minute,
	}, nil
}

func (r *MailOpsReporter) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 5 * time.Minute
	}
	if err := r.CollectAndEmit(ctx); err != nil {
		slog.Warn("mail ops reporter: initial pass failed", "error", err)
	}
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.CollectAndEmit(ctx); err != nil {
				slog.Warn("mail ops reporter: tick failed", "error", err)
			}
		}
	}
}

func (r *MailOpsReporter) CollectAndEmit(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	var errs []error
	queue, err := r.collectQueue(ctx)
	if err != nil {
		errs = append(errs, err)
	} else {
		r.emitQueue(queue)
	}

	rspamd, err := r.collectRspamd(ctx)
	if err != nil {
		errs = append(errs, err)
	} else {
		r.emitRspamd(rspamd)
	}

	return errors.Join(errs...)
}

type mailQueueSnapshot struct {
	total    int
	counts   map[string]int
	messages []mailQueueMessage
}

type mailQueueMessage struct {
	queueName        string
	queueID          string
	sender           string
	recipients       []string
	arrivalTimestamp int64
	messageSizeBytes int64
}

func (r *MailOpsReporter) collectQueue(ctx context.Context) (mailQueueSnapshot, error) {
	res, err := r.exec.Run(ctx, "postqueue", "-j")
	if err != nil {
		return mailQueueSnapshot{}, fmt.Errorf("postqueue -j: %w", err)
	}
	if res.ExitCode != 0 {
		return mailQueueSnapshot{}, fmt.Errorf("postqueue -j: exit %d: %s", res.ExitCode, res.Stderr)
	}
	return parsePostqueueJSON(res.Stdout)
}

func parsePostqueueJSON(stdout string) (mailQueueSnapshot, error) {
	out := mailQueueSnapshot{counts: make(map[string]int)}
	for line := range strings.Lines(stdout) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row struct {
			QueueName   string            `json:"queue_name"`
			QueueID     string            `json:"queue_id"`
			Sender      string            `json:"sender"`
			Recipients  []json.RawMessage `json:"recipients"`
			ArrivalTime int64             `json:"arrival_time"`
			MessageSize int64             `json:"message_size"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return mailQueueSnapshot{}, fmt.Errorf("parse postqueue row: %w", err)
		}
		name := sanitizeMetricKey(row.QueueName)
		if name == "" {
			name = "unknown"
		}
		out.total++
		out.counts[name]++
		out.messages = append(out.messages, mailQueueMessage{
			queueName:        name,
			queueID:          strings.TrimSpace(row.QueueID),
			sender:           strings.TrimSpace(row.Sender),
			recipients:       parsePostqueueRecipients(row.Recipients),
			arrivalTimestamp: row.ArrivalTime,
			messageSizeBytes: row.MessageSize,
		})
	}
	return out, nil
}

func parsePostqueueRecipients(raw []json.RawMessage) []string {
	recipients := make([]string, 0, len(raw))
	for _, item := range raw {
		var obj struct {
			Address string `json:"address"`
		}
		if err := json.Unmarshal(item, &obj); err == nil && strings.TrimSpace(obj.Address) != "" {
			recipients = append(recipients, strings.TrimSpace(obj.Address))
			continue
		}
		var addr string
		if err := json.Unmarshal(item, &addr); err == nil && strings.TrimSpace(addr) != "" {
			recipients = append(recipients, strings.TrimSpace(addr))
		}
	}
	return recipients
}

type rspamdSnapshot struct {
	scanned int
	learned int
	actions map[string]int
}

func (r *MailOpsReporter) collectRspamd(ctx context.Context) (rspamdSnapshot, error) {
	res, err := r.exec.Run(ctx, "rspamc", "stat", "--json")
	if err != nil {
		return rspamdSnapshot{}, fmt.Errorf("rspamc stat --json: %w", err)
	}
	if res.ExitCode != 0 {
		return rspamdSnapshot{}, fmt.Errorf("rspamc stat --json: exit %d: %s", res.ExitCode, res.Stderr)
	}
	return parseRspamdStatJSON(res.Stdout)
}

func parseRspamdStatJSON(stdout string) (rspamdSnapshot, error) {
	dec := json.NewDecoder(strings.NewReader(stdout))
	dec.UseNumber()
	var raw map[string]interface{}
	if err := dec.Decode(&raw); err != nil {
		return rspamdSnapshot{}, fmt.Errorf("parse rspamd stats: %w", err)
	}
	out := rspamdSnapshot{
		scanned: firstJSONInt(raw, "scanned", "messages_scanned"),
		learned: firstJSONInt(raw, "learned", "messages_learned"),
		actions: make(map[string]int),
	}
	if actions, ok := raw["actions"].(map[string]interface{}); ok {
		for name, value := range actions {
			key := sanitizeMetricKey(name)
			if key == "" {
				continue
			}
			out.actions[key] = jsonInt(value)
		}
	}
	return out, nil
}

func firstJSONInt(raw map[string]interface{}, keys ...string) int {
	for _, key := range keys {
		if value, ok := raw[key]; ok {
			return jsonInt(value)
		}
	}
	return 0
}

func jsonInt(value interface{}) int {
	switch v := value.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
		if f, err := strconv.ParseFloat(v.String(), 64); err == nil {
			return int(f)
		}
	case float64:
		return int(v)
	case int:
		return v
	}
	return 0
}

func sanitizeMetricKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.ReplaceAll(s, " ", "_")
	var b strings.Builder
	lastUnderscore := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
			lastUnderscore = false
		case r >= '0' && r <= '9':
			b.WriteRune(r)
			lastUnderscore = false
		case r == '_':
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	return strings.Trim(b.String(), "_")
}

func (r *MailOpsReporter) emitQueue(snapshot mailQueueSnapshot) {
	if r.emitter == nil {
		return
	}
	meta := map[string]string{
		"queue_total": strconv.Itoa(snapshot.total),
		"sample_id":   uuid.NewString(),
	}
	knownQueues := []string{"active", "deferred", "hold", "incoming", "maildrop", "corrupt"}
	seen := make(map[string]struct{}, len(knownQueues))
	for _, name := range knownQueues {
		seen[name] = struct{}{}
		meta["queue_"+name] = strconv.Itoa(snapshot.counts[name])
	}
	for name, count := range snapshot.counts {
		if _, ok := seen[name]; ok {
			continue
		}
		meta["queue_"+name] = strconv.Itoa(count)
	}
	r.emitter.Emit(control.Event{
		Type:         "mail_queue_metrics",
		Severity:     "info",
		ResourceType: "mail",
		ResourceID:   "postfix",
		Message:      fmt.Sprintf("mail queue: %d messages", snapshot.total),
		Metadata:     meta,
	})
	r.emitQueueMessages(snapshot.messages)
}

func (r *MailOpsReporter) emitQueueMessages(messages []mailQueueMessage) {
	if r.emitter == nil || len(messages) == 0 {
		return
	}
	limit := r.QueueMessageLimit
	if limit == 0 {
		limit = 50
	}
	if limit < 0 {
		return
	}
	for i, msg := range messages {
		if i >= limit {
			return
		}
		id := msg.queueID
		if id == "" {
			id = "unknown"
		}
		meta := map[string]string{
			"queue_id":   id,
			"queue_name": msg.queueName,
			"sender":     msg.sender,
			"recipients": recipientSample(msg.recipients),
			"sample_id":  uuid.NewString(),
		}
		if msg.arrivalTimestamp > 0 {
			meta["arrival_time"] = strconv.FormatInt(msg.arrivalTimestamp, 10)
		}
		if msg.messageSizeBytes > 0 {
			meta["message_size_bytes"] = strconv.FormatInt(msg.messageSizeBytes, 10)
		}
		r.emitter.Emit(control.Event{
			Type:         "mail_queue_message",
			Severity:     "info",
			ResourceType: "mail",
			ResourceID:   id,
			Message:      fmt.Sprintf("mail queue %s: %s from %s", msg.queueName, id, msg.sender),
			Metadata:     meta,
		})
	}
}

// recipientSample lists the first recipients and counts the rest: a local
// submission has no recipient limit, and events must stay small.
func recipientSample(recipients []string) string {
	const shown = 20
	if len(recipients) <= shown {
		return strings.Join(recipients, ",")
	}
	return fmt.Sprintf("%s,+%d more", strings.Join(recipients[:shown], ","), len(recipients)-shown)
}

func (r *MailOpsReporter) emitRspamd(snapshot rspamdSnapshot) {
	if r.emitter == nil {
		return
	}
	meta := map[string]string{
		"scanned":   strconv.Itoa(snapshot.scanned),
		"learned":   strconv.Itoa(snapshot.learned),
		"sample_id": uuid.NewString(),
	}
	for name, count := range snapshot.actions {
		meta["action_"+name] = strconv.Itoa(count)
	}
	r.emitter.Emit(control.Event{
		Type:         "rspamd_metrics",
		Severity:     "info",
		ResourceType: "mail",
		ResourceID:   "rspamd",
		Message:      fmt.Sprintf("rspamd: %d scanned messages", snapshot.scanned),
		Metadata:     meta,
	})
}
