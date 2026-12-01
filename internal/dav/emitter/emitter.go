// Package emitter bridges the DAV backend's per-resource event hook
// to the agent's control.Emitter so PUT/DELETE on a DAV resource
// produces a `webmail.<kind>.changed` / `.deleted` event in the
// panel's existing ReportEvents outbox.
package emitter

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
)

// ControlEmitter is the narrow surface this package consumes;
// production wires *control.Emitter.
type ControlEmitter interface {
	Emit(control.Event)
}

type resultEmitter interface {
	EmitWithResult(control.Event) control.EmitResult
}

// Adapter implements backend.EventSink by translating each DAV
// backend event into a panel-flavoured control.Event.
type Adapter struct {
	emitter ControlEmitter
}

// New constructs an Adapter. A nil emitter renders the adapter a
// no-op so callers can pass an Adapter unconditionally without a
// nil-check at every emit site.
func New(emitter ControlEmitter) *Adapter {
	return &Adapter{emitter: emitter}
}

// EmitDAVEvent satisfies backend.EventSink. Translates backend.Event
// into a `webmail.<event.Type>` control.Event with stable metadata
// shape the panel index consumer relies on. Empty event types or
// missing tenant context fall through with no emit so we never
// surface garbage to the panel.
func (a *Adapter) EmitDAVEvent(ctx context.Context, ev backend.Event) {
	if a == nil || a.emitter == nil {
		return
	}
	eventType := strings.TrimSpace(ev.Type)
	tenantID := strings.TrimSpace(ev.TenantID)
	resourceID := strings.ToLower(strings.TrimSpace(ev.Username))
	if eventType == "" || tenantID == "" || resourceID == "" {
		return
	}
	kind := kindFromType(eventType)
	occurredAt := time.Now().UTC()
	meta := make(map[string]string, len(ev.Metadata)+8)
	for k, v := range ev.Metadata {
		if strings.TrimSpace(k) == "" {
			continue
		}
		meta[k] = v
	}
	if ev.Collection != "" {
		key := collectionMetadataKey(kind)
		if _, ok := meta[key]; !ok {
			meta[key] = ev.Collection
		}
	}
	if ev.Resource != "" {
		if _, ok := meta["resource_name"]; !ok {
			meta["resource_name"] = ev.Resource
		}
	}
	if ev.Path != "" {
		if _, ok := meta["path"]; !ok {
			meta["path"] = ev.Path
		}
	}
	meta["tenant_id"] = tenantID
	meta["kind"] = kind
	meta["seq"] = strconv.FormatUint(ev.Seq, 10)
	meta["occurred_at"] = occurredAt.Format(time.RFC3339Nano)

	result := a.emit(control.Event{
		Type:         "webmail." + eventType,
		Severity:     "info",
		ResourceType: "email_account",
		ResourceID:   resourceID,
		Metadata:     meta,
		OccurredAt:   occurredAt,
	})
	if result.Enqueued && result.Evicted > 0 {
		a.emit(resyncEvent(resourceID, tenantID, kind, ev.Seq, occurredAt))
	}
}

// RecipientPayload carries the fields the panel index consumer needs
// to apply a `webmail.recipient.changed` row. Emitters fill it in once
// per unique (mailbox, email_lower) and hand it to EmitRecipient,
// which translates it into the same control.Event shape every other
// webmail.* event takes.
type RecipientPayload struct {
	// TenantID identifies the agent-side tenant that owns the mailbox.
	// The panel pins events to a (node_id, tenant_id, mailbox) triple
	// when applying the index UPSERT.
	TenantID string
	// EmailLower is the canonical (lowercased, trimmed) address of the
	// recipient.
	EmailLower string
	// DisplayName is the cumulative best-known display name. Optional;
	// the panel uses the previous row's value when absent.
	DisplayName string
	// HitCount is the cumulative send count for (mailbox, email_lower).
	// Must be >= 1; zero-hit recipients are not emitted.
	HitCount uint64
	// LastSeenAt is the wall-clock time of the most recent submission
	// that referenced EmailLower. RFC 3339 nanoseconds on the wire.
	LastSeenAt time.Time
	// Seq is the per-mailbox recipient sequence advanced by the writer
	// before the emit. The panel uses it to skip out-of-order replays.
	// Must be >= 1; zero-seq recipient events are not panel-applicable.
	Seq uint64
}

// EmitRecipient translates a RecipientPayload into a
// `webmail.recipient.changed` control.Event. Required fields:
// mailbox, TenantID, EmailLower, HitCount >= 1, non-zero LastSeenAt,
// and Seq >= 1.
// Missing required fields are dropped silently because the recipient learner
// is best-effort and the upstream caller has no error channel to
// surface a misconfigured event back through. A nil adapter or nil
// emitter is a no-op so callers can wire the adapter unconditionally.
func (a *Adapter) EmitRecipient(_ context.Context, mailbox string, payload RecipientPayload) {
	if a == nil || a.emitter == nil {
		return
	}
	resourceID := strings.ToLower(strings.TrimSpace(mailbox))
	tenantID := strings.TrimSpace(payload.TenantID)
	emailLower := strings.ToLower(strings.TrimSpace(payload.EmailLower))
	if resourceID == "" || tenantID == "" || emailLower == "" {
		return
	}
	if payload.HitCount == 0 || payload.LastSeenAt.IsZero() || payload.Seq == 0 {
		return
	}
	occurredAt := time.Now().UTC()
	meta := map[string]string{
		"tenant_id":    tenantID,
		"kind":         "recipient",
		"email_lower":  emailLower,
		"hit_count":    strconv.FormatUint(payload.HitCount, 10),
		"last_seen_at": payload.LastSeenAt.UTC().Format(time.RFC3339Nano),
		"seq":          strconv.FormatUint(payload.Seq, 10),
		"occurred_at":  occurredAt.Format(time.RFC3339Nano),
	}
	if name := strings.TrimSpace(payload.DisplayName); name != "" {
		meta["display_name"] = name
	}
	result := a.emit(control.Event{
		Type:         "webmail.recipient.changed",
		Severity:     "info",
		ResourceType: "email_account",
		ResourceID:   resourceID,
		Metadata:     meta,
		OccurredAt:   occurredAt,
	})
	if result.Enqueued && result.Evicted > 0 {
		a.emit(resyncEvent(resourceID, tenantID, "recipient", payload.Seq, occurredAt))
	}
}

// DraftPayload carries the fields the panel's webmail_draft_index
// consumer needs to apply a webmail.draft.changed / .deleted row.
// Emitters fill it in per Save/Delete and hand it to EmitDraftChanged
// or EmitDraftDeleted; both translate it into the same control.Event
// shape every other webmail.* event takes.
type DraftPayload struct {
	// TenantID identifies the agent-side tenant that owns the mailbox.
	// The panel pins events to a (node_id, tenant_id, mailbox, draft_id)
	// quadruple when applying the index UPSERT.
	TenantID string
	// DraftID is the panel-minted UUID stamped onto the draft message.
	// Required.
	DraftID string
	// Revision is the "<uidvalidity>:<uid>" of the IMAP message
	// holding the current draft. Required.
	Revision string
	// Subject is the first 200 UTF-8 bytes of the draft's Subject header.
	// May be empty (the panel surfaces "(no subject)" in that case).
	Subject string
	// ToPreview and CcPreview are first-200-byte copies of the To and
	// Cc header values for the composer recents list. Both optional.
	ToPreview string
	CcPreview string
	// AttachmentCount is the number of attachments the draft body
	// references via X-PHPanel-Attachment-SHA256.
	AttachmentCount int
	// AttachmentHashes is the canonical ordered list of SHA-256 hex
	// digests for those attachments. Sent verbatim to the panel as a
	// JSON array string so the consumer applies the row without
	// extra splitting.
	AttachmentHashes []string
	// UpdatedAt is the wall-clock time the wrapper recorded the
	// revision (RFC 3339 on the wire).
	UpdatedAt time.Time
}

// EmitDraftChanged translates a DraftPayload into a
// webmail.draft.changed control.Event. Required fields: mailbox,
// TenantID, DraftID, Revision, non-zero UpdatedAt. Missing required
// fields are dropped silently; the panel will resync from the next
// snapshot pass if a drop matters.
func (a *Adapter) EmitDraftChanged(_ context.Context, mailbox string, payload DraftPayload) {
	a.emitDraftEvent(mailbox, payload, "webmail.draft.changed", "info")
}

// EmitDraftDeleted translates a DraftPayload into a
// webmail.draft.deleted control.Event. Required fields: mailbox,
// TenantID, DraftID. Revision is optional on a delete (the panel
// removes the row by draft_id) but is propagated when present so the
// consumer can de-dup against an in-flight changed event.
func (a *Adapter) EmitDraftDeleted(_ context.Context, mailbox string, payload DraftPayload) {
	a.emitDraftEvent(mailbox, payload, "webmail.draft.deleted", "info")
}

func (a *Adapter) emitDraftEvent(mailbox string, payload DraftPayload, eventType, severity string) {
	if a == nil || a.emitter == nil {
		return
	}
	resourceID := strings.ToLower(strings.TrimSpace(mailbox))
	tenantID := strings.TrimSpace(payload.TenantID)
	draftID := strings.TrimSpace(payload.DraftID)
	if resourceID == "" || tenantID == "" || draftID == "" {
		return
	}
	revision := strings.TrimSpace(payload.Revision)
	if eventType == "webmail.draft.changed" && (revision == "" || payload.UpdatedAt.IsZero()) {
		return
	}
	if payload.AttachmentCount < 0 {
		return
	}
	occurredAt := time.Now().UTC()
	meta := map[string]string{
		"tenant_id":        tenantID,
		"kind":             "draft",
		"draft_id":         draftID,
		"attachment_count": strconv.Itoa(payload.AttachmentCount),
		"occurred_at":      occurredAt.Format(time.RFC3339Nano),
	}
	if revision != "" {
		meta["revision"] = revision
	}
	if s := strings.TrimSpace(payload.Subject); s != "" {
		meta["subject"] = s
	}
	if p := strings.TrimSpace(payload.ToPreview); p != "" {
		meta["to_preview"] = p
	}
	if p := strings.TrimSpace(payload.CcPreview); p != "" {
		meta["cc_preview"] = p
	}
	if !payload.UpdatedAt.IsZero() {
		meta["updated_at"] = payload.UpdatedAt.UTC().Format(time.RFC3339)
	}
	// attachment_hashes_json is always emitted (even for the empty
	// list) so the panel consumer can use one decode path.
	hashes := payload.AttachmentHashes
	if hashes == nil {
		hashes = []string{}
	}
	if body, err := json.Marshal(hashes); err == nil {
		meta["attachment_hashes_json"] = string(body)
	}
	result := a.emit(control.Event{
		Type:         eventType,
		Severity:     severity,
		ResourceType: "email_account",
		ResourceID:   resourceID,
		Metadata:     meta,
		OccurredAt:   occurredAt,
	})
	if result.Enqueued && result.Evicted > 0 {
		a.emit(resyncEvent(resourceID, tenantID, "draft", 0, occurredAt))
	}
}

// kindFromType maps the backend's compact `<kind>.<verb>` event Type
// to the kind string the panel indexes by. "calendar.changed"
// produces "calendar", "addressbook.deleted" produces "addressbook",
// etc. An unrecognised shape returns the original Type so unknown
// events still carry the field.
func kindFromType(t string) string {
	if idx := strings.IndexByte(t, '.'); idx > 0 {
		return t[:idx]
	}
	return t
}

func (a *Adapter) emit(evt control.Event) control.EmitResult {
	if em, ok := a.emitter.(resultEmitter); ok {
		return em.EmitWithResult(evt)
	}
	a.emitter.Emit(evt)
	return control.EmitResult{Enqueued: true}
}

func collectionMetadataKey(kind string) string {
	switch kind {
	case "addressbook", "contact", "recipient":
		return "addressbook_slug"
	case "calendar", "event":
		return "calendar_slug"
	default:
		return "collection"
	}
}

func resyncEvent(resourceID, tenantID, kind string, seq uint64, occurredAt time.Time) control.Event {
	return control.Event{
		Type:         "webmail.dav.resync_required",
		Severity:     "warn",
		ResourceType: "email_account",
		ResourceID:   resourceID,
		Message:      "DAV event outbox overflow; panel resync required",
		Metadata: map[string]string{
			"tenant_id":   tenantID,
			"kind":        kind,
			"seq":         strconv.FormatUint(seq, 10),
			"occurred_at": occurredAt.Format(time.RFC3339Nano),
		},
		OccurredAt: occurredAt,
	}
}
