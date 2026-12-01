package emitter

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type stubEmitter struct {
	events []control.Event
}

func (s *stubEmitter) Emit(e control.Event) { s.events = append(s.events, e) }

func TestAdapterEmitsContactChangedAsWebmailEvent(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	adapter.EmitDAVEvent(context.Background(), backend.Event{
		Type:       "contact.changed",
		TenantID:   "t1",
		Username:   "alice@example.org",
		Collection: "contacts",
		Resource:   "alice.vcf",
		Seq:        42,
		Path:       "/dav/contacts/alice@example.org/contacts/alice.vcf",
	})
	require.Len(t, em.events, 1)
	got := em.events[0]
	assert.Equal(t, "webmail.contact.changed", got.Type)
	assert.Equal(t, "info", got.Severity)
	assert.Equal(t, "email_account", got.ResourceType)
	assert.Equal(t, "alice@example.org", got.ResourceID)
	assert.Equal(t, "t1", got.Metadata["tenant_id"])
	assert.Equal(t, "contact", got.Metadata["kind"])
	assert.Equal(t, "contacts", got.Metadata["addressbook_slug"])
	assert.Equal(t, "alice.vcf", got.Metadata["resource_name"])
	assert.Equal(t, "42", got.Metadata["seq"])
	_, err := time.Parse(time.RFC3339Nano, got.Metadata["occurred_at"])
	require.NoError(t, err)
}

func TestAdapterSkipsEmptyType(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	adapter.EmitDAVEvent(context.Background(), backend.Event{TenantID: "t1"})
	assert.Empty(t, em.events)
}

func TestAdapterSkipsEmptyTenant(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	adapter.EmitDAVEvent(context.Background(), backend.Event{Type: "calendar.changed"})
	assert.Empty(t, em.events)
}

func TestAdapterNilEmitterIsNoOp(t *testing.T) {
	adapter := New(nil)
	require.NotPanics(t, func() {
		adapter.EmitDAVEvent(context.Background(), backend.Event{Type: "calendar.changed", TenantID: "t1"})
	})
}

func TestAdapterLowercasesUsername(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	adapter.EmitDAVEvent(context.Background(), backend.Event{
		Type: "calendar.deleted", TenantID: "t1", Username: " Alice@Example.org ", Seq: 1,
	})
	require.Len(t, em.events, 1)
	assert.Equal(t, "alice@example.org", em.events[0].ResourceID)
}

func TestAdapterEmitsResyncMarkerWhenOutboxEvicts(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "outbox.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	outbox, err := state.NewOutbox(store, 1)
	require.NoError(t, err)
	controlEmitter, err := control.NewEmitter(outbox, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	controlEmitter.Emit(control.Event{Type: "preexisting", Severity: "info"})

	adapter := New(controlEmitter)
	adapter.EmitDAVEvent(context.Background(), backend.Event{
		Type:       "contact.changed",
		TenantID:   "t1",
		Username:   "alice@example.org",
		Collection: "contacts",
		Resource:   "alice.vcf",
		Seq:        42,
	})

	entries, err := outbox.Drain(10)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	var got panelv1.Event
	require.NoError(t, proto.Unmarshal(entries[0].Data, &got))
	assert.Equal(t, "webmail.dav.resync_required", got.EventType)
	assert.Equal(t, "email_account", got.ResourceType)
	assert.Equal(t, "alice@example.org", got.ResourceId)
	assert.Equal(t, "t1", got.Metadata["tenant_id"])
	assert.Equal(t, "contact", got.Metadata["kind"])
	assert.Equal(t, "42", got.Metadata["seq"])
}

func TestAdapterEmitRecipientShapesWebmailRecipientChanged(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	lastSeen := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	adapter.EmitRecipient(context.Background(), "alice@example.org", RecipientPayload{
		TenantID:    "t1",
		EmailLower:  "bob@example.org",
		DisplayName: "Bob",
		HitCount:    3,
		LastSeenAt:  lastSeen,
		Seq:         7,
	})
	require.Len(t, em.events, 1)
	got := em.events[0]
	assert.Equal(t, "webmail.recipient.changed", got.Type)
	assert.Equal(t, "info", got.Severity)
	assert.Equal(t, "email_account", got.ResourceType)
	assert.Equal(t, "alice@example.org", got.ResourceID)
	assert.Equal(t, "t1", got.Metadata["tenant_id"])
	assert.Equal(t, "recipient", got.Metadata["kind"])
	assert.Equal(t, "bob@example.org", got.Metadata["email_lower"])
	assert.Equal(t, "Bob", got.Metadata["display_name"])
	assert.Equal(t, "3", got.Metadata["hit_count"])
	assert.Equal(t, "7", got.Metadata["seq"])
	assert.Equal(t, lastSeen.Format(time.RFC3339Nano), got.Metadata["last_seen_at"])
	_, err := time.Parse(time.RFC3339Nano, got.Metadata["occurred_at"])
	require.NoError(t, err)
}

func TestAdapterEmitRecipientLowercasesMailboxAndEmail(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	adapter.EmitRecipient(context.Background(), " Alice@Example.org ", RecipientPayload{
		TenantID:   "t1",
		EmailLower: "  BOB@Example.ORG  ",
		HitCount:   1,
		LastSeenAt: time.Now().UTC(),
		Seq:        1,
	})
	require.Len(t, em.events, 1)
	assert.Equal(t, "alice@example.org", em.events[0].ResourceID)
	assert.Equal(t, "bob@example.org", em.events[0].Metadata["email_lower"])
}

func TestAdapterEmitRecipientSkipsBlankRequired(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	now := time.Now().UTC()
	adapter.EmitRecipient(context.Background(), "", RecipientPayload{TenantID: "t1", EmailLower: "bob@example.org", HitCount: 1, LastSeenAt: now, Seq: 1})
	adapter.EmitRecipient(context.Background(), "alice@example.org", RecipientPayload{EmailLower: "bob@example.org", HitCount: 1, LastSeenAt: now, Seq: 1})
	adapter.EmitRecipient(context.Background(), "alice@example.org", RecipientPayload{TenantID: "t1", EmailLower: "", HitCount: 1, LastSeenAt: now, Seq: 1})
	adapter.EmitRecipient(context.Background(), "alice@example.org", RecipientPayload{TenantID: "t1", EmailLower: "bob@example.org", HitCount: 0, LastSeenAt: now, Seq: 1})
	adapter.EmitRecipient(context.Background(), "alice@example.org", RecipientPayload{TenantID: "t1", EmailLower: "bob@example.org", HitCount: 1, LastSeenAt: now})
	assert.Empty(t, em.events, "guard rails reject events with missing required fields")
}

func TestAdapterEmitRecipientNilEmitterIsNoOp(t *testing.T) {
	adapter := New(nil)
	require.NotPanics(t, func() {
		adapter.EmitRecipient(context.Background(), "alice@example.org", RecipientPayload{
			TenantID: "t1", EmailLower: "bob@example.org", HitCount: 1, LastSeenAt: time.Now().UTC(), Seq: 1,
		})
	})
}

func TestAdapterEmitDraftChangedShapesWebmailDraftChanged(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	updatedAt := time.Date(2026, 5, 26, 12, 0, 0, 0, time.UTC)
	hashes := []string{
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	adapter.EmitDraftChanged(context.Background(), "alice@example.org", DraftPayload{
		TenantID:         "t1",
		DraftID:          "draft-abc",
		Revision:         "11:101",
		Subject:          "hello",
		ToPreview:        "bob@example.org",
		CcPreview:        "carol@example.org",
		AttachmentCount:  2,
		AttachmentHashes: hashes,
		UpdatedAt:        updatedAt,
	})
	require.Len(t, em.events, 1)
	got := em.events[0]
	assert.Equal(t, "webmail.draft.changed", got.Type)
	assert.Equal(t, "info", got.Severity)
	assert.Equal(t, "email_account", got.ResourceType)
	assert.Equal(t, "alice@example.org", got.ResourceID)
	assert.Equal(t, "t1", got.Metadata["tenant_id"])
	assert.Equal(t, "draft", got.Metadata["kind"])
	assert.Equal(t, "draft-abc", got.Metadata["draft_id"])
	assert.Equal(t, "11:101", got.Metadata["revision"])
	assert.Equal(t, "hello", got.Metadata["subject"])
	assert.Equal(t, "bob@example.org", got.Metadata["to_preview"])
	assert.Equal(t, "carol@example.org", got.Metadata["cc_preview"])
	assert.Equal(t, "2", got.Metadata["attachment_count"])
	assert.Equal(t, updatedAt.Format(time.RFC3339), got.Metadata["updated_at"])
	// attachment_hashes_json must be a stable JSON array.
	var roundtrip []string
	require.NoError(t, json.Unmarshal([]byte(got.Metadata["attachment_hashes_json"]), &roundtrip))
	assert.Equal(t, hashes, roundtrip)
	_, err := time.Parse(time.RFC3339Nano, got.Metadata["occurred_at"])
	require.NoError(t, err)
}

func TestAdapterEmitDraftDeletedShapesWebmailDraftDeleted(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	adapter.EmitDraftDeleted(context.Background(), "alice@example.org", DraftPayload{
		TenantID:        "t1",
		DraftID:         "draft-abc",
		Revision:        "11:101",
		AttachmentCount: 0,
	})
	require.Len(t, em.events, 1)
	got := em.events[0]
	assert.Equal(t, "webmail.draft.deleted", got.Type)
	assert.Equal(t, "draft-abc", got.Metadata["draft_id"])
	assert.Equal(t, "11:101", got.Metadata["revision"])
	assert.Equal(t, "0", got.Metadata["attachment_count"])
	assert.Equal(t, "[]", got.Metadata["attachment_hashes_json"])
}

func TestAdapterEmitDraftSkipsBlankRequired(t *testing.T) {
	em := &stubEmitter{}
	adapter := New(em)
	now := time.Now().UTC()
	adapter.EmitDraftChanged(context.Background(), "", DraftPayload{TenantID: "t1", DraftID: "d", UpdatedAt: now})
	adapter.EmitDraftChanged(context.Background(), "alice@example.org", DraftPayload{DraftID: "d", UpdatedAt: now})
	adapter.EmitDraftChanged(context.Background(), "alice@example.org", DraftPayload{TenantID: "t1", UpdatedAt: now})
	adapter.EmitDraftChanged(context.Background(), "alice@example.org", DraftPayload{TenantID: "t1", DraftID: "d", UpdatedAt: now})
	adapter.EmitDraftChanged(context.Background(), "alice@example.org", DraftPayload{TenantID: "t1", DraftID: "d", Revision: "11:101"})
	adapter.EmitDraftDeleted(context.Background(), "alice@example.org", DraftPayload{TenantID: "t1"})
	assert.Empty(t, em.events, "missing required fields suppress emit")
}

func TestAdapterEmitDraftNilEmitterIsNoOp(t *testing.T) {
	adapter := New(nil)
	require.NotPanics(t, func() {
		adapter.EmitDraftChanged(context.Background(), "alice@example.org", DraftPayload{TenantID: "t1", DraftID: "d", UpdatedAt: time.Now().UTC()})
		adapter.EmitDraftDeleted(context.Background(), "alice@example.org", DraftPayload{TenantID: "t1", DraftID: "d"})
	})
}

func TestKindFromTypeStripsVerb(t *testing.T) {
	cases := map[string]string{
		"calendar.changed":    "calendar",
		"addressbook.deleted": "addressbook",
		"contact.changed":     "contact",
		"unknown":             "unknown",
		"":                    "",
	}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			assert.Equal(t, want, kindFromType(in))
		})
	}
}
