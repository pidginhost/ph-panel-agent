package draftimap

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/emitter"
)

// stubControlEmitter is a minimal *control.Emitter substitute that
// captures emitted control.Events in order.
type stubControlEmitter struct{ events []control.Event }

func (s *stubControlEmitter) Emit(e control.Event) { s.events = append(s.events, e) }

// TestEmitterSinkForwardsChangedAsWebmailDraftChanged verifies the
// wiring: EmitterSink → *emitter.Adapter → control.Event.
func TestEmitterSinkForwardsChangedAsWebmailDraftChanged(t *testing.T) {
	captured := &stubControlEmitter{}
	adapter := emitter.New(captured)
	sink, err := NewEmitterSink(adapter)
	require.NoError(t, err)

	updatedAt := time.Date(2026, 5, 26, 12, 0, 0, 0, time.UTC)
	sink.EmitDraftChanged(context.Background(), "alice@example.org", DraftPayload{
		TenantID:        "t1",
		DraftID:         "draft-1",
		Revision:        "11:101",
		Subject:         "subj",
		ToPreview:       "bob@example.org",
		AttachmentCount: 0,
		UpdatedAt:       updatedAt,
	})
	require.Len(t, captured.events, 1)
	got := captured.events[0]
	assert.Equal(t, "webmail.draft.changed", got.Type)
	assert.Equal(t, "draft-1", got.Metadata["draft_id"])
	assert.Equal(t, "11:101", got.Metadata["revision"])
	assert.Equal(t, updatedAt.Format(time.RFC3339), got.Metadata["updated_at"])
}

// TestEmitterSinkForwardsDeletedAsWebmailDraftDeleted verifies the
// delete-side wiring.
func TestEmitterSinkForwardsDeletedAsWebmailDraftDeleted(t *testing.T) {
	captured := &stubControlEmitter{}
	adapter := emitter.New(captured)
	sink, err := NewEmitterSink(adapter)
	require.NoError(t, err)

	sink.EmitDraftDeleted(context.Background(), "alice@example.org", DraftPayload{
		TenantID: "t1",
		DraftID:  "draft-1",
		Revision: "11:101",
	})
	require.Len(t, captured.events, 1)
	assert.Equal(t, "webmail.draft.deleted", captured.events[0].Type)
}

// TestNewEmitterSinkRejectsNilAdapter asserts the constructor refuses
// a nil adapter so a misconfigured wiring fails fast at startup.
func TestNewEmitterSinkRejectsNilAdapter(t *testing.T) {
	_, err := NewEmitterSink(nil)
	require.Error(t, err)
}
