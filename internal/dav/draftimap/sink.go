package draftimap

import (
	"context"
	"errors"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/emitter"
)

// EmitterSink wraps an *emitter.Adapter so the wrapper can hand every
// draft mutation to the existing webmail event pipeline. The
// EmitterSink translates the wrapper's DraftPayload (which carries
// fields the wrapper computed) into the emitter package's payload
// shape (which carries fields the panel index consumer applies) and
// forwards. A nil adapter is rejected at construction so a
// misconfigured wiring is loud rather than silent.
type EmitterSink struct {
	adapter *emitter.Adapter
}

// NewEmitterSink builds an EmitterSink. Passing a nil adapter is
// rejected because the production caller knows whether the adapter is
// wired; the wrapper itself accepts a nil Sink directly for the
// degraded (events drop on the floor) case.
func NewEmitterSink(a *emitter.Adapter) (*EmitterSink, error) {
	if a == nil {
		return nil, errors.New("dav/draftimap: emitter adapter is nil")
	}
	return &EmitterSink{adapter: a}, nil
}

// EmitDraftChanged forwards the payload to the underlying
// *emitter.Adapter as a webmail.draft.changed control event.
func (e *EmitterSink) EmitDraftChanged(ctx context.Context, mailbox string, p DraftPayload) {
	if e == nil || e.adapter == nil {
		return
	}
	e.adapter.EmitDraftChanged(ctx, mailbox, emitter.DraftPayload{
		TenantID:         p.TenantID,
		DraftID:          p.DraftID,
		Revision:         p.Revision,
		Subject:          p.Subject,
		ToPreview:        p.ToPreview,
		CcPreview:        p.CcPreview,
		AttachmentCount:  p.AttachmentCount,
		AttachmentHashes: p.AttachmentHashes,
		UpdatedAt:        p.UpdatedAt,
	})
}

// EmitDraftDeleted forwards the payload to the underlying
// *emitter.Adapter as a webmail.draft.deleted control event.
func (e *EmitterSink) EmitDraftDeleted(ctx context.Context, mailbox string, p DraftPayload) {
	if e == nil || e.adapter == nil {
		return
	}
	e.adapter.EmitDraftDeleted(ctx, mailbox, emitter.DraftPayload{
		TenantID:         p.TenantID,
		DraftID:          p.DraftID,
		Revision:         p.Revision,
		Subject:          p.Subject,
		ToPreview:        p.ToPreview,
		CcPreview:        p.CcPreview,
		AttachmentCount:  p.AttachmentCount,
		AttachmentHashes: p.AttachmentHashes,
		UpdatedAt:        p.UpdatedAt,
	})
}
