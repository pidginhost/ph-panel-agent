package draftimap

import (
	"context"
)

// Dialer hands out a Session against the tenant's Dovecot IMAP for
// one operation. The production wiring (the cmd/agent step that
// instantiates the Wrapper) will provide a Dialer that authenticates
// as the tenant via Dovecot's master credentials and SELECTs the
// Drafts folder; this checkpoint defines only the surface so tests
// can inject a fake and a follow-up checkpoint can land the real
// client without touching the wrapper.
//
// The Dialer carries the canonicalised mailbox address so a future
// implementation that needs to map the mailbox to a Dovecot user can
// do so without re-parsing. The mailbox argument is the same value the
// wrapper canonicalised in Save/Get/Delete/Index.
type Dialer interface {
	Dial(ctx context.Context, mailbox string) (Session, error)
}

// Session is the narrow surface the wrapper uses against one IMAP
// connection. Every method takes the target folder name (always
// MailboxDrafts in this package) so a future evolution can promote
// the Session into a multi-folder helper without breaking callers.
//
// Errors returned by Session implementations:
//   - ErrNotFound for a FETCH / MarkDeleted / Expunge against a
//     non-existent UID. The wrapper treats this as "the draft has
//     already been removed by a parallel actor" and converts to
//     ErrNotFound on Get / no-op on Delete.
//   - Any other error is wrapped and surfaced as-is. The wrapper
//     classifies post-APPEND failures as retryable so the cleanup
//     worker can retry without losing the draft.
type Session interface {
	// UIDValidity returns the current UIDVALIDITY of folder. The
	// wrapper pairs the UIDVALIDITY with the newly-appended UID to
	// form the canonical revision; a UIDVALIDITY change between Save
	// calls is recoverable because the new revision is what we store.
	UIDValidity(ctx context.Context, folder string) (uint32, error)

	// Append writes body into folder via the IMAP APPEND command and
	// returns the new UID assigned by the server. Implementations MUST
	// use UIDPLUS (or the IMAP4rev2 APPENDUID response) so the UID is
	// known without a follow-up SEARCH.
	Append(ctx context.Context, folder string, body []byte) (uint32, error)

	// Fetch returns the RFC 822 body of the message at (folder, uid).
	// ErrNotFound is returned when no such message exists.
	Fetch(ctx context.Context, folder string, uid uint32) ([]byte, error)

	// MarkDeleted sets the \Deleted flag on the message at (folder, uid).
	// ErrNotFound is returned when no such message exists; the wrapper
	// treats this case as a successful no-op for Delete.
	MarkDeleted(ctx context.Context, folder string, uid uint32) error

	// Expunge removes the \Deleted-flagged message at (folder, uid)
	// from the folder. Implementations SHOULD use UID EXPUNGE so the
	// removal is bounded to the targeted UID and does not affect any
	// other \Deleted message in the folder.
	Expunge(ctx context.Context, folder string, uid uint32) error

	// Close releases the session. Idempotent.
	Close() error
}
