// Package draftimap is the agent-side wrapper around the tenant's
// Dovecot IMAP `Drafts` folder. It owns the draft lifecycle for the
// Phase 6 panel composer: per-draft Save (APPEND + mark-prior-deleted
// + EXPUNGE-prior), Get (FETCH by indexed UID), Delete (mark + expunge
// + drop index entry), and Index (enumerate current drafts for the
// composer's recents list).
//
// Per-draft model:
//   - draft_id   : a UUID minted by the composer at first save; stamped
//     onto the IMAP message as X-PHPanel-Draft-ID and used by every
//     subsequent Save/Get/Delete to identify the draft.
//   - revision   : "<uidvalidity>:<uid>" of the current IMAP message
//     holding the draft. The wrapper's per-tenant ref index
//     (.dav/.meta/draft-blob-refs.json) is the source of truth for the
//     current revision; the IMAP UID search is the recovery path only
//     when the index is corrupt.
//   - attachments: a slice of SHA-256 hex hashes referenced via the
//     X-PHPanel-Attachment-SHA256 headers on the IMAP message. The
//     panel composer is responsible for assembling the multipart body
//     whose part bodies hash to these values; this wrapper does not
//     touch attachment bytes (that's the D1 draftblobs handler).
//
// Concurrency: each draft_id takes a per-draft mutex (shared with the
// future SMTP send path) so two concurrent Save calls on the same
// draft_id serialise. The ref-index read/modify/write section is also
// serialised per tenant so concurrent saves for different draft_ids
// cannot overwrite each other's index rows. Cross-process concurrency
// relies on the on-disk refs file's atomic temp-rename plus flock.
//
// Events: every successful Save emits one webmail.draft.changed control
// event; every successful Delete emits one webmail.draft.deleted. Both
// carry the (draft_id, revision, subject, to_preview, cc_preview,
// attachment_count, attachment_hashes_json, updated_at) tuple the
// panel's webmail_draft_index consumer needs to apply the row.
package draftimap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/mail"
	"net/textproto"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/ph-panel-agent/internal/dav/draftblobs"
	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// Header names stamped onto every draft message. The wrapper rejects
// inbound MIME bodies that disagree with these values; the panel
// composer is expected to embed them when it builds the envelope.
const (
	HeaderDraftID       = "X-PHPanel-Draft-ID"
	HeaderAttachmentSHA = "X-PHPanel-Attachment-SHA256"

	// MailboxDrafts is the IMAP folder this wrapper targets. The panel
	// composer is the only consumer; renaming the folder requires a
	// migration step the composer is aware of.
	MailboxDrafts = "Drafts"

	// previewCap caps subject and to/cc preview strings emitted on
	// webmail.draft.changed events so a hostile envelope cannot blow
	// out the panel index row.
	previewCap = 200

	// maxAttachmentsPerDraft caps the per-draft attachment count. The
	// limit matches the panel composer's UI cap; a draft that somehow
	// presents more is rejected so the on-disk index cannot bloat.
	maxAttachmentsPerDraft = 64
)

// Errors returned by the wrapper. Callers test with errors.Is.
var (
	// ErrBadInput is returned for any malformed SaveInput (empty
	// draft_id, empty MIME body, malformed attachment hash). The
	// wrapper NEVER synthesises missing fields.
	ErrBadInput = errors.New("dav/draftimap: bad input")

	// ErrRevisionConflict is returned when SaveInput.IfMatch does not
	// match the currently indexed revision. The wrapper performs no
	// APPEND/EXPUNGE side effect on conflict; the caller must re-Get
	// the current draft and retry.
	ErrRevisionConflict = errors.New("dav/draftimap: revision conflict")

	// ErrNotFound is returned by Get and Delete when no draft with the
	// supplied draft_id exists in the index.
	ErrNotFound = errors.New("dav/draftimap: draft not found")
)

// Revision is the "<uidvalidity>:<uid>" tuple the panel composer
// receives as the If-Match value. The wrapper stores it as the
// canonical revision in the ref index and emits it on every event.
type Revision struct {
	UIDValidity uint32
	UID         uint32
}

// String returns the canonical "<uidvalidity>:<uid>" form. Zero values
// (which never appear in a real index entry) render as "0:0" so a
// misuse is loud rather than silent.
func (r Revision) String() string {
	return strconv.FormatUint(uint64(r.UIDValidity), 10) + ":" + strconv.FormatUint(uint64(r.UID), 10)
}

// ParseRevision is the exported inverse of Revision.String. The
// drafthttp handler uses it to validate the `If-Match` request
// header value before passing it to Save.
func ParseRevision(s string) (Revision, error) {
	return parseRevision(s)
}

// parseRevision is the inverse of Revision.String. It returns an error
// for any malformed input so the recovery path cannot trust a stale or
// hand-edited ref index entry without surfacing the corruption.
func parseRevision(s string) (Revision, error) {
	uv, uid, ok := strings.Cut(s, ":")
	if !ok {
		return Revision{}, fmt.Errorf("dav/draftimap: malformed revision %q", s)
	}
	uvN, err := strconv.ParseUint(uv, 10, 32)
	if err != nil {
		return Revision{}, fmt.Errorf("dav/draftimap: malformed uidvalidity in revision %q: %w", s, err)
	}
	uidN, err := strconv.ParseUint(uid, 10, 32)
	if err != nil {
		return Revision{}, fmt.Errorf("dav/draftimap: malformed uid in revision %q: %w", s, err)
	}
	if uvN == 0 {
		return Revision{}, fmt.Errorf("dav/draftimap: malformed revision %q: uidvalidity must be non-zero", s)
	}
	if uidN == 0 {
		return Revision{}, fmt.Errorf("dav/draftimap: malformed revision %q: uid must be non-zero", s)
	}
	return Revision{UIDValidity: uint32(uvN), UID: uint32(uidN)}, nil
}

// SaveInput is the payload of one Save call. The wrapper deliberately
// does NOT mutate the panel-built MIME body: the composer is the only
// thing that knows the canonical envelope shape (multipart/mixed,
// per-attachment part bodies, headers). The wrapper merely stamps the
// new IMAP UID into the index and emits the event.
type SaveInput struct {
	// DraftID identifies the draft. Required; the wrapper returns
	// ErrBadInput for blank values. Maximum 128 bytes; the composer
	// uses standard UUIDv4 (36 bytes) and the cap exists only to defend
	// against a hostile caller stuffing arbitrary bytes into the index.
	DraftID string
	// IfMatch, when non-nil, is the revision the caller saw on the
	// last Get. Mismatch returns ErrRevisionConflict. nil is accepted
	// only on the first save (no prior revision exists for DraftID).
	IfMatch *Revision
	// MIMEBody is the raw RFC 5322 envelope the composer built. The
	// wrapper feeds it straight to IMAP APPEND.
	MIMEBody []byte
	// AttachmentHashes is the canonical list of SHA-256 hex digests of
	// the body parts the composer attached. The wrapper validates each
	// digest with store.ValidateBlobHash and dedupes by exact match
	// before storing it in the index.
	AttachmentHashes []string
}

// DraftSummary is the per-draft row returned by Index. The composer's
// recents list renders these without ever fetching the body.
type DraftSummary struct {
	DraftID          string
	Revision         Revision
	Subject          string
	ToPreview        string
	CcPreview        string
	AttachmentCount  int
	AttachmentHashes []string
	UpdatedAt        time.Time

	// MIMEBody is always empty in an Index() result. It exists on the
	// struct only so a future consumer that wants both the summary and
	// the body can share one shape; this wrapper deliberately never
	// fills it from Index.
	MIMEBody []byte
}

// DraftPayload is the metadata bundle emitted on every
// webmail.draft.changed / webmail.draft.deleted event. The recipient
// of the event (the panel webmail_draft_index consumer) applies the
// row keyed by (tenant_id, mailbox, draft_id).
type DraftPayload struct {
	TenantID         string
	DraftID          string
	Revision         string
	Subject          string
	ToPreview        string
	CcPreview        string
	AttachmentCount  int
	AttachmentHashes []string
	UpdatedAt        time.Time
}

// Sink is the narrow surface the wrapper publishes draft events on.
// Production wires *emitter.Adapter via EmitterSink; tests inject a
// stub.
type Sink interface {
	EmitDraftChanged(ctx context.Context, mailbox string, payload DraftPayload)
	EmitDraftDeleted(ctx context.Context, mailbox string, payload DraftPayload)
}

// Config wires the wrapper. All fields except Now and Sink are
// required; Now defaults to time.Now and Sink may be nil for a
// degraded mode (writes still land, events drop on the floor).
type Config struct {
	// Paths is the resolved per-tenant DAV layout. Used to locate the
	// draft-blob-refs.json index file.
	Paths store.Paths
	// Identity is the tenant uid/gid/home triple. The wrapper chowns
	// the index file to (uid, gid) on every write so a subsequent
	// Dovecot or backup pass reads it as the tenant.
	Identity state.TenantIdentity
	// Dialer hands out IMAP sessions. The wrapper dials per call (one
	// session per Save/Get/Delete/Index); per-call dials keep the lock
	// surface narrow and let the production Dialer pool connections.
	Dialer Dialer
	// Sink receives one EmitDraftChanged per Save, one EmitDraftDeleted
	// per Delete. nil is accepted; the wrapper still does its on-disk
	// + IMAP work and a future snapshot resync can rebuild the panel
	// index from scratch.
	Sink Sink
	// Now overrides the wall clock; tests pin it for deterministic
	// updated_at assertions. nil falls back to time.Now.
	Now func() time.Time
}

// Wrapper is safe for concurrent use. Save/Delete serialise by
// draft_id first, then by tenant refs file while committing the index.
// Get and Index are read-only and only take the refs file's shared
// flock.
type Wrapper struct {
	paths    store.Paths
	identity state.TenantIdentity
	dialer   Dialer
	sink     Sink
	now      func() time.Time

	// drafts is the per-draft mutex table. Each Save/Delete looks up
	// (or installs) one *sync.Mutex per draft_id; the entry is never
	// evicted because the cap is bounded by the tenant's live draft
	// count (well under maxAttachmentsPerDraft * MailboxQuota).
	mu     sync.Mutex
	drafts map[string]*sync.Mutex
	refsMu sync.Mutex
}

// New constructs a Wrapper. The constructor validates the wiring
// (paths, identity, dialer); the IMAP connection is dialed lazily on
// each call.
func New(cfg Config) (*Wrapper, error) {
	if cfg.Paths.DraftBlobRefsFile == "" {
		return nil, errors.New("dav/draftimap: paths missing DraftBlobRefsFile")
	}
	if cfg.Paths.MetaDir == "" {
		return nil, errors.New("dav/draftimap: paths missing MetaDir")
	}
	if cfg.Identity.UID <= 0 || cfg.Identity.GID <= 0 {
		return nil, fmt.Errorf("dav/draftimap: identity uid/gid must be positive (got uid=%d gid=%d)", cfg.Identity.UID, cfg.Identity.GID)
	}
	if cfg.Dialer == nil {
		return nil, errors.New("dav/draftimap: dialer is nil")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Wrapper{
		paths:    cfg.Paths,
		identity: cfg.Identity,
		dialer:   cfg.Dialer,
		sink:     cfg.Sink,
		now:      now,
		drafts:   map[string]*sync.Mutex{},
	}, nil
}

// lockFor returns the per-draft mutex for draftID, creating it on
// first reference. The table grows monotonically; in production the
// upper bound is the tenant's live draft count, so retention is fine.
func (w *Wrapper) lockFor(draftID string) *sync.Mutex {
	w.mu.Lock()
	defer w.mu.Unlock()
	if m, ok := w.drafts[draftID]; ok {
		return m
	}
	m := &sync.Mutex{}
	w.drafts[draftID] = m
	return m
}

// Save APPENDs a new draft revision to the IMAP Drafts folder, updates
// the ref index, expunges the prior UID, and emits one event. See
// SaveInput for the field contract and the package doc for the
// per-draft serialisation guarantee.
func (w *Wrapper) Save(ctx context.Context, mailbox string, in SaveInput) (out Revision, err error) {
	if err := ctx.Err(); err != nil {
		return Revision{}, err
	}
	if w == nil {
		return Revision{}, errors.New("dav/draftimap: nil wrapper")
	}
	canonMailbox, err := canonicalMailbox(mailbox)
	if err != nil {
		return Revision{}, fmt.Errorf("dav/draftimap: mailbox: %w", err)
	}
	draftID, err := validateDraftID(in.DraftID)
	if err != nil {
		return Revision{}, err
	}
	if len(in.MIMEBody) == 0 {
		return Revision{}, fmt.Errorf("%w: MIME body is empty", ErrBadInput)
	}
	hashes, err := canonicaliseHashes(in.AttachmentHashes)
	if err != nil {
		return Revision{}, err
	}
	if len(hashes) > maxAttachmentsPerDraft {
		return Revision{}, fmt.Errorf("%w: %d attachments exceeds cap of %d", ErrBadInput, len(hashes), maxAttachmentsPerDraft)
	}
	headers, err := parseDraftHeaders(in.MIMEBody, draftID, hashes)
	if err != nil {
		return Revision{}, err
	}

	lock := w.lockFor(draftID)
	if err := store.LockContext(ctx, lock); err != nil {
		return Revision{}, err
	}
	defer lock.Unlock()

	// Keep the attachments from the blob janitor until the references
	// to them are written, and refuse references to blobs that are gone.
	releaseBlobs, err := draftblobs.HoldBlobs(ctx, w.paths, w.identity, hashes)
	if errors.Is(err, draftblobs.ErrBlobMissing) {
		return Revision{}, fmt.Errorf("%w: attachment blob missing: %w", ErrBadInput, err)
	}
	if err != nil {
		return Revision{}, err
	}
	defer func() {
		if releaseErr := releaseBlobs(); releaseErr != nil && err == nil {
			err = releaseErr
		}
	}()

	if err := store.LockContext(ctx, &w.refsMu); err != nil {
		return Revision{}, err
	}
	refsLock, err := w.lockRefsExclusive(ctx)
	if err != nil {
		w.refsMu.Unlock()
		return Revision{}, err
	}
	refsLocked := true
	releaseRefs := func() error {
		if !refsLocked {
			return nil
		}
		refsLocked = false
		unlockErr := refsLock.release()
		w.refsMu.Unlock()
		return unlockErr
	}
	defer func() {
		if refsLocked {
			if unlockErr := releaseRefs(); unlockErr != nil && err == nil {
				err = unlockErr
			}
		}
	}()

	// Refs reads and writes happen while holding the per-draft lock,
	// the in-process refs mutex, and the file flock so no same-process
	// or cross-process writer can trample our view.
	current, err := refsLock.read()
	if err != nil {
		return Revision{}, err
	}
	prior, hasPrior := current[draftID]

	if in.IfMatch != nil {
		if !hasPrior {
			return Revision{}, fmt.Errorf("%w: If-Match supplied but no prior revision exists", ErrRevisionConflict)
		}
		if prior.Revision != in.IfMatch.String() {
			return Revision{}, fmt.Errorf("%w: if-match=%s actual=%s", ErrRevisionConflict, in.IfMatch.String(), prior.Revision)
		}
	} else if hasPrior {
		return Revision{}, fmt.Errorf("%w: If-Match required for existing draft", ErrRevisionConflict)
	}

	// Reserve space for the largest revision before APPEND. Its UID is
	// only known after IMAP commits, and the replacement must stay within
	// the reader's size cap even if either uint32 uses all ten digits.
	now := w.now().UTC().Truncate(time.Second)
	record := refsRecord{
		Revision:    (Revision{UIDValidity: ^uint32(0), UID: ^uint32(0)}).String(),
		Attachments: hashes,
		UpdatedAt:   now,
		Subject:     headers.subject,
		ToPreview:   headers.toPreview,
		CcPreview:   headers.ccPreview,
	}
	current[draftID] = record
	if _, err := encodeRefsFile(current); err != nil {
		return Revision{}, err
	}

	sess, err := w.dialer.Dial(ctx, canonMailbox)
	if err != nil {
		return Revision{}, fmt.Errorf("dav/draftimap: dial imap: %w", err)
	}
	defer func() { _ = sess.Close() }()

	uv, err := sess.UIDValidity(ctx, MailboxDrafts)
	if err != nil {
		return Revision{}, fmt.Errorf("dav/draftimap: uidvalidity: %w", err)
	}
	if uv == 0 {
		return Revision{}, errors.New("dav/draftimap: imap returned zero uidvalidity")
	}
	uid, err := sess.Append(ctx, MailboxDrafts, in.MIMEBody)
	if err != nil {
		return Revision{}, fmt.Errorf("dav/draftimap: append: %w", err)
	}
	if uid == 0 {
		return Revision{}, errors.New("dav/draftimap: imap returned zero append uid")
	}
	newRev := Revision{UIDValidity: uv, UID: uid}

	record.Revision = newRev.String()
	current[draftID] = record
	if err := refsLock.write(current); err != nil {
		// The IMAP APPEND already landed; we cannot un-do it from here.
		// Return the new revision so a retrying caller's next Save sees
		// a stale-index race instead of a phantom append, and the
		// cleanup worker will reconcile against the IMAP UID list.
		return newRev, fmt.Errorf("dav/draftimap: persist refs: %w", err)
	}
	if err := releaseRefs(); err != nil {
		return newRev, err
	}

	payload := DraftPayload{
		TenantID:         w.identity.TenantID,
		DraftID:          draftID,
		Revision:         newRev.String(),
		Subject:          headers.subject,
		ToPreview:        headers.toPreview,
		CcPreview:        headers.ccPreview,
		AttachmentCount:  len(hashes),
		AttachmentHashes: hashes,
		UpdatedAt:        now,
	}
	if w.sink != nil {
		w.sink.EmitDraftChanged(ctx, canonMailbox, payload)
	}

	// EXPUNGE the prior UID. Failures here do NOT roll back the index:
	// the draft IS at the new revision, the prior message is merely
	// orphaned and will be reaped by the cleanup worker. We return a
	// retry-classified error so the caller (or a watching test) can
	// distinguish "data lost" from "needs sweep".
	if hasPrior {
		priorRev, parseErr := parseRevision(prior.Revision)
		if parseErr != nil {
			// Corrupt index entry: log via the returned error and
			// continue. A cleanup pass will reconcile against the
			// IMAP UID list.
			return newRev, retryableError{
				wrapped: fmt.Errorf("dav/draftimap: parse prior revision %q: %w", prior.Revision, parseErr),
			}
		}
		if priorRev.UIDValidity != uv {
			// UIDVALIDITY changed under us; the prior UID space is
			// stale and we cannot safely expunge it. The cleanup
			// worker will reconcile.
			return newRev, retryableError{
				wrapped: fmt.Errorf("dav/draftimap: uidvalidity changed (prior=%d new=%d)", priorRev.UIDValidity, uv),
			}
		}
		if priorRev.UID == uid {
			// Identical UID is impossible after a real APPEND; treat as
			// a fake/test mis-wiring and skip the expunge.
			return newRev, nil
		}
		if err := sess.MarkDeleted(ctx, MailboxDrafts, priorRev.UID); err != nil {
			return newRev, retryableError{wrapped: fmt.Errorf("dav/draftimap: mark prior deleted: %w", err)}
		}
		if err := sess.Expunge(ctx, MailboxDrafts, priorRev.UID); err != nil {
			return newRev, retryableError{wrapped: fmt.Errorf("dav/draftimap: expunge prior: %w", err)}
		}
	}

	return newRev, nil
}

// Get returns the MIME bytes, attachment hashes, and revision of the
// draft identified by draftID. The wrapper trusts the ref index as
// the source of truth for the revision; FETCH is the only IMAP call.
func (w *Wrapper) Get(ctx context.Context, mailbox, draftID string) ([]byte, []string, Revision, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, Revision{}, err
	}
	if w == nil {
		return nil, nil, Revision{}, errors.New("dav/draftimap: nil wrapper")
	}
	canonMailbox, err := canonicalMailbox(mailbox)
	if err != nil {
		return nil, nil, Revision{}, fmt.Errorf("dav/draftimap: mailbox: %w", err)
	}
	id, err := validateDraftID(draftID)
	if err != nil {
		return nil, nil, Revision{}, err
	}

	current, err := w.readRefs(ctx)
	if err != nil {
		return nil, nil, Revision{}, err
	}
	rec, ok := current[id]
	if !ok {
		return nil, nil, Revision{}, ErrNotFound
	}
	rev, err := parseRevision(rec.Revision)
	if err != nil {
		return nil, nil, Revision{}, err
	}

	sess, err := w.dialer.Dial(ctx, canonMailbox)
	if err != nil {
		return nil, nil, Revision{}, fmt.Errorf("dav/draftimap: dial imap: %w", err)
	}
	defer func() { _ = sess.Close() }()

	body, err := sess.Fetch(ctx, MailboxDrafts, rev.UID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil, Revision{}, ErrNotFound
		}
		return nil, nil, Revision{}, fmt.Errorf("dav/draftimap: fetch: %w", err)
	}
	return body, append([]string(nil), rec.Attachments...), rev, nil
}

// Delete removes the IMAP message and the index entry for draftID,
// then emits one webmail.draft.deleted event.
func (w *Wrapper) Delete(ctx context.Context, mailbox, draftID string) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil {
		return errors.New("dav/draftimap: nil wrapper")
	}
	canonMailbox, err := canonicalMailbox(mailbox)
	if err != nil {
		return fmt.Errorf("dav/draftimap: mailbox: %w", err)
	}
	id, err := validateDraftID(draftID)
	if err != nil {
		return err
	}

	lock := w.lockFor(id)
	if err := store.LockContext(ctx, lock); err != nil {
		return err
	}
	defer lock.Unlock()

	if err := store.LockContext(ctx, &w.refsMu); err != nil {
		return err
	}
	refsLock, err := w.lockRefsExclusive(ctx)
	if err != nil {
		w.refsMu.Unlock()
		return err
	}
	refsLocked := true
	releaseRefs := func() error {
		if !refsLocked {
			return nil
		}
		refsLocked = false
		unlockErr := refsLock.release()
		w.refsMu.Unlock()
		return unlockErr
	}
	defer func() {
		if refsLocked {
			if unlockErr := releaseRefs(); unlockErr != nil && err == nil {
				err = unlockErr
			}
		}
	}()

	current, err := refsLock.read()
	if err != nil {
		return err
	}
	rec, ok := current[id]
	if !ok {
		return ErrNotFound
	}
	rev, err := parseRevision(rec.Revision)
	if err != nil {
		return err
	}

	// A tenant can compact the JSON on disk, so even removing a row can
	// exceed the cap when it is encoded again. Validate before deleting
	// the IMAP message to keep the old index and message together on error.
	delete(current, id)
	body, err := encodeRefsFile(current)
	if err != nil {
		return err
	}

	sess, err := w.dialer.Dial(ctx, canonMailbox)
	if err != nil {
		return fmt.Errorf("dav/draftimap: dial imap: %w", err)
	}
	defer func() { _ = sess.Close() }()

	uv, err := sess.UIDValidity(ctx, MailboxDrafts)
	if err != nil {
		return fmt.Errorf("dav/draftimap: uidvalidity: %w", err)
	}
	if uv == rev.UIDValidity {
		if err := sess.MarkDeleted(ctx, MailboxDrafts, rev.UID); err != nil && !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("dav/draftimap: mark deleted: %w", err)
		}
		if err := sess.Expunge(ctx, MailboxDrafts, rev.UID); err != nil && !errors.Is(err, ErrNotFound) {
			return fmt.Errorf("dav/draftimap: expunge: %w", err)
		}
	}
	// UIDVALIDITY mismatch: the prior IMAP message is unreachable from
	// our index. We still drop the index entry so the panel stops
	// pinning a phantom revision; a cleanup pass reconciles against
	// the live UID list.

	if err := refsLock.replace(body); err != nil {
		return fmt.Errorf("dav/draftimap: persist refs: %w", err)
	}
	if err := releaseRefs(); err != nil {
		return err
	}

	if w.sink != nil {
		w.sink.EmitDraftDeleted(ctx, canonMailbox, DraftPayload{
			TenantID:         w.identity.TenantID,
			DraftID:          id,
			Revision:         rec.Revision,
			AttachmentCount:  len(rec.Attachments),
			AttachmentHashes: append([]string(nil), rec.Attachments...),
			UpdatedAt:        w.now().UTC().Truncate(time.Second),
		})
	}
	return nil
}

// Index returns one DraftSummary per current draft for the composer's
// recents list. Order is updated_at DESC with draft_id ASC tiebreak so
// the panel can paginate by index position without an extra ORDER BY.
// The summary NEVER includes MIME body bytes.
func (w *Wrapper) Index(ctx context.Context, mailbox string) ([]DraftSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if w == nil {
		return nil, errors.New("dav/draftimap: nil wrapper")
	}
	if _, err := canonicalMailbox(mailbox); err != nil {
		return nil, fmt.Errorf("dav/draftimap: mailbox: %w", err)
	}

	current, err := w.readRefs(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]DraftSummary, 0, len(current))
	for id, rec := range current {
		rev, err := parseRevision(rec.Revision)
		if err != nil {
			// Skip corrupt rows; a cleanup pass will reconcile.
			continue
		}
		// Index does NOT FETCH from IMAP: the headers needed for the
		// recents preview are stamped into the ref record itself on
		// every Save, and the body bytes are deliberately excluded.
		out = append(out, DraftSummary{
			DraftID:          id,
			Revision:         rev,
			Subject:          rec.Subject,
			ToPreview:        rec.ToPreview,
			CcPreview:        rec.CcPreview,
			AttachmentCount:  len(rec.Attachments),
			AttachmentHashes: append([]string(nil), rec.Attachments...),
			UpdatedAt:        rec.UpdatedAt,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].DraftID < out[j].DraftID
	})
	return out, nil
}

// validateDraftID enforces the draft_id contract: non-blank, no NULs,
// length under 128 bytes, no control characters or path separators.
// The cap matches the panel composer's UUIDv4 (36 bytes) plus headroom
// for a future identifier scheme.
func validateDraftID(in string) (string, error) {
	v := strings.TrimSpace(in)
	if v == "" {
		return "", fmt.Errorf("%w: draft_id is empty", ErrBadInput)
	}
	if len(v) > 128 {
		return "", fmt.Errorf("%w: draft_id exceeds 128 bytes", ErrBadInput)
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == '/' || r == '\\' || r == ':' {
			return "", fmt.Errorf("%w: draft_id contains unsafe character", ErrBadInput)
		}
	}
	return v, nil
}

// canonicaliseHashes lowercases each hash and dedupes by string match,
// preserving the input order. The function returns ErrBadInput on the
// first malformed entry; the wrapper refuses to half-accept a list.
func canonicaliseHashes(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		h := strings.ToLower(strings.TrimSpace(raw))
		if err := store.ValidateBlobHash(h); err != nil {
			return nil, fmt.Errorf("%w: attachment hash invalid: %v", ErrBadInput, err)
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out, nil
}

// canonicalMailbox is a minimal validator: lowercased, trimmed, must
// look like an address. The wrapper reuses store.canonicalMailboxAddress
// would be ideal but that helper is unexported; we replicate the
// minimal subset (the snapshot path already enforces the strict shape
// upstream).
func canonicalMailbox(mailbox string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(mailbox))
	if v == "" {
		return "", errors.New("mailbox is empty")
	}
	if strings.Count(v, "@") != 1 {
		return "", fmt.Errorf("mailbox %q must be a full address", mailbox)
	}
	local, domain, _ := strings.Cut(v, "@")
	if local == "" || domain == "" {
		return "", fmt.Errorf("mailbox %q must be a full address", mailbox)
	}
	if strings.ContainsAny(v, "\x00\r\n\t /\\:") {
		return "", fmt.Errorf("mailbox %q contains unsafe characters", mailbox)
	}
	return v, nil
}

type draftHeaders struct {
	subject   string
	toPreview string
	ccPreview string
}

// parseDraftHeaders validates the panel-built RFC 5322 envelope
// against the SaveInput values that will be persisted in the refs
// index, then returns bounded preview strings for Index and events.
func parseDraftHeaders(body []byte, draftID string, hashes []string) (draftHeaders, error) {
	msg, err := mail.ReadMessage(bytes.NewReader(body))
	if err != nil {
		return draftHeaders{}, fmt.Errorf("%w: MIME headers invalid: %v", ErrBadInput, err)
	}
	draftIDHeaders := msg.Header[textproto.CanonicalMIMEHeaderKey(HeaderDraftID)]
	if len(draftIDHeaders) != 1 {
		return draftHeaders{}, fmt.Errorf("%w: MIME body must contain exactly one %s header", ErrBadInput, HeaderDraftID)
	}
	headerDraftID := strings.TrimSpace(draftIDHeaders[0])
	if headerDraftID == "" {
		return draftHeaders{}, fmt.Errorf("%w: MIME body missing %s header", ErrBadInput, HeaderDraftID)
	}
	if headerDraftID != draftID {
		return draftHeaders{}, fmt.Errorf("%w: MIME %s header does not match draft_id", ErrBadInput, HeaderDraftID)
	}
	headerHashes, err := canonicaliseHashes(msg.Header[textproto.CanonicalMIMEHeaderKey(HeaderAttachmentSHA)])
	if err != nil {
		return draftHeaders{}, err
	}
	if !slices.Equal(headerHashes, hashes) {
		return draftHeaders{}, fmt.Errorf("%w: MIME attachment headers do not match attachment hashes", ErrBadInput)
	}
	return draftHeaders{
		subject:   trimPreview(msg.Header.Get("Subject")),
		toPreview: trimPreview(msg.Header.Get("To")),
		ccPreview: trimPreview(msg.Header.Get("Cc")),
	}, nil
}

// trimPreview bounds a header value and makes it valid UTF-8 without control
// characters: the panel cannot store an event that carries a NUL.
func trimPreview(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if len(s) <= previewCap {
		return s
	}
	cut := previewCap
	for cut > 0 && !utf8.ValidString(s[:cut]) {
		cut--
	}
	return s[:cut]
}

// retryableError is returned for transient failures (EXPUNGE-prior
// errors, UIDVALIDITY drift, corrupt-prior-revision) that leave the
// draft AT the new revision. Callers check with IsRetryable to decide
// whether to escalate to the user or schedule a sweep.
type retryableError struct {
	wrapped error
}

func (e retryableError) Error() string { return e.wrapped.Error() }
func (e retryableError) Unwrap() error { return e.wrapped }

// IsRetryable reports whether err was returned with the retryable
// classification. The wrapper uses this marker so callers can tell
// "the draft is durably saved, only the cleanup step failed" from
// "the draft is not saved".
func IsRetryable(err error) bool {
	var re retryableError
	return errors.As(err, &re)
}
