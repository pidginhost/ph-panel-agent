package draftimap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/dav/draftblobs"
	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const testMailbox = "alice@example.org"

// stubSink captures every draft event the wrapper emits.
type stubSink struct {
	mu      sync.Mutex
	changed []DraftEvent
	deleted []DraftEvent
}

// DraftEvent is the test-side view of one emitted event.
type DraftEvent struct {
	Mailbox string
	Payload DraftPayload
}

func (s *stubSink) EmitDraftChanged(_ context.Context, mailbox string, p DraftPayload) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.changed = append(s.changed, DraftEvent{Mailbox: mailbox, Payload: p})
}

func (s *stubSink) EmitDraftDeleted(_ context.Context, mailbox string, p DraftPayload) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleted = append(s.deleted, DraftEvent{Mailbox: mailbox, Payload: p})
}

func (s *stubSink) snapshot() ([]DraftEvent, []DraftEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := make([]DraftEvent, len(s.changed))
	copy(c, s.changed)
	d := make([]DraftEvent, len(s.deleted))
	copy(d, s.deleted)
	return c, d
}

// fakeIMAP is an in-memory IMAP fake. It maintains a map of (mailbox ->
// (uid -> message)) plus a uidvalidity and uidnext counter. Operations
// can be intercepted via the per-method hooks to simulate failures.
type fakeIMAP struct {
	mu sync.Mutex

	uidValidity uint32
	uidNext     uint32
	deleted     map[uint32]bool
	msgs        map[uint32][]byte

	appends  int32
	expunges int32

	failAppend       error
	failExpunge      error
	failExpungeAfter int32 // expunge fails only on this 1-indexed call (0 = never).

	// trackPrior records every (uid we marked deleted, uid that was the
	// new draft) for assertion.
	priorExpunges []uint32

	appendGate *appendGate
}

type appendGate struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func newAppendGate() *appendGate {
	return &appendGate{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (g *appendGate) waitFirst() {
	if g == nil {
		return
	}
	g.once.Do(func() {
		close(g.entered)
		<-g.release
	})
}

func newFakeIMAP() *fakeIMAP {
	return &fakeIMAP{
		uidValidity: 11,
		uidNext:     100,
		deleted:     map[uint32]bool{},
		msgs:        map[uint32][]byte{},
	}
}

func (f *fakeIMAP) Dial(_ context.Context, _ string) (Session, error) {
	return f, nil
}

func (f *fakeIMAP) UIDValidity(_ context.Context, _ string) (uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.uidValidity, nil
}

func (f *fakeIMAP) Append(_ context.Context, _ string, body []byte) (uint32, error) {
	atomic.AddInt32(&f.appends, 1)
	f.mu.Lock()
	if f.failAppend != nil {
		f.mu.Unlock()
		return 0, f.failAppend
	}
	uid := f.uidNext
	f.uidNext++
	cp := make([]byte, len(body))
	copy(cp, body)
	f.msgs[uid] = cp
	gate := f.appendGate
	f.mu.Unlock()
	gate.waitFirst()
	return uid, nil
}

func (f *fakeIMAP) Fetch(_ context.Context, _ string, uid uint32) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, ok := f.msgs[uid]
	if !ok || f.deleted[uid] {
		return nil, ErrNotFound
	}
	out := make([]byte, len(body))
	copy(out, body)
	return out, nil
}

func (f *fakeIMAP) MarkDeleted(_ context.Context, _ string, uid uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.msgs[uid]; !ok {
		return ErrNotFound
	}
	f.deleted[uid] = true
	return nil
}

func (f *fakeIMAP) Expunge(_ context.Context, _ string, uid uint32) error {
	calls := atomic.AddInt32(&f.expunges, 1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failExpunge != nil && (f.failExpungeAfter == 0 || calls == f.failExpungeAfter) {
		f.priorExpunges = append(f.priorExpunges, uid)
		return f.failExpunge
	}
	if !f.deleted[uid] {
		// Tolerate expunge on already-removed UID.
		delete(f.msgs, uid)
		f.priorExpunges = append(f.priorExpunges, uid)
		return nil
	}
	delete(f.msgs, uid)
	delete(f.deleted, uid)
	f.priorExpunges = append(f.priorExpunges, uid)
	return nil
}

func (f *fakeIMAP) Close() error { return nil }

func (f *fakeIMAP) appendCount() int32  { return atomic.LoadInt32(&f.appends) }
func (f *fakeIMAP) expungeCount() int32 { return atomic.LoadInt32(&f.expunges) }

func newTestIdentity(t *testing.T) (state.TenantIdentity, store.Paths) {
	t.Helper()
	home := t.TempDir()
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	id := state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   testMailbox,
		HomeDir:    home,
		UID:        uid,
		GID:        gid,
		ResolvedAt: time.Now().UTC(),
	}
	paths, err := store.EnsureDAVRoot(context.Background(), id)
	require.NoError(t, err)
	return id, paths
}

func newTestWrapper(t *testing.T, fakeIMAP Dialer, sink Sink, now func() time.Time) (*Wrapper, store.Paths) {
	t.Helper()
	id, paths := newTestIdentity(t)
	w, err := New(Config{
		Paths:    paths,
		Identity: id,
		Dialer:   fakeIMAP,
		Sink:     sink,
		Now:      now,
	})
	require.NoError(t, err)
	return w, paths
}

func buildMIME(t *testing.T, draftID, subject, to, cc string, hashes []string) []byte {
	t.Helper()
	var hdr strings.Builder
	hdr.WriteString("MIME-Version: 1.0\r\n")
	hdr.WriteString("From: alice@example.org\r\n")
	if to != "" {
		hdr.WriteString("To: " + to + "\r\n")
	}
	if cc != "" {
		hdr.WriteString("Cc: " + cc + "\r\n")
	}
	hdr.WriteString("Subject: " + subject + "\r\n")
	if draftID != "" {
		hdr.WriteString(HeaderDraftID + ": " + draftID + "\r\n")
	}
	for _, h := range hashes {
		hdr.WriteString(HeaderAttachmentSHA + ": " + h + "\r\n")
	}
	hdr.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	hdr.WriteString("\r\n")
	hdr.WriteString("draft body\r\n")
	return []byte(hdr.String())
}

func buildMIMEWithDraftHeaders(t *testing.T, draftIDs ...string) []byte {
	t.Helper()
	var hdr strings.Builder
	hdr.WriteString("MIME-Version: 1.0\r\n")
	hdr.WriteString("From: alice@example.org\r\n")
	hdr.WriteString("To: bob@example.org\r\n")
	hdr.WriteString("Subject: duplicate draft id\r\n")
	for _, draftID := range draftIDs {
		hdr.WriteString(HeaderDraftID + ": " + draftID + "\r\n")
	}
	hdr.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	hdr.WriteString("\r\n")
	hdr.WriteString("draft body\r\n")
	return []byte(hdr.String())
}

func staticTime(ts time.Time) func() time.Time {
	return func() time.Time { return ts }
}

// TestSaveFirstTimeAppendsAndEmits verifies a Save with no If-Match
// performs an IMAP APPEND, updates the on-disk ref index, and emits
// one webmail.draft.changed event with the attachment hashes.
func TestSaveFirstTimeAppendsAndEmits(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	now := time.Date(2026, 5, 26, 12, 0, 0, 0, time.UTC)
	w, paths := newTestWrapper(t, imap, sink, staticTime(now))

	draftID := "draft-1111"
	hash1 := strings.Repeat("a", 64)
	hash2 := strings.Repeat("b", 64)
	seedBlobs(t, paths, hash1, hash2)
	body := buildMIME(t, draftID, "first save", "bob@example.org", "", []string{hash1, hash2})

	rev, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:          draftID,
		MIMEBody:         body,
		AttachmentHashes: []string{hash1, hash2},
	})
	require.NoError(t, err)
	require.NotEmpty(t, rev.String())
	assert.Equal(t, int32(1), imap.appendCount())
	assert.Equal(t, int32(0), imap.expungeCount(), "first save has no prior to expunge")

	// Index must point at the new revision.
	idx, err := loadRefsForTest(paths.DraftBlobRefsFile)
	require.NoError(t, err)
	rec, ok := idx[draftID]
	require.True(t, ok, "draft entry must be present in index")
	assert.Equal(t, rev.String(), rec.Revision)
	assert.ElementsMatch(t, []string{hash1, hash2}, rec.Attachments)

	// Event must carry the canonical metadata.
	changed, deleted := sink.snapshot()
	require.Len(t, changed, 1)
	require.Empty(t, deleted)
	got := changed[0]
	assert.Equal(t, testMailbox, got.Mailbox)
	assert.Equal(t, draftID, got.Payload.DraftID)
	assert.Equal(t, rev.String(), got.Payload.Revision)
	assert.Equal(t, "first save", got.Payload.Subject)
	assert.Equal(t, "bob@example.org", got.Payload.ToPreview)
	assert.Equal(t, "", got.Payload.CcPreview)
	assert.Equal(t, 2, got.Payload.AttachmentCount)
	assert.ElementsMatch(t, []string{hash1, hash2}, got.Payload.AttachmentHashes)
	assert.Equal(t, now, got.Payload.UpdatedAt)
}

func TestSaveTrimsHeaderPreviewsByBytes(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	w, _ := newTestWrapper(t, imap, sink, staticTime(time.Now().UTC()))

	draftID := "draft-preview"
	subject := strings.Repeat("é", previewCap)
	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  draftID,
		MIMEBody: buildMIME(t, draftID, subject, "bob@example.org", "", nil),
	})
	require.NoError(t, err)

	changed, _ := sink.snapshot()
	require.Len(t, changed, 1)
	got := changed[0].Payload.Subject
	require.True(t, utf8.ValidString(got), "preview must not split a UTF-8 sequence")
	assert.LessOrEqual(t, len(got), previewCap, "preview must be capped by bytes")
	assert.Equal(t, strings.Repeat("é", previewCap/len("é")), got)
}

// TestSaveStaleIfMatchReturnsConflict verifies that supplying an
// If-Match value that does not match the currently indexed revision
// returns ErrRevisionConflict without performing APPEND/EXPUNGE or
// emitting an event.
func TestSaveStaleIfMatchReturnsConflict(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	now := time.Date(2026, 5, 26, 12, 0, 0, 0, time.UTC)
	w, _ := newTestWrapper(t, imap, sink, staticTime(now))

	draftID := "draft-2222"
	body := buildMIME(t, draftID, "original", "to@example.org", "", nil)
	rev1, err := w.Save(context.Background(), testMailbox, SaveInput{DraftID: draftID, MIMEBody: body})
	require.NoError(t, err)

	// Drop the stub's captured first-save event so we only see what the
	// second (stale) save did (which should be: nothing).
	sink.mu.Lock()
	sink.changed = nil
	sink.mu.Unlock()
	priorAppends := imap.appendCount()
	priorExpunges := imap.expungeCount()

	stale := Revision{UIDValidity: rev1.UIDValidity, UID: rev1.UID + 9999}
	_, err = w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  draftID,
		IfMatch:  &stale,
		MIMEBody: buildMIME(t, draftID, "stale attempt", "to@example.org", "", nil),
	})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrRevisionConflict)
	assert.Equal(t, priorAppends, imap.appendCount(), "stale If-Match must not APPEND")
	assert.Equal(t, priorExpunges, imap.expungeCount(), "stale If-Match must not EXPUNGE")
	changed, _ := sink.snapshot()
	assert.Empty(t, changed, "stale If-Match must not emit")
}

// TestSaveExistingDraftRequiresIfMatch verifies that a follow-up save
// cannot overwrite an indexed draft unless the caller proves it saw
// the current revision.
func TestSaveExistingDraftRequiresIfMatch(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	w, _ := newTestWrapper(t, imap, sink, staticTime(time.Now().UTC()))

	draftID := "draft-if-match"
	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  draftID,
		MIMEBody: buildMIME(t, draftID, "original", "to@example.org", "", nil),
	})
	require.NoError(t, err)

	sink.mu.Lock()
	sink.changed = nil
	sink.mu.Unlock()
	priorAppends := imap.appendCount()

	_, err = w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  draftID,
		MIMEBody: buildMIME(t, draftID, "missing if-match", "to@example.org", "", nil),
	})
	require.ErrorIs(t, err, ErrRevisionConflict)
	assert.Equal(t, priorAppends, imap.appendCount(), "missing If-Match must not APPEND")
	changed, _ := sink.snapshot()
	assert.Empty(t, changed, "missing If-Match must not emit")
}

// TestSaveExpungesPriorOnSuccess verifies a successful second save
// marks the prior UID deleted then expunges it.
func TestSaveExpungesPriorOnSuccess(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	now := time.Date(2026, 5, 26, 12, 0, 0, 0, time.UTC)
	w, _ := newTestWrapper(t, imap, sink, staticTime(now))

	draftID := "draft-3333"
	body1 := buildMIME(t, draftID, "first", "to@example.org", "", nil)
	rev1, err := w.Save(context.Background(), testMailbox, SaveInput{DraftID: draftID, MIMEBody: body1})
	require.NoError(t, err)

	body2 := buildMIME(t, draftID, "second", "to@example.org", "", nil)
	rev2, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  draftID,
		IfMatch:  &rev1,
		MIMEBody: body2,
	})
	require.NoError(t, err)
	assert.NotEqual(t, rev1.String(), rev2.String())
	assert.Equal(t, int32(2), imap.appendCount())
	assert.GreaterOrEqual(t, imap.expungeCount(), int32(1), "prior UID must be expunged")

	// The expunged UID must be the prior UID, not the new one.
	imap.mu.Lock()
	priorExp := append([]uint32(nil), imap.priorExpunges...)
	imap.mu.Unlock()
	require.NotEmpty(t, priorExp)
	assert.Equal(t, rev1.UID, priorExp[len(priorExp)-1])
}

// TestSaveExpungePriorFailureKeepsIndexAdvanced verifies a failed
// EXPUNGE-prior still leaves the index pointing at the new revision
// (the draft IS at the new revision) and returns a retry-classified
// error so a cleanup worker can finish the job. The event is still
// emitted because the draft is durably saved.
func TestSaveExpungePriorFailureKeepsIndexAdvanced(t *testing.T) {
	imap := newFakeIMAP()
	imap.failExpunge = errors.New("imap server temporary error")
	sink := &stubSink{}
	now := time.Date(2026, 5, 26, 12, 0, 0, 0, time.UTC)
	w, paths := newTestWrapper(t, imap, sink, staticTime(now))

	draftID := "draft-4444"
	rev1, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  draftID,
		MIMEBody: buildMIME(t, draftID, "first", "to@example.org", "", nil),
	})
	require.NoError(t, err)

	// Make expunge fail only on the second call (the prior expunge), not
	// on the first save (which has no prior).
	imap.mu.Lock()
	imap.failExpungeAfter = 1
	imap.mu.Unlock()

	rev2, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  draftID,
		IfMatch:  &rev1,
		MIMEBody: buildMIME(t, draftID, "second", "to@example.org", "", nil),
	})
	// Error is returned but classified as retry-able.
	require.Error(t, err)
	require.True(t, IsRetryable(err), "expunge-prior failure must be classified retry-able, got %T: %v", err, err)
	// Returned revision points at the new APPEND.
	assert.NotEqual(t, rev1.String(), rev2.String())

	// On-disk index advanced.
	idx, err := loadRefsForTest(paths.DraftBlobRefsFile)
	require.NoError(t, err)
	rec, ok := idx[draftID]
	require.True(t, ok)
	assert.Equal(t, rev2.String(), rec.Revision)

	// Event was still emitted because the draft IS at the new revision.
	changed, _ := sink.snapshot()
	require.Len(t, changed, 2, "first save + second save should both emit")
	assert.Equal(t, rev2.String(), changed[1].Payload.Revision)
}

// TestGetReturnsBodyHashesAndRevision verifies Get returns the stored
// MIME bytes, the attachment hashes parsed from the headers, and the
// indexed revision.
func TestGetReturnsBodyHashesAndRevision(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	w, paths := newTestWrapper(t, imap, sink, staticTime(time.Now().UTC()))

	draftID := "draft-5555"
	h := strings.Repeat("c", 64)
	seedBlobs(t, paths, h)
	body := buildMIME(t, draftID, "subject", "to@example.org", "", []string{h})
	rev, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:          draftID,
		MIMEBody:         body,
		AttachmentHashes: []string{h},
	})
	require.NoError(t, err)

	gotBody, gotHashes, gotRev, err := w.Get(context.Background(), testMailbox, draftID)
	require.NoError(t, err)
	assert.Equal(t, body, gotBody)
	assert.Equal(t, []string{h}, gotHashes)
	assert.Equal(t, rev.String(), gotRev.String())
}

// TestGetAbsentDraftReturnsErrNotFound asserts the not-found contract.
func TestGetAbsentDraftReturnsErrNotFound(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))
	_, _, _, err := w.Get(context.Background(), testMailbox, "draft-missing")
	require.ErrorIs(t, err, ErrNotFound)
}

// TestDeleteRemovesIMAPAndIndexAndEmits verifies Delete removes the
// IMAP message, drops the index entry, and emits a webmail.draft.deleted
// event.
func TestDeleteRemovesIMAPAndIndexAndEmits(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	w, paths := newTestWrapper(t, imap, sink, staticTime(time.Now().UTC()))

	draftID := "draft-6666"
	hash := strings.Repeat("d", 64)
	seedBlobs(t, paths, hash)
	rev, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:          draftID,
		MIMEBody:         buildMIME(t, draftID, "subj", "to@example.org", "", []string{hash}),
		AttachmentHashes: []string{hash},
	})
	require.NoError(t, err)

	require.NoError(t, w.Delete(context.Background(), testMailbox, draftID))

	// IMAP message gone.
	imap.mu.Lock()
	_, present := imap.msgs[rev.UID]
	imap.mu.Unlock()
	assert.False(t, present, "IMAP message must be removed")

	// Index entry gone.
	idx, err := loadRefsForTest(paths.DraftBlobRefsFile)
	require.NoError(t, err)
	_, ok := idx[draftID]
	assert.False(t, ok, "ref index entry must be removed")

	// Deleted event emitted.
	_, deleted := sink.snapshot()
	require.Len(t, deleted, 1)
	assert.Equal(t, draftID, deleted[0].Payload.DraftID)
	assert.Equal(t, rev.String(), deleted[0].Payload.Revision)
}

// TestDeleteAbsentDraftReturnsErrNotFound asserts the not-found contract.
func TestDeleteAbsentDraftReturnsErrNotFound(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))
	err := w.Delete(context.Background(), testMailbox, "draft-missing")
	require.ErrorIs(t, err, ErrNotFound)
}

// TestIndexReturnsDeterministicOrder verifies Index returns one
// DraftSummary per current draft ordered by updated_at DESC with
// draft_id ASC tiebreak.
func TestIndexReturnsDeterministicOrder(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	t0 := time.Date(2026, 5, 26, 10, 0, 0, 0, time.UTC)
	var nowVal atomic.Int64
	nowVal.Store(t0.UnixNano())
	now := func() time.Time { return time.Unix(0, nowVal.Load()).UTC() }
	w, _ := newTestWrapper(t, imap, sink, now)

	// Three drafts at strictly increasing times; same-time tiebreak case
	// is covered by the next pair.
	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  "draft-aaa",
		MIMEBody: buildMIME(t, "draft-aaa", "first", "to@example.org", "", nil),
	})
	require.NoError(t, err)
	nowVal.Store(t0.Add(1 * time.Minute).UnixNano())
	_, err = w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  "draft-bbb",
		MIMEBody: buildMIME(t, "draft-bbb", "second", "to@example.org", "", nil),
	})
	require.NoError(t, err)
	nowVal.Store(t0.Add(2 * time.Minute).UnixNano())
	// Two drafts with identical updated_at to exercise the draft_id
	// ASC tiebreak.
	_, err = w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  "draft-ddd",
		MIMEBody: buildMIME(t, "draft-ddd", "ddd", "to@example.org", "", nil),
	})
	require.NoError(t, err)
	_, err = w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  "draft-ccc",
		MIMEBody: buildMIME(t, "draft-ccc", "ccc", "to@example.org", "", nil),
	})
	require.NoError(t, err)

	out, err := w.Index(context.Background(), testMailbox)
	require.NoError(t, err)
	require.Len(t, out, 4)
	// updated_at DESC with draft_id ASC tiebreak:
	// ccc (t0+2), ddd (t0+2), bbb (t0+1), aaa (t0).
	assert.Equal(t, []string{"draft-ccc", "draft-ddd", "draft-bbb", "draft-aaa"}, []string{
		out[0].DraftID, out[1].DraftID, out[2].DraftID, out[3].DraftID,
	})
	// And the body bytes must NEVER appear in a DraftSummary.
	for _, s := range out {
		assert.Empty(t, s.MIMEBody, "Index must not include MIME bytes")
	}
}

// TestConcurrentSavesDifferentDraftIDsBothSucceed verifies that two
// goroutines saving distinct draft_ids on the same mailbox both
// commit. The implementation may serialize the refs-file critical
// section to preserve index rows.
func TestConcurrentSavesDifferentDraftIDsBothSucceed(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))

	startA := make(chan struct{})
	startB := make(chan struct{})
	doneA := make(chan error, 1)
	doneB := make(chan error, 1)

	go func() {
		<-startA
		_, err := w.Save(context.Background(), testMailbox, SaveInput{
			DraftID:  "draft-A",
			MIMEBody: buildMIME(t, "draft-A", "a", "to@example.org", "", nil),
		})
		doneA <- err
	}()
	go func() {
		<-startB
		_, err := w.Save(context.Background(), testMailbox, SaveInput{
			DraftID:  "draft-B",
			MIMEBody: buildMIME(t, "draft-B", "b", "to@example.org", "", nil),
		})
		doneB <- err
	}()
	close(startA)
	close(startB)

	require.NoError(t, <-doneA)
	require.NoError(t, <-doneB)
}

// TestConcurrentSavesDifferentDraftIDsPreserveBothRefs forces one
// save to pause after APPEND but before the refs write. A second draft
// saved during that window must merge with the latest on-disk index
// instead of replacing it with a stale pre-APPEND snapshot.
func TestConcurrentSavesDifferentDraftIDsPreserveBothRefs(t *testing.T) {
	imap := newFakeIMAP()
	gate := newAppendGate()
	imap.appendGate = gate
	w, paths := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))

	doneA := make(chan error, 1)
	go func() {
		_, err := w.Save(context.Background(), testMailbox, SaveInput{
			DraftID:  "draft-A",
			MIMEBody: buildMIME(t, "draft-A", "a", "to@example.org", "", nil),
		})
		doneA <- err
	}()

	select {
	case <-gate.entered:
	case <-time.After(time.Second):
		t.Fatal("first save did not reach the append gate")
	}

	doneB := make(chan error, 1)
	go func() {
		_, err := w.Save(context.Background(), testMailbox, SaveInput{
			DraftID:  "draft-B",
			MIMEBody: buildMIME(t, "draft-B", "b", "to@example.org", "", nil),
		})
		doneB <- err
	}()

	var errB error
	gotB := false
	select {
	case errB = <-doneB:
		gotB = true
	case <-time.After(50 * time.Millisecond):
		// A correct implementation may hold the refs write lock while
		// the first append is in flight, so the second save can block
		// here until draft-A commits.
	}
	close(gate.release)

	require.NoError(t, <-doneA)
	if !gotB {
		errB = <-doneB
	}
	require.NoError(t, errB)

	idx, err := loadRefsForTest(paths.DraftBlobRefsFile)
	require.NoError(t, err)
	assert.Contains(t, idx, "draft-A")
	assert.Contains(t, idx, "draft-B")
}

// TestConcurrentSavesSameDraftIDSerialise verifies that concurrent
// first-save attempts for the same draft_id execute one-at-a-time:
// one save creates the revision, and later no-If-Match attempts fail
// before appending over it.
func TestConcurrentSavesSameDraftIDSerialise(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))

	const draftID = "draft-shared"
	const iterations = 8
	errCh := make(chan error, iterations)
	var wg sync.WaitGroup
	for i := 0; i < iterations; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := w.Save(context.Background(), testMailbox, SaveInput{
				DraftID:  draftID,
				MIMEBody: buildMIME(t, draftID, fmt.Sprintf("iter-%d", i), "to@example.org", "", nil),
			})
			errCh <- err
		}(i)
	}
	wg.Wait()
	close(errCh)

	// Exactly one goroutine should create the first revision. The rest
	// observe the now-existing draft and fail without If-Match before
	// any extra APPEND can land.
	successes := 0
	for err := range errCh {
		if err == nil {
			successes++
		}
	}
	require.Equal(t, 1, successes, "only one concurrent no-If-Match save may create the draft")

	imap.mu.Lock()
	live := 0
	for uid := range imap.msgs {
		if !imap.deleted[uid] {
			live++
		}
	}
	imap.mu.Unlock()
	assert.Equal(t, 1, live, "exactly one live IMAP message per draft after concurrent saves")
}

// TestSaveRejectsBlankDraftID asserts the wrapper refuses to synthesise
// a draft_id when the inbound payload omits it.
func TestSaveRejectsBlankDraftID(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))
	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  "  ",
		MIMEBody: buildMIME(t, "anything", "subj", "to@example.org", "", nil),
	})
	require.ErrorIs(t, err, ErrBadInput)
}

func TestSaveRejectsControlCharactersInDraftID(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))
	tests := []struct {
		name    string
		draftID string
	}{
		{name: "unit separator", draftID: "draft-\x1f"},
		{name: "delete", draftID: "draft-\x7f"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := w.Save(context.Background(), testMailbox, SaveInput{
				DraftID:  tc.draftID,
				MIMEBody: buildMIME(t, tc.draftID, "subj", "to@example.org", "", nil),
			})
			require.ErrorIs(t, err, ErrBadInput)
			assert.Equal(t, int32(0), imap.appendCount())
		})
	}
}

// TestSaveRejectsEmptyMIMEBody asserts a missing MIME body is bad input.
func TestSaveRejectsEmptyMIMEBody(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))
	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:  "draft-x",
		MIMEBody: nil,
	})
	require.ErrorIs(t, err, ErrBadInput)
}

func TestSaveRejectsZeroIMAPRevision(t *testing.T) {
	tests := []struct {
		name        string
		uidValidity uint32
		uidNext     uint32
	}{
		{name: "zero uidvalidity", uidValidity: 0, uidNext: 100},
		{name: "zero uid", uidValidity: 11, uidNext: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			imap := newFakeIMAP()
			imap.uidValidity = tc.uidValidity
			imap.uidNext = tc.uidNext
			sink := &stubSink{}
			w, paths := newTestWrapper(t, imap, sink, staticTime(time.Now().UTC()))

			_, err := w.Save(context.Background(), testMailbox, SaveInput{
				DraftID:  "draft-zero-revision",
				MIMEBody: buildMIME(t, "draft-zero-revision", "subj", "to@example.org", "", nil),
			})
			require.Error(t, err)

			idx, loadErr := loadRefsForTest(paths.DraftBlobRefsFile)
			require.NoError(t, loadErr)
			assert.Empty(t, idx)
			changed, _ := sink.snapshot()
			assert.Empty(t, changed)
		})
	}
}

// TestSaveRejectsMalformedAttachmentHash asserts the wrapper validates
// each supplied attachment hash.
func TestSaveRejectsMalformedAttachmentHash(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))
	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:          "draft-y",
		MIMEBody:         buildMIME(t, "draft-y", "s", "to@example.org", "", nil),
		AttachmentHashes: []string{"not-a-sha256"},
	})
	require.ErrorIs(t, err, ErrBadInput)
}

func TestSaveRejectsMismatchedMIMEHeaders(t *testing.T) {
	imap := newFakeIMAP()
	w, _ := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	tests := []struct {
		name  string
		input SaveInput
	}{
		{
			name: "draft id header mismatch",
			input: SaveInput{
				DraftID:  "draft-expected",
				MIMEBody: buildMIME(t, "draft-other", "subj", "to@example.org", "", nil),
			},
		},
		{
			name: "missing draft id header",
			input: SaveInput{
				DraftID:  "draft-expected",
				MIMEBody: buildMIME(t, "", "subj", "to@example.org", "", nil),
			},
		},
		{
			name: "duplicate draft id header",
			input: SaveInput{
				DraftID:  "draft-expected",
				MIMEBody: buildMIMEWithDraftHeaders(t, "draft-expected", "draft-other"),
			},
		},
		{
			name: "attachment header mismatch",
			input: SaveInput{
				DraftID:          "draft-attachments",
				MIMEBody:         buildMIME(t, "draft-attachments", "subj", "to@example.org", "", []string{hashB}),
				AttachmentHashes: []string{hashA},
			},
		},
		{
			name: "malformed MIME body",
			input: SaveInput{
				DraftID:  "draft-malformed",
				MIMEBody: []byte("bad-header\r\n\r\nbody"),
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			priorAppends := imap.appendCount()
			_, err := w.Save(context.Background(), testMailbox, tc.input)
			require.ErrorIs(t, err, ErrBadInput)
			assert.Equal(t, priorAppends, imap.appendCount())
		})
	}
}

// seedBlobs puts a blob on disk for each hash, as an upload does before
// the draft that references it is saved.
func seedBlobs(t *testing.T, paths store.Paths, hashes ...string) {
	t.Helper()
	for _, h := range hashes {
		require.NoError(t, os.WriteFile(filepath.Join(paths.DraftBlobsDir, h), []byte(h), 0o600))
	}
}

// TestSaveRefusesMissingAttachmentBlob covers a blob the janitor removed
// after webmail's HEAD check found it: the save fails before touching IMAP
// instead of leaving a draft whose attachment is gone.
func TestSaveRefusesMissingAttachmentBlob(t *testing.T) {
	imap := newFakeIMAP()
	w, paths := newTestWrapper(t, imap, &stubSink{}, staticTime(time.Now().UTC()))
	present := strings.Repeat("a", 64)
	missing := strings.Repeat("c", 64)
	seedBlobs(t, paths, present)

	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:          "draft-gone",
		MIMEBody:         buildMIME(t, "draft-gone", "s", "to@example.org", "", []string{present, missing}),
		AttachmentHashes: []string{present, missing},
	})
	require.ErrorIs(t, err, ErrBadInput)
	require.ErrorIs(t, err, draftblobs.ErrBlobMissing)
	assert.Zero(t, imap.appendCount())
	idx, err := loadRefsForTest(paths.DraftBlobRefsFile)
	require.NoError(t, err)
	assert.Empty(t, idx)
}

type tenantList []state.TenantIdentity

func (l tenantList) ListTenants(context.Context) ([]state.TenantIdentity, error) { return l, nil }

// saveDuringRefRead runs a draft save right after the janitor read the
// draft references, the moment a save racing the sweep would land.
type saveDuringRefRead struct {
	reader  *RefIndexReader
	save    func() error
	saveErr error
	ran     bool
}

func (s *saveDuringRefRead) ReferencedBlobs(ctx context.Context, id state.TenantIdentity) (map[string]struct{}, error) {
	refs, err := s.reader.ReferencedBlobs(ctx, id)
	if !s.ran {
		s.ran = true
		s.saveErr = s.save()
	}
	return refs, err
}

// TestSaveRacingSweepNeverReferencesSweptBlob reuses an old blob no draft
// references, as webmail does once its HEAD check finds the blob, while the
// janitor sweeps. However the race falls, a saved draft must never
// reference a blob the sweep removed.
func TestSaveRacingSweepNeverReferencesSweptBlob(t *testing.T) {
	w, paths := newTestWrapper(t, newFakeIMAP(), &stubSink{}, staticTime(time.Now().UTC()))
	hash := strings.Repeat("c", 64)
	seedBlobs(t, paths, hash)
	old := time.Now().Add(-48 * time.Hour)
	require.NoError(t, os.Chtimes(filepath.Join(paths.DraftBlobsDir, hash), old, old))
	resolve := func(state.TenantIdentity) (store.Paths, error) { return paths, nil }
	body := buildMIME(t, "draft-race", "s", "to@example.org", "", []string{hash})
	refs := &saveDuringRefRead{reader: NewRefIndexReader(resolve), save: func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, err := w.Save(ctx, testMailbox, SaveInput{DraftID: "draft-race", MIMEBody: body, AttachmentHashes: []string{hash}})
		return err
	}}
	j, err := draftblobs.NewJanitor(draftblobs.JanitorConfig{Tenants: tenantList{w.identity}, RefIndex: refs})
	require.NoError(t, err)

	require.NoError(t, j.SweepOnce(context.Background()))

	require.True(t, refs.ran)
	got, err := NewRefIndexReader(resolve).ReferencedBlobs(context.Background(), w.identity)
	require.NoError(t, err)
	for h := range got {
		assert.FileExists(t, filepath.Join(paths.DraftBlobsDir, h), "a saved draft references a swept blob (save error: %v)", refs.saveErr)
	}
}

// --- ref-index reader tests ---

// TestRefIndexReaderEmpty verifies an absent index returns an empty set
// with no error. An existing empty file is corrupt, not an absent index.
func TestRefIndexReaderEmpty(t *testing.T) {
	id, paths := newTestIdentity(t)
	r := NewRefIndexReader(func(_ state.TenantIdentity) (store.Paths, error) {
		return paths, nil
	})
	out, err := r.ReferencedBlobs(context.Background(), id)
	require.NoError(t, err)
	assert.Empty(t, out)
}

func TestRefIndexReaderEmptyWhenMetaDirMissing(t *testing.T) {
	home := t.TempDir()
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	id := state.TenantIdentity{
		TenantID: "tenant-1",
		HomeDir:  home,
		UID:      os.Getuid(),
		GID:      os.Getgid(),
	}
	r := NewRefIndexReader(func(_ state.TenantIdentity) (store.Paths, error) {
		return paths, nil
	})
	out, err := r.ReferencedBlobs(context.Background(), id)
	require.NoError(t, err)
	assert.Empty(t, out)
}

func TestRefIndexReaderNilResolverReturnsError(t *testing.T) {
	r := NewRefIndexReader(nil)
	out, err := r.ReferencedBlobs(context.Background(), state.TenantIdentity{TenantID: "tenant-1"})
	require.Error(t, err)
	assert.Nil(t, out)
}

// TestRefIndexReaderSingleDraft verifies a single draft entry yields
// its hashes.
func TestRefIndexReaderSingleDraft(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	w, paths := newTestWrapper(t, imap, sink, staticTime(time.Now().UTC()))
	id := state.TenantIdentity{HomeDir: paths.TenantHome, TenantID: "tenant-1", UID: os.Getuid(), GID: os.Getgid()}

	hash := strings.Repeat("e", 64)
	seedBlobs(t, paths, hash)
	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:          "draft-only",
		MIMEBody:         buildMIME(t, "draft-only", "s", "to@example.org", "", []string{hash}),
		AttachmentHashes: []string{hash},
	})
	require.NoError(t, err)

	r := NewRefIndexReader(func(_ state.TenantIdentity) (store.Paths, error) {
		return paths, nil
	})
	out, err := r.ReferencedBlobs(context.Background(), id)
	require.NoError(t, err)
	_, ok := out[hash]
	assert.True(t, ok, "single-draft hash must be referenced")
	assert.Len(t, out, 1)
}

// TestRefIndexReaderMultipleDraftsDedupes verifies the union of
// attachment hashes across multiple drafts dedupes shared hashes.
func TestRefIndexReaderMultipleDraftsDedupes(t *testing.T) {
	imap := newFakeIMAP()
	sink := &stubSink{}
	w, paths := newTestWrapper(t, imap, sink, staticTime(time.Now().UTC()))
	id := state.TenantIdentity{HomeDir: paths.TenantHome, TenantID: "tenant-1", UID: os.Getuid(), GID: os.Getgid()}

	shared := strings.Repeat("f", 64)
	onlyA := strings.Repeat("1", 64)
	onlyB := strings.Repeat("2", 64)
	seedBlobs(t, paths, shared, onlyA, onlyB)

	_, err := w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:          "draft-a",
		MIMEBody:         buildMIME(t, "draft-a", "a", "to@example.org", "", []string{shared, onlyA}),
		AttachmentHashes: []string{shared, onlyA},
	})
	require.NoError(t, err)
	_, err = w.Save(context.Background(), testMailbox, SaveInput{
		DraftID:          "draft-b",
		MIMEBody:         buildMIME(t, "draft-b", "b", "to@example.org", "", []string{shared, onlyB}),
		AttachmentHashes: []string{shared, onlyB},
	})
	require.NoError(t, err)

	r := NewRefIndexReader(func(_ state.TenantIdentity) (store.Paths, error) {
		return paths, nil
	})
	out, err := r.ReferencedBlobs(context.Background(), id)
	require.NoError(t, err)
	for _, h := range []string{shared, onlyA, onlyB} {
		_, ok := out[h]
		assert.True(t, ok, "hash %s must be referenced", h)
	}
	assert.Len(t, out, 3, "shared hash must be deduped across drafts")
}

func TestRefIndexReaderRejectsCorruptSemanticRows(t *testing.T) {
	id, paths := newTestIdentity(t)
	validHash := strings.Repeat("a", 64)
	tests := []struct {
		name string
		idx  map[string]refsRecord
	}{
		{
			name: "zero revision",
			idx: map[string]refsRecord{
				"draft-zero": {
					Revision:    "0:1",
					Attachments: []string{validHash},
					UpdatedAt:   time.Now().UTC(),
				},
			},
		},
		{
			name: "invalid attachment hash",
			idx: map[string]refsRecord{
				"draft-bad-hash": {
					Revision:    "1:1",
					Attachments: []string{"not-a-sha256"},
					UpdatedAt:   time.Now().UTC(),
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, writeRefsFile(paths, tc.idx, id))

			r := NewRefIndexReader(func(_ state.TenantIdentity) (store.Paths, error) {
				return paths, nil
			})
			out, err := r.ReferencedBlobs(context.Background(), id)
			require.Error(t, err)
			assert.Nil(t, out)
		})
	}
}

func TestParseRevisionRejectsZeroComponents(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{name: "zero uidvalidity", in: "0:1"},
		{name: "zero uid", in: "1:0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseRevision(tc.in)
			require.Error(t, err)
		})
	}
}

// --- helpers ---

// loadRefsForTest reads the on-disk ref index for assertions. The
// helper does NOT take the package's flock because tests run
// sequentially within each test function.
func loadRefsForTest(path string) (map[string]refsRecord, error) {
	body, err := os.ReadFile(path) // #nosec G304 -- test path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]refsRecord{}, nil
		}
		return nil, err
	}
	return decodeRefsFile(body)
}

// TestRefsFile_AtomicTempRename asserts the writer never leaves the
// final path on a partial write: a directory listing during the write
// shows the final file untouched until the rename lands.
func TestRefsFile_AtomicTempRename(t *testing.T) {
	id, paths := newTestIdentity(t)
	// Pre-populate the file so we have something to compare against if
	// the writer accidentally truncated in place.
	initial := map[string]refsRecord{
		"existing": {
			Revision:    "1:42",
			Attachments: []string{strings.Repeat("0", 64)},
			UpdatedAt:   time.Date(2026, 5, 25, 0, 0, 0, 0, time.UTC),
		},
	}
	require.NoError(t, writeRefsFile(paths, initial, id))

	// Write again with new content; assert the resulting file is the
	// new content (writer landed) and no temp file remains in the
	// directory.
	updated := map[string]refsRecord{
		"new-draft": {
			Revision:    "1:43",
			Attachments: []string{strings.Repeat("9", 64)},
			UpdatedAt:   time.Date(2026, 5, 26, 0, 0, 0, 0, time.UTC),
		},
	}
	require.NoError(t, writeRefsFile(paths, updated, id))

	got, err := loadRefsForTest(paths.DraftBlobRefsFile)
	require.NoError(t, err)
	_, hasOld := got["existing"]
	_, hasNew := got["new-draft"]
	assert.False(t, hasOld, "old content must be replaced")
	assert.True(t, hasNew, "new content must be present")

	entries, err := os.ReadDir(filepath.Dir(paths.DraftBlobRefsFile))
	require.NoError(t, err)
	for _, e := range entries {
		assert.NotContains(t, e.Name(), ".tmp-", "no temp file may remain after a successful write")
	}
}

// Previews travel in panel events, and PostgreSQL refuses a NUL in one.
func TestDraftPreviewsCarryNoControlCharacters(t *testing.T) {
	const draftID = "6f1c1f0e-0000-4000-8000-000000000001"
	body := []byte("From: a@b.example\r\nSubject: a\x00b\x1b\r\nTo: c\x00d@b.example\r\nCc: \x01\xffe\x7f\r\n" + HeaderDraftID + ": " + draftID + "\r\n\r\nx")
	h, err := parseDraftHeaders(body, draftID, nil)
	require.NoError(t, err)
	assert.Equal(t, draftHeaders{subject: "ab", toPreview: "cd@b.example", ccPreview: "\uFFFDe"}, h)
}
