package recipient

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	panelv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/panel/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/control"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/emitter"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// stubSink captures every EmitRecipient call the recorder makes so
// assertions can inspect what would have been sent to the panel.
type stubSink struct {
	mu     sync.Mutex
	events []EmittedRecipient
}

func (s *stubSink) EmitRecipient(_ context.Context, mailbox string, obs Observation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, EmittedRecipient{Mailbox: mailbox, Observation: obs})
}

func (s *stubSink) snapshot() []EmittedRecipient {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]EmittedRecipient, len(s.events))
	copy(out, s.events)
	return out
}

// EmittedRecipient is the test-side view of one EmitRecipient call.
type EmittedRecipient struct {
	Mailbox     string
	Observation Observation
}

func newTestIdentity(t *testing.T, home string) state.TenantIdentity {
	t.Helper()
	uid := os.Getuid()
	if uid == 0 {
		uid = 1
	}
	gid := os.Getgid()
	if gid == 0 {
		gid = 1
	}
	return state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice",
		HomeDir:    home,
		UID:        uid,
		GID:        gid,
		ResolvedAt: time.Now().UTC(),
	}
}

func ensureRoot(t *testing.T, home string) (store.Paths, state.TenantIdentity) {
	t.Helper()
	id := newTestIdentity(t, home)
	paths, err := store.EnsureDAVRoot(context.Background(), id)
	require.NoError(t, err)
	return paths, id
}

func newRecorder(t *testing.T, sink Sink, now func() time.Time) (*Recorder, store.Paths, state.TenantIdentity) {
	t.Helper()
	home := t.TempDir()
	paths, id := ensureRoot(t, home)
	rec, err := New(Config{
		Paths:    paths,
		Identity: id,
		Sink:     sink,
		Now:      now,
	})
	require.NoError(t, err)
	return rec, paths, id
}

func readHistory(t *testing.T, path string) []map[string]any {
	t.Helper()
	body, err := os.ReadFile(path) // #nosec G304 -- test
	require.NoError(t, err)
	var rows []map[string]any
	for _, line := range strings.Split(strings.TrimRight(string(body), "\n"), "\n") {
		if line == "" {
			continue
		}
		var row map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &row))
		rows = append(rows, row)
	}
	return rows
}

func TestRecordCapturesToAndCcDropsBcc(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org", Name: "Bob"}},
		Cc:      []Address{{Email: "carol@example.org", Name: "Carol"}},
		Bcc:     []Address{{Email: "dave@example.org", Name: "Dave"}},
	})
	require.NoError(t, err)

	gotEmails := make([]string, 0, len(obs))
	for _, o := range obs {
		gotEmails = append(gotEmails, o.EmailLower)
	}
	assert.ElementsMatch(t, []string{"bob@example.org", "carol@example.org"}, gotEmails)
	assert.NotContains(t, gotEmails, "dave@example.org")

	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 2)
	for _, row := range rows {
		assert.NotEqual(t, "dave@example.org", row["email_lower"])
	}
	for _, ev := range sink.snapshot() {
		assert.NotEqual(t, "dave@example.org", ev.Observation.EmailLower)
	}
}

func TestRecordFirstTimeRecipientWritesHitCountOne(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org", Name: "Bob"}},
	})
	require.NoError(t, err)
	require.Len(t, obs, 1)
	assert.Equal(t, uint64(1), obs[0].HitCount)
	assert.Equal(t, "Bob", obs[0].DisplayName)
	assert.Equal(t, fixed, obs[0].LastSeenAt)

	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 1)
	assert.Equal(t, "bob@example.org", rows[0]["email_lower"])
	assert.Equal(t, "Bob", rows[0]["display_name"])
	assert.Equal(t, float64(1), rows[0]["hit_count"])
	assert.Equal(t, fixed.Format(time.RFC3339), rows[0]["last_seen_at"])

	events := sink.snapshot()
	require.Len(t, events, 1)
	assert.Equal(t, "alice@example.org", events[0].Mailbox)
	assert.Equal(t, "bob@example.org", events[0].Observation.EmailLower)
	assert.Equal(t, uint64(1), events[0].Observation.HitCount)
}

func TestRecordSecondTimeBumpsHitCountAndUpdatesDisplayName(t *testing.T) {
	sink := &stubSink{}
	first := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	second := first.Add(3 * time.Hour)
	clock := first
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return clock })

	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "Bob@Example.org", Name: "Bob"}},
	})
	require.NoError(t, err)

	clock = second
	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org", Name: "Robert"}},
	})
	require.NoError(t, err)
	require.Len(t, obs, 1)
	assert.Equal(t, uint64(2), obs[0].HitCount)
	assert.Equal(t, "Robert", obs[0].DisplayName)
	assert.Equal(t, second, obs[0].LastSeenAt)

	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 2, "history is append-only: both observations on disk")
	last := rows[len(rows)-1]
	assert.Equal(t, "bob@example.org", last["email_lower"])
	assert.Equal(t, float64(2), last["hit_count"])
	assert.Equal(t, "Robert", last["display_name"])
	assert.Equal(t, second.Format(time.RFC3339), last["last_seen_at"])

	events := sink.snapshot()
	require.Len(t, events, 2)
	assert.Equal(t, uint64(2), events[1].Observation.HitCount)
}

func TestRecordKeepsExistingDisplayNameWhenSubmissionOmitsOne(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org", Name: "Bob"}},
	})
	require.NoError(t, err)
	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.NoError(t, err)
	require.Len(t, obs, 1)
	assert.Equal(t, "Bob", obs[0].DisplayName, "blank submission name keeps prior name")
}

func TestRecordDedupesPerMessageEmitsOnePerUniqueAddress(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To: []Address{
			{Email: "bob@example.org", Name: "Bob"},
			{Email: "Bob@Example.ORG", Name: "Bob Senior"},
		},
		Cc: []Address{
			{Email: "bob@example.org", Name: "Bobby"},
			{Email: "carol@example.org", Name: "Carol"},
		},
	})
	require.NoError(t, err)
	gotEmails := make([]string, 0, len(obs))
	for _, o := range obs {
		gotEmails = append(gotEmails, o.EmailLower)
	}
	assert.ElementsMatch(t, []string{"bob@example.org", "carol@example.org"}, gotEmails)

	// Exactly one event per unique address per submission.
	events := sink.snapshot()
	require.Len(t, events, 2)
	emitted := map[string]uint64{}
	for _, ev := range events {
		emitted[ev.Observation.EmailLower] = ev.Observation.HitCount
	}
	assert.Equal(t, uint64(1), emitted["bob@example.org"], "merged duplicates count as one hit")
	assert.Equal(t, uint64(1), emitted["carol@example.org"])

	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 2, "one disk line per unique address per submission")
}

func TestRecordIgnoresEmptyOrInvalidAddresses(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To: []Address{
			{Email: ""},
			{Email: "  "},
			{Email: "not-an-address"},
			{Email: "bob@example.org"},
		},
	})
	require.NoError(t, err)
	require.Len(t, obs, 1)
	assert.Equal(t, "bob@example.org", obs[0].EmailLower)
}

func TestRecordRequiresMailbox(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, err := rec.Record(context.Background(), Submission{
		To: []Address{{Email: "bob@example.org"}},
	})
	require.Error(t, err)
}

func TestRecordRejectsInvalidMailbox(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "not-an-address",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.Error(t, err)
}

func TestRecordEmptySubmissionEmitsNothing(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		Bcc:     []Address{{Email: "dave@example.org"}},
	})
	require.NoError(t, err)
	assert.Empty(t, obs)
	assert.Empty(t, sink.snapshot())

	// File still exists (provisioned), but no rows added.
	rows := readHistory(t, paths.RecipientHistoryFile)
	assert.Empty(t, rows)
}

func TestRecordHistoryFileStaysMode0600(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.NoError(t, err)

	info, err := os.Stat(paths.RecipientHistoryFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestRecordCreatesHistoryFileWhenMissing(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	home := t.TempDir()
	id := newTestIdentity(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(paths.DAVRoot, 0700))
	require.NoError(t, os.MkdirAll(paths.MetaDir, 0700))

	// Deliberately do NOT pre-create the history file.
	_, err = os.Stat(paths.RecipientHistoryFile)
	require.True(t, os.IsNotExist(err), "precondition: history file is missing")

	rec, err := New(Config{
		Paths:    paths,
		Identity: id,
		Sink:     sink,
		Now:      func() time.Time { return fixed },
	})
	require.NoError(t, err)

	_, err = rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.NoError(t, err)
	info, err := os.Stat(paths.RecipientHistoryFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestRecordRefusesSymlinkHistoryDirectory(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	home := t.TempDir()
	id := newTestIdentity(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.RemoveAll(paths.DAVRoot))
	target := filepath.Join(t.TempDir(), "outside-dav")
	require.NoError(t, os.MkdirAll(target, 0700))
	require.NoError(t, os.Symlink(target, paths.DAVRoot))

	rec, err := New(Config{
		Paths:    paths,
		Identity: id,
		Sink:     sink,
		Now:      func() time.Time { return fixed },
	})
	require.NoError(t, err)

	_, err = rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.Error(t, err, "symlinked .dav directory must not be followed")
	assert.NoFileExists(t, filepath.Join(target, store.RecipientHistoryFile))
}

func TestRecordRefusesSymlinkHistoryFile(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	require.NoError(t, os.Remove(paths.RecipientHistoryFile))
	target := filepath.Join(filepath.Dir(paths.RecipientHistoryFile), "target.ndjson")
	require.NoError(t, os.WriteFile(target, []byte{}, 0600))
	require.NoError(t, os.Symlink(target, paths.RecipientHistoryFile))

	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.Error(t, err, "symlinked history file is a tampering signal")
}

func TestRecordParsesNameFromAddressForm(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To: []Address{
			{Email: `"Bob Builder" <bob@example.org>`},
		},
	})
	require.NoError(t, err)
	require.Len(t, obs, 1)
	assert.Equal(t, "bob@example.org", obs[0].EmailLower)
	assert.Equal(t, "Bob Builder", obs[0].DisplayName)
}

func TestRecordConcurrentSubmissionsDoNotRace(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	sink := &stubSink{}
	clock := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return clock })

	const goroutines = 32
	const iterPerGoroutine = 5

	var wg sync.WaitGroup
	var errs atomic.Int32
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterPerGoroutine; i++ {
				if _, err := rec.Record(context.Background(), Submission{
					Mailbox: "alice@example.org",
					To:      []Address{{Email: "bob@example.org"}},
				}); err != nil {
					errs.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	require.Zero(t, errs.Load())

	rows := readHistory(t, paths.RecipientHistoryFile)
	assert.Len(t, rows, goroutines*iterPerGoroutine, "every concurrent append is recorded")

	last := rows[len(rows)-1]
	assert.Equal(t, float64(goroutines*iterPerGoroutine), last["hit_count"],
		"the final appended line carries the merged cumulative hit_count")
}

func TestRecordTrimsAndCanonicalisesEmail(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "  BOB@Example.org  ", Name: "  Bob  "}},
	})
	require.NoError(t, err)
	require.Len(t, obs, 1)
	assert.Equal(t, "bob@example.org", obs[0].EmailLower)
	assert.Equal(t, "Bob", obs[0].DisplayName)
}

func TestRecordMergesPreExistingHistoryRowsWithLegacyKey(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	// Legacy line uses the older "email" key (per snapshot_test.go).
	// The recorder must merge it so a snapshot replay does not later
	// overwrite the panel's recipient index with a lower hit_count.
	legacy := `{"email":"Bob@Example.org","display_name":"Bobby","hit_count":99}` + "\n" + "not-json\n"
	require.NoError(t, os.WriteFile(paths.RecipientHistoryFile, []byte(legacy), 0600))

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.NoError(t, err)
	require.Len(t, obs, 1)
	assert.Equal(t, uint64(100), obs[0].HitCount)
	assert.Equal(t, "Bobby", obs[0].DisplayName)
}

func TestRecordSkipsOversizedHistoryRows(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })
	body := strings.Repeat("x", maxHistoryRecord+1) + "\n" +
		`{"email_lower":"bob@example.org","hit_count":2}` + "\n"
	require.NoError(t, os.WriteFile(paths.RecipientHistoryFile, []byte(body), 0600))

	obs, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.NoError(t, err)
	require.Len(t, obs, 1)
	assert.Equal(t, uint64(3), obs[0].HitCount)
}

type stubSeqSink struct {
	mu    sync.Mutex
	calls []seqCall
	plain []EmittedRecipient
}

type seqCall struct {
	Mailbox  string
	TenantID string
	Seq      uint64
	Obs      Observation
}

func (s *stubSeqSink) EmitRecipient(_ context.Context, mailbox string, obs Observation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.plain = append(s.plain, EmittedRecipient{Mailbox: mailbox, Observation: obs})
}

func (s *stubSeqSink) EmitRecipientSeq(_ context.Context, mailbox, tenantID string, seq uint64, obs Observation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, seqCall{Mailbox: mailbox, TenantID: tenantID, Seq: seq, Obs: obs})
}

func TestRecordPrefersSeqEmitterAndAdvancesSeq(t *testing.T) {
	sink := &stubSeqSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, id := newRecorder(t, sink, func() time.Time { return fixed })

	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}, {Email: "carol@example.org"}},
	})
	require.NoError(t, err)

	require.Len(t, sink.calls, 2, "SeqEmitter must be preferred when implemented")
	assert.Empty(t, sink.plain, "plain Sink path must not double-emit when SeqEmitter is satisfied")
	assert.Equal(t, id.TenantID, sink.calls[0].TenantID)
	assert.Equal(t, "alice@example.org", sink.calls[0].Mailbox)
	assert.Equal(t, uint64(1), sink.calls[0].Seq)
	assert.Equal(t, uint64(2), sink.calls[1].Seq, "seq advances once per emit")
}

func TestRecordWithNilSinkStillWritesHistory(t *testing.T) {
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	home := t.TempDir()
	_, id := ensureRoot(t, home)
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	rec, err := New(Config{
		Paths:    paths,
		Identity: id,
		Sink:     nil,
		Now:      func() time.Time { return fixed },
	})
	require.NoError(t, err)
	_, err = rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.NoError(t, err)
	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 1)
	assert.Equal(t, "bob@example.org", rows[0]["email_lower"])

	seq, err := store.NewSeq(paths).Read(context.Background(), "alice@example.org", store.SeqKindRecipient)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), seq, "snapshot since_seq must advance even when live emission is disabled")
}

func TestRecordDoesNotAppendWhenRecipientSeqCannotAdvance(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })
	require.NoError(t, os.RemoveAll(paths.MetaDir))
	require.NoError(t, os.WriteFile(paths.MetaDir, []byte("not a directory"), 0600))

	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.Error(t, err)
	assert.Empty(t, readHistory(t, paths.RecipientHistoryFile),
		"failed seq advancement must not leave an unobservable recipient row")
	assert.Empty(t, sink.snapshot())
}

func TestRecordIntegratesEmitterSinkAndEmitsWebmailRecipientChanged(t *testing.T) {
	store0, err := state.Open(filepath.Join(t.TempDir(), "outbox.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store0.Close() })
	outbox, err := state.NewOutbox(store0, 8)
	require.NoError(t, err)
	controlEm, err := control.NewEmitter(outbox, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)
	sink, err := NewEmitterSink(emitter.New(controlEm))
	require.NoError(t, err)

	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, err = rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org", Name: "Bob"}},
		Bcc:     []Address{{Email: "dave@example.org"}},
	})
	require.NoError(t, err)

	entries, err := outbox.Drain(10)
	require.NoError(t, err)
	require.Len(t, entries, 1, "exactly one event per unique To+Cc address; Bcc dropped")

	var ev panelv1.Event
	require.NoError(t, proto.Unmarshal(entries[0].Data, &ev))
	assert.Equal(t, "webmail.recipient.changed", ev.EventType)
	assert.Equal(t, "alice@example.org", ev.ResourceId)
	assert.Equal(t, "tenant-1", ev.Metadata["tenant_id"])
	assert.Equal(t, "bob@example.org", ev.Metadata["email_lower"])
	assert.Equal(t, "Bob", ev.Metadata["display_name"])
	assert.Equal(t, "1", ev.Metadata["hit_count"])
	assert.Equal(t, "1", ev.Metadata["seq"])
}

func TestNewEmitterSinkRejectsNilAdapter(t *testing.T) {
	_, err := NewEmitterSink(nil)
	require.Error(t, err)
}

func TestRecordRejectsOwnershipMismatchWhenNonRootCannotChown(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can chown to the mismatched uid")
	}
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	home := t.TempDir()
	paths, id := ensureRoot(t, home)
	id.UID = os.Getuid() + 1
	rec, err := New(Config{
		Paths:    paths,
		Identity: id,
		Sink:     sink,
		Now:      func() time.Time { return fixed },
	})
	require.NoError(t, err)

	_, err = rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org"}},
	})
	require.Error(t, err)
}

func TestImportRejectsZeroHitCount(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, _, err := rec.Import(context.Background(), "alice@example.org", []ImportEntry{
		{EmailLower: "bob@example.org", HitCount: 0, LastSeenAt: fixed},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "hit_count must be > 0")
	assert.Empty(t, readHistory(t, paths.RecipientHistoryFile), "validation failure must not append rows")
}

func TestImportRejectsZeroLastSeenAt(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, _, err := rec.Import(context.Background(), "alice@example.org", []ImportEntry{
		{EmailLower: "bob@example.org", HitCount: 5},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "last_seen_at is required")
}

func TestImportRejectsMalformedAddress(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, _, err := rec.Import(context.Background(), "alice@example.org", []ImportEntry{
		{EmailLower: "not-an-address", HitCount: 1, LastSeenAt: fixed},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must be a full address")
}

func TestImportPreservesSuppliedHitCountAndLastSeen(t *testing.T) {
	sink := &stubSeqSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, id := newRecorder(t, sink, func() time.Time { return fixed })

	imported := time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)
	wrote, skipped, err := rec.Import(context.Background(), "alice@example.org", []ImportEntry{
		{EmailLower: "bob@example.org", DisplayName: "Bob", HitCount: 42, LastSeenAt: imported},
		{EmailLower: "carol@example.org", HitCount: 7, LastSeenAt: imported},
	})
	require.NoError(t, err)
	assert.Equal(t, uint64(2), wrote)
	assert.Equal(t, uint64(0), skipped)

	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 2)
	assert.Equal(t, "bob@example.org", rows[0]["email_lower"])
	assert.EqualValues(t, 42, rows[0]["hit_count"])
	assert.Equal(t, "Bob", rows[0]["display_name"])
	assert.Equal(t, imported.Format(time.RFC3339), rows[0]["last_seen_at"])
	assert.EqualValues(t, 7, rows[1]["hit_count"])

	require.Len(t, sink.calls, 2, "import must emit per-row events when a SeqEmitter is wired")
	assert.Equal(t, id.TenantID, sink.calls[0].TenantID)
	assert.Equal(t, uint64(1), sink.calls[0].Seq, "seq must start at 1 for a fresh mailbox")
	assert.Equal(t, uint64(2), sink.calls[1].Seq)
}

func TestImportSkipsEntriesAlreadyAtOrAboveHitCount(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	// Runtime SMTP path advances bob to hit_count=3.
	_, err := rec.Record(context.Background(), Submission{Mailbox: "alice@example.org", To: []Address{{Email: "bob@example.org"}}})
	require.NoError(t, err)
	_, err = rec.Record(context.Background(), Submission{Mailbox: "alice@example.org", To: []Address{{Email: "bob@example.org"}}})
	require.NoError(t, err)
	_, err = rec.Record(context.Background(), Submission{Mailbox: "alice@example.org", To: []Address{{Email: "bob@example.org"}}})
	require.NoError(t, err)

	// Migrator now imports the legacy baseline of 1 for bob (runtime is ahead).
	wrote, skipped, err := rec.Import(context.Background(), "alice@example.org", []ImportEntry{
		{EmailLower: "bob@example.org", HitCount: 1, LastSeenAt: fixed},
		{EmailLower: "carol@example.org", HitCount: 9, LastSeenAt: fixed},
	})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), wrote, "bob is skipped because runtime is already ahead")
	assert.Equal(t, uint64(1), skipped)

	rows := readHistory(t, paths.RecipientHistoryFile)
	// Three runtime rows for bob (1,2,3) + one import row for carol = 4.
	require.Len(t, rows, 4)
	assert.Equal(t, "carol@example.org", rows[3]["email_lower"])
	assert.EqualValues(t, 9, rows[3]["hit_count"])
}

func TestImportDoesNotRegressRuntimeLastSeenAt(t *testing.T) {
	sink := &stubSink{}
	runtimeSeen := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return runtimeSeen })

	_, err := rec.Record(context.Background(), Submission{
		Mailbox: "alice@example.org",
		To:      []Address{{Email: "bob@example.org", Name: "Bob"}},
	})
	require.NoError(t, err)

	legacySeen := runtimeSeen.Add(-30 * 24 * time.Hour)
	wrote, skipped, err := rec.Import(context.Background(), "alice@example.org", []ImportEntry{
		{EmailLower: "bob@example.org", HitCount: 5, LastSeenAt: legacySeen},
	})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), wrote)
	assert.Equal(t, uint64(0), skipped)

	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 2)
	assert.EqualValues(t, 5, rows[1]["hit_count"])
	assert.Equal(t, runtimeSeen.Format(time.RFC3339), rows[1]["last_seen_at"])
}

func TestImportIsIdempotentOnReRun(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	entries := []ImportEntry{
		{EmailLower: "bob@example.org", DisplayName: "Bob", HitCount: 5, LastSeenAt: fixed},
	}
	wrote, skipped, err := rec.Import(context.Background(), "alice@example.org", entries)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), wrote)
	assert.Equal(t, uint64(0), skipped)

	wrote, skipped, err = rec.Import(context.Background(), "alice@example.org", entries)
	require.NoError(t, err)
	assert.Equal(t, uint64(0), wrote, "re-run must not duplicate rows")
	assert.Equal(t, uint64(1), skipped)

	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 1)
	assert.EqualValues(t, 5, rows[0]["hit_count"])
}

func TestImportDedupesWithinBatch(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	earlier := fixed.Add(-time.Hour)
	wrote, _, err := rec.Import(context.Background(), "alice@example.org", []ImportEntry{
		{EmailLower: "BOB@example.org", DisplayName: "", HitCount: 2, LastSeenAt: earlier},
		{EmailLower: "bob@example.org", DisplayName: "Bobby", HitCount: 7, LastSeenAt: fixed},
	})
	require.NoError(t, err)
	assert.Equal(t, uint64(1), wrote, "dup canonical address collapses to one written row")

	rows := readHistory(t, paths.RecipientHistoryFile)
	require.Len(t, rows, 1)
	assert.Equal(t, "bob@example.org", rows[0]["email_lower"])
	assert.EqualValues(t, 7, rows[0]["hit_count"], "highest hit_count wins on dedup")
	assert.Equal(t, "Bobby", rows[0]["display_name"], "first non-empty display name wins on dedup")
	assert.Equal(t, fixed.Format(time.RFC3339), rows[0]["last_seen_at"], "latest last_seen_at wins on dedup")
}

func TestImportEmptyBatchIsNoOp(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	wrote, skipped, err := rec.Import(context.Background(), "alice@example.org", nil)
	require.NoError(t, err)
	assert.Zero(t, wrote)
	assert.Zero(t, skipped)
	assert.Empty(t, readHistory(t, paths.RecipientHistoryFile), "no entries means no appended rows")
}

func TestImportRejectsBadMailbox(t *testing.T) {
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, _, _ := newRecorder(t, sink, func() time.Time { return fixed })

	_, _, err := rec.Import(context.Background(), "not-a-mailbox", []ImportEntry{
		{EmailLower: "bob@example.org", HitCount: 1, LastSeenAt: fixed},
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mailbox")
}

func TestRecordHoldsExclusiveFlockDuringWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	sink := &stubSink{}
	fixed := time.Date(2026, 5, 25, 12, 0, 0, 0, time.UTC)
	rec, paths, _ := newRecorder(t, sink, func() time.Time { return fixed })

	lockPath := paths.RecipientHistoryFile + ".lock"
	external, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600) // #nosec G304 -- test
	require.NoError(t, err)
	defer external.Close() //nolint:errcheck
	require.NoError(t, syscall.Flock(int(external.Fd()), syscall.LOCK_EX))

	done := make(chan error, 1)
	go func() {
		_, err := rec.Record(context.Background(), Submission{
			Mailbox: "alice@example.org",
			To:      []Address{{Email: "bob@example.org"}},
		})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("Record returned while external flock was held: %v", err)
	case <-time.After(150 * time.Millisecond):
		// blocked as expected
	}

	require.NoError(t, syscall.Flock(int(external.Fd()), syscall.LOCK_UN))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Record did not complete after external flock was released")
	}
}
