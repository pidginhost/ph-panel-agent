// Package recipient is the agent's sent-recipient learning store. The
// SMTP submission path (and any code path that observes a successful
// send, like the panel Email/send hook routed through the agent)
// hands the To+Cc envelope to Recorder.Record. The recorder canonicalises
// each address, drops Bcc by construction (the type only accepts a
// segregated Bcc slice it does not consume), merges per-account hit
// counts and display names against the existing
// `.dav/recipient-history.ndjson`, advances the per-mailbox recipient
// sequence, appends one merged line per unique address, and emits one
// `webmail.recipient.changed` control event per unique address so the
// panel's webmail index consumer picks the change up.
//
// On-disk format: NDJSON, one JSON object per line, fields
// `email_lower`, `display_name`, `hit_count`, `last_seen_at` (RFC 3339).
// Append-only: every submission produces at most one new line per
// unique recipient. The in-memory aggregator scans the file before each
// write to compute the merged hit_count/display_name, so a snapshot
// reader that aggregates by email_lower sees the same view callers do.
//
// Concurrency: every Record call takes an exclusive advisory flock on
// `<history>.lock` so concurrent SMTP submissions converge without
// losing observations. The flock has the same shape store.Seq uses
// for `seq.json`, so the two locking domains are independent and
// deadlock-free: Record acquires the history flock first and the seq
// flock second (only inside store.Seq.Increment).
package recipient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/pidginhost/phpanel-server-agent/internal/dav/emitter"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

const (
	// historyLockSuffix is appended to RecipientHistoryFile to form the
	// sidecar lockfile. A stable sidecar (instead of locking the data
	// file directly) lets the recorder rotate or atomically replace the
	// data file in a future commit without orphaning the lock.
	historyLockSuffix = ".lock"

	// maxHistoryRecord caps the size of a single NDJSON line the
	// recorder will parse. The cap prevents a malformed neighbour from
	// allocating an unbounded buffer when the recorder rescans the file
	// for hit-count merging. 64 KiB is more than enough for the
	// canonical four-field record (well under 1 KiB) plus any future
	// per-row metadata.
	maxHistoryRecord = 64 * 1024

	// maxDisplayNameBytes caps a display name accepted from a
	// submission. Above this the recorder records the empty string;
	// the panel falls back to email_lower for rendering.
	maxDisplayNameBytes = 320

	// maxEmailBytes caps a recipient address after canonicalisation.
	maxEmailBytes = 320
)

// Sink is the narrow surface the recorder uses to publish each merged
// observation as a `webmail.recipient.changed` control event. Production
// wires *EmitterSink around *emitter.Adapter; tests inject a stub.
// EmitRecipient is best-effort: the recorder does not block on, retry,
// or surface emit errors because the on-disk append is the source of
// truth and the panel will pick up missed events via the next snapshot
// resync.
type Sink interface {
	EmitRecipient(ctx context.Context, mailbox string, obs Observation)
}

// SeqEmitter is the optional extension a Sink may implement to take the
// per-mailbox recipient sequence number assigned by the recorder and
// the tenant id held by the recorder's identity. EmitterSink (the
// production wiring) satisfies this; in-process tests can ignore it.
type SeqEmitter interface {
	EmitRecipientSeq(ctx context.Context, mailbox, tenantID string, seq uint64, obs Observation)
}

// EmitterSink wraps an *emitter.Adapter so the recorder can hand
// every observation to the existing webmail event pipeline. The
// EmitRecipientSeq path is preferred by the recorder (it carries the
// per-mailbox seq + tenant id); the plain EmitRecipient path is kept
// so a misconfigured wiring (missing seq) still produces a valid
// control event the panel can apply.
type EmitterSink struct {
	adapter *emitter.Adapter
}

// NewEmitterSink builds an EmitterSink. Passing a nil adapter is
// rejected here because the production caller knows whether the
// adapter is wired; the recorder accepts a nil Sink directly for the
// degraded case.
func NewEmitterSink(a *emitter.Adapter) (*EmitterSink, error) {
	if a == nil {
		return nil, errors.New("dav/recipient: emitter adapter is nil")
	}
	return &EmitterSink{adapter: a}, nil
}

// EmitRecipient implements Sink for interface compatibility. The
// production recorder uses EmitRecipientSeq; without tenant id and a
// positive seq this sink cannot build a panel-applicable event.
func (*EmitterSink) EmitRecipient(_ context.Context, _ string, _ Observation) {}

// EmitRecipientSeq implements SeqEmitter. It carries the tenant id and
// the per-mailbox recipient seq to the adapter so the panel index
// consumer can advance its cursor correctly.
func (e *EmitterSink) EmitRecipientSeq(ctx context.Context, mailbox, tenantID string, seq uint64, obs Observation) {
	if e == nil || e.adapter == nil {
		return
	}
	e.adapter.EmitRecipient(ctx, mailbox, emitter.RecipientPayload{
		TenantID:    tenantID,
		EmailLower:  obs.EmailLower,
		DisplayName: obs.DisplayName,
		HitCount:    obs.HitCount,
		LastSeenAt:  obs.LastSeenAt,
		Seq:         seq,
	})
}

// Address is the input shape for one recipient address. Both Email
// and Name are accepted in any of the forms the SMTP submission path
// produces: bare "bob@example.org", display-form `"Bob" <bob@example.org>`,
// or Email-set + Name-set pair. Callers do not need to pre-parse.
type Address struct {
	Email string
	Name  string
}

// Submission bundles one outbound message's envelope for the recorder.
// Bcc is accepted as its own slice so the recorder can drop it without
// the caller having to remember which list goes where; the SMTP path
// keeps mirroring its envelope shape rather than pre-filtering.
type Submission struct {
	// Mailbox is the canonical address of the sending account. It
	// becomes the control event's ResourceID. The agent rejects
	// submissions with a blank or non-address Mailbox.
	Mailbox string
	// To and Cc are merged into the history file and emitted to the
	// panel. Empty entries and parse failures are skipped.
	To []Address
	Cc []Address
	// Bcc is accepted to mirror the SMTP envelope and is deliberately
	// dropped at the recorder boundary. The recorder NEVER reads it; a
	// test enforces this by passing a Bcc address that must not appear
	// in the on-disk file or in the emitted events.
	Bcc []Address
}

// Observation is one merged recipient row, both the on-disk line shape
// and the value the recorder hands back to its caller / Sink. HitCount
// is the cumulative count after merging this submission; LastSeenAt is
// the submission's wall-clock time (UTC).
type Observation struct {
	EmailLower  string    `json:"email_lower"`
	DisplayName string    `json:"display_name,omitempty"`
	HitCount    uint64    `json:"hit_count"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// Config wires the recorder. All fields are required (Now defaults to
// time.Now when zero).
type Config struct {
	// Paths is the resolved per-tenant DAV layout. The recorder uses
	// Paths.RecipientHistoryFile and Paths.MetaDir.
	Paths store.Paths
	// Identity is the tenant uid/gid/home triple. The recorder chowns
	// the history file to (uid, gid) on creation so a subsequent
	// Dovecot or backup pass reads it as the tenant.
	Identity state.TenantIdentity
	// Sink receives one EmitRecipient per unique address per submission.
	// Nil is accepted (the recorder still writes to disk) so a partially
	// wired agent does not lose recipient history.
	Sink Sink
	// Now overrides the wall clock; tests pin it for deterministic
	// LastSeenAt assertions. nil falls back to time.Now.
	Now func() time.Time
}

// Recorder is safe for concurrent use. Construct with New.
type Recorder struct {
	mu       sync.Mutex // serialises in-process callers; flock handles cross-process
	paths    store.Paths
	identity state.TenantIdentity
	sink     Sink
	now      func() time.Time
	seq      *store.Seq
}

// New constructs a Recorder. The constructor validates the path layout
// and identity but does not create the history file; the first Record
// call (or store.EnsureDAVRoot) creates it.
func New(cfg Config) (*Recorder, error) {
	if cfg.Paths.RecipientHistoryFile == "" {
		return nil, errors.New("dav/recipient: paths missing RecipientHistoryFile")
	}
	if cfg.Paths.MetaDir == "" {
		return nil, errors.New("dav/recipient: paths missing MetaDir")
	}
	if cfg.Identity.UID <= 0 || cfg.Identity.GID <= 0 {
		return nil, fmt.Errorf("dav/recipient: identity uid/gid must be positive (got uid=%d gid=%d)", cfg.Identity.UID, cfg.Identity.GID)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Recorder{
		paths:    cfg.Paths,
		identity: cfg.Identity,
		sink:     cfg.Sink,
		now:      now,
		seq:      store.NewSeq(cfg.Paths),
	}, nil
}

// Record processes one submission. Returns the merged observations in
// the order they were emitted (one per unique address). The result is
// useful for callers that want to log or audit what was learned without
// reaching into the Sink.
func (r *Recorder) Record(ctx context.Context, sub Submission) (out []Observation, err error) {
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, errors.New("dav/recipient: nil recorder")
	}
	mailbox, err := canonicalAddress(sub.Mailbox)
	if err != nil {
		return nil, fmt.Errorf("dav/recipient: mailbox: %w", err)
	}

	// Dedup To+Cc by canonical address; preserve first-seen display name
	// from To, then Cc. Bcc is deliberately not consumed.
	candidates := make([]Address, 0, len(sub.To)+len(sub.Cc))
	candidates = append(candidates, sub.To...)
	candidates = append(candidates, sub.Cc...)
	unique := dedupAddresses(candidates)
	if len(unique) == 0 {
		return nil, nil
	}

	if err := store.LockContext(ctx, &r.mu); err != nil {
		return nil, err
	}
	defer r.mu.Unlock()

	dav, err := r.openHistoryDir(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dav.Close()) }()

	lock, err := r.lockHistory(ctx, dav)
	if err != nil {
		return nil, err
	}
	defer func() {
		if unlockErr := closeFlock(lock); unlockErr != nil {
			// Best-effort: the on-disk write already completed. We
			// surface the lock leak through err only when the caller
			// did not already get a write error (named return).
			if err == nil {
				err = unlockErr
			}
		}
	}()

	runHistoryHook("read")
	merged, err := r.aggregate(dav)
	if err != nil {
		return nil, err
	}

	observedAt := r.now().UTC()
	obs := make([]Observation, 0, len(unique))
	for _, addr := range unique {
		prev := merged[addr.email]
		display := addr.name
		if display == "" {
			display = prev.DisplayName
		}
		o := Observation{
			EmailLower:  addr.email,
			DisplayName: display,
			HitCount:    prev.HitCount + 1,
			LastSeenAt:  observedAt,
		}
		obs = append(obs, o)
	}

	seqs := make([]uint64, len(obs))
	for i := range obs {
		seq, seqErr := r.seq.Increment(ctx, mailbox, store.SeqKindRecipient)
		if seqErr != nil {
			return nil, fmt.Errorf("dav/recipient: bump seq: %w", seqErr)
		}
		seqs[i] = seq
	}

	runHistoryHook("append")
	if err = r.appendLines(dav, obs); err != nil {
		return nil, err
	}

	// Emit per unique address using the per-mailbox recipient seq that
	// was advanced before the durable append. Advancing the seq even
	// when no live sink is configured keeps Snapshot(since_seq) honest.
	if r.sink != nil {
		seqSink, _ := r.sink.(SeqEmitter)
		for i, o := range obs {
			if seqSink != nil {
				seqSink.EmitRecipientSeq(ctx, mailbox, r.identity.TenantID, seqs[i], o)
			} else {
				r.sink.EmitRecipient(ctx, mailbox, o)
			}
		}
	}

	out = obs
	return out, nil
}

// historyHook, when set by a test, runs at stage "read" right before the
// history is read and at stage "append" right before rows are appended:
// the windows in which a tenant can swap an entry for a link or a FIFO.
var historyHook func(stage string)

func runHistoryHook(stage string) {
	if historyHook != nil {
		historyHook(stage)
	}
}

// canonAddress is the internal deduplicated form of one input address.
type canonAddress struct {
	email string
	name  string
}

// dedupAddresses canonicalises and deduplicates the input slice by
// lowercased email. The first non-empty display name wins; later
// duplicates contribute their name only when the first occurrence had
// none. Addresses that fail canonicalisation are silently dropped;
// the upstream caller (the panel-side composer) already validated
// addresses; addresses that slip through are best-effort skipped here
// rather than failing the whole submission.
func dedupAddresses(in []Address) []canonAddress {
	seen := make(map[string]int, len(in))
	out := make([]canonAddress, 0, len(in))
	for _, a := range in {
		email, name, ok := parseAddress(a)
		if !ok {
			continue
		}
		if idx, dup := seen[email]; dup {
			if out[idx].name == "" && name != "" {
				out[idx].name = name
			}
			continue
		}
		seen[email] = len(out)
		out = append(out, canonAddress{email: email, name: name})
	}
	return out
}

// parseAddress accepts either a bare address or a display-form
// "Display <email>" string, possibly with a separately-set Name field,
// and returns the canonical email + a sanitised display name. ok=false
// when the address fails canonicalisation.
func parseAddress(a Address) (email, name string, ok bool) {
	raw := strings.TrimSpace(a.Email)
	if raw == "" {
		return "", "", false
	}
	name = strings.TrimSpace(a.Name)
	if strings.ContainsAny(raw, "<>") || strings.Contains(raw, "\"") {
		parsed, err := mail.ParseAddress(raw)
		if err != nil {
			return "", "", false
		}
		if parsed == nil {
			return "", "", false
		}
		raw = parsed.Address
		if name == "" {
			name = strings.TrimSpace(parsed.Name)
		}
	}
	canon, err := canonicalAddress(raw)
	if err != nil {
		return "", "", false
	}
	if name != "" {
		name = sanitiseDisplayName(name)
	}
	return canon, name, true
}

// canonicalAddress lowercases and validates one address. Mirrors the
// `canonicalMailbox` rules the snapshot already enforces for incoming
// addresses, so the recorder's on-disk shape matches what
// Snapshot/walkRecipients re-emits without a translation step.
func canonicalAddress(addr string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(addr))
	if trimmed == "" {
		return "", errors.New("address is empty")
	}
	if len(trimmed) > maxEmailBytes {
		return "", fmt.Errorf("address exceeds %d bytes", maxEmailBytes)
	}
	if strings.Count(trimmed, "@") != 1 {
		return "", fmt.Errorf("address %q must be a full address", addr)
	}
	local, domain, ok := strings.Cut(trimmed, "@")
	if !ok || local == "" || domain == "" {
		return "", fmt.Errorf("address %q must be a full address", addr)
	}
	if strings.ContainsAny(trimmed, "\x00\r\n\t /\\:") {
		return "", fmt.Errorf("address %q contains unsafe characters", addr)
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", fmt.Errorf("address %q has leading or trailing dot", addr)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("address %q contains unsafe characters", addr)
		}
	}
	return trimmed, nil
}

// sanitiseDisplayName strips control characters and oversize strings.
// The output is empty when the input is unusable; callers fall back to
// the previous display name when the sanitised value is blank.
func sanitiseDisplayName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxDisplayNameBytes {
		return ""
	}
	for _, r := range name {
		if r == '�' || unicode.IsControl(r) {
			return ""
		}
	}
	return name
}

// openHistoryDir opens the tenant's .dav directory from the tenant home
// without following links, creating and reconciling it when needed, and
// makes sure the history file in it exists, belongs to the tenant and has
// mode 0600. EnsureDAVRoot ordinarily does both at provisioning time; this
// is the backstop for a recorder that runs first. Everything the recorder
// reads, locks and appends afterwards is reached through the returned
// handle, so a link swapped in for .dav later changes nothing it touches.
func (r *Recorder) openHistoryDir(ctx context.Context) (*tenantfs.Dir, error) {
	dav, err := store.EnsureTenantDir(r.paths, r.identity, store.DAVDir)
	if err != nil {
		return nil, fmt.Errorf("dav/recipient: open history dir: %w", err)
	}
	if err := store.EnsureRecipientHistory(ctx, dav, r.identity); err != nil {
		return nil, errors.Join(fmt.Errorf("dav/recipient: ensure history file: %w", err), dav.Close())
	}
	return dav, nil
}

// lockHistory acquires an exclusive advisory flock on the sidecar
// lockfile in dav. It waits until the lock is released or ctx ends: the
// tenant can hold the lock for as long as it likes. The lockfile is
// opened or created without following a link, and only a lockfile this
// call created is handed to the tenant: an existing one may be a hard link
// to a file that must not change owner.
func (r *Recorder) lockHistory(ctx context.Context, dav *tenantfs.Dir) (*os.File, error) {
	f, _, created, err := dav.OpenOrCreate(store.RecipientHistoryFile+historyLockSuffix, 0o600)
	if err != nil {
		return nil, fmt.Errorf("dav/recipient: open history lock: %w", err)
	}
	if created {
		if err := f.Chown(r.identity.UID, r.identity.GID); err != nil {
			return nil, errors.Join(fmt.Errorf("dav/recipient: chown history lock %s: %w", f.Name(), err), f.Close())
		}
	}
	fd, err := safeFD(f)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if err := store.FlockContext(ctx, fd, syscall.LOCK_EX); err != nil {
		return nil, errors.Join(fmt.Errorf("dav/recipient: flock %s: %w", f.Name(), err), f.Close())
	}
	return f, nil
}

// requireTenantFile refuses a history descriptor whose file the tenant
// does not own: the recorder runs as root, and such a file can only be a
// hard link swapped in after openHistoryDir checked the name.
func (r *Recorder) requireTenantFile(f *os.File, info tenantfs.Info) error {
	if info.UID != r.identity.UID {
		return errors.Join(fmt.Errorf("dav/recipient: history file %s is not owned by the tenant", f.Name()), f.Close())
	}
	return nil
}

func closeFlock(f *os.File) error {
	path := f.Name()
	fd, err := safeFD(f)
	if err != nil {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		return err
	}
	if err := syscall.Flock(fd, syscall.LOCK_UN); err != nil {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
		return fmt.Errorf("dav/recipient: unlock %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("dav/recipient: close lock %s: %w", path, err)
	}
	return nil
}

func safeFD(f *os.File) (int, error) {
	fd := f.Fd()
	if fd > uintptr(^uint(0)>>1) {
		return 0, fmt.Errorf("dav/recipient: lock fd for %s overflows int", f.Name())
	}
	return int(fd), nil
}

// aggregate scans the on-disk file and returns the merged view keyed
// by email_lower. Malformed lines (junk, missing email_lower, negative
// hit_count) are skipped so they do not poison the counter for the
// real data. The function tolerates legacy rows that used the older
// `email` key by canonicalising and merging them into the same counter
// used for new `email_lower` rows.
func (r *Recorder) aggregate(dav *tenantfs.Dir) (map[string]Observation, error) {
	f, info, err := dav.OpenFile(store.RecipientHistoryFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]Observation{}, nil
		}
		return nil, fmt.Errorf("dav/recipient: open history: %w", err)
	}
	if err := r.requireTenantFile(f, info); err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only cleanup; read errors are reported below.

	merged := map[string]Observation{}
	reader := bufio.NewReaderSize(f, 4*1024)
	for {
		line, oversized, err := readHistoryLine(reader)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("dav/recipient: read history: %w", err)
		}
		line = bytes.TrimSpace(line)
		if oversized || len(line) == 0 {
			continue
		}
		var row historyRow
		if err := json.Unmarshal(line, &row); err != nil {
			continue
		}
		email, err := historyRowAddress(row)
		if err != nil {
			continue
		}
		if row.HitCount == 0 {
			continue
		}
		prev := merged[email]
		next := Observation{
			EmailLower:  email,
			DisplayName: prev.DisplayName,
			HitCount:    row.HitCount,
			LastSeenAt:  prev.LastSeenAt,
		}
		if name := strings.TrimSpace(row.DisplayName); name != "" {
			next.DisplayName = sanitiseDisplayName(name)
		}
		if !row.LastSeenAt.IsZero() {
			next.LastSeenAt = row.LastSeenAt
		}
		merged[email] = next
	}
	return merged, nil
}

func readHistoryLine(reader *bufio.Reader) ([]byte, bool, error) {
	var line []byte
	oversized := false
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(chunk) > 0 && !oversized {
			if len(line)+len(chunk) > maxHistoryRecord {
				oversized = true
				line = nil
			} else {
				line = append(line, chunk...)
			}
		}
		switch {
		case err == nil:
			return line, oversized, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(chunk) == 0 && len(line) == 0 && !oversized {
				return nil, false, io.EOF
			}
			return line, oversized, nil
		default:
			return nil, false, err
		}
	}
}

func historyRowAddress(row historyRow) (string, error) {
	raw := strings.TrimSpace(row.EmailLower)
	if raw == "" {
		raw = strings.TrimSpace(row.Email)
	}
	return canonicalAddress(raw)
}

// historyRow is the on-disk JSON shape. Tagged so the JSON encoder
// produces stable field names; an internal helper avoids leaking the
// Observation type's omitempty rules into the parser.
type historyRow struct {
	EmailLower  string    `json:"email_lower"`
	Email       string    `json:"email,omitempty"`
	DisplayName string    `json:"display_name,omitempty"`
	HitCount    uint64    `json:"hit_count"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// appendLines opens the history file in append-only mode and writes one
// canonicalised NDJSON line per observation. Each write is followed by
// an Fsync because losing a recipient line to a power cut would result
// in a hit-count under-count the next pass cannot reconstruct from
// other state.
func (r *Recorder) appendLines(dav *tenantfs.Dir, obs []Observation) error {
	if len(obs) == 0 {
		return nil
	}
	f, info, err := dav.OpenAppend(store.RecipientHistoryFile)
	if err != nil {
		return fmt.Errorf("dav/recipient: open history for append: %w", err)
	}
	if err := r.requireTenantFile(f, info); err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // append errors propagate via err below.

	for _, o := range obs {
		row := historyRow{
			EmailLower:  o.EmailLower,
			DisplayName: o.DisplayName,
			HitCount:    o.HitCount,
			LastSeenAt:  o.LastSeenAt.UTC().Truncate(time.Second),
		}
		body, err := json.Marshal(row)
		if err != nil {
			return fmt.Errorf("dav/recipient: marshal history row: %w", err)
		}
		body = append(body, '\n')
		if _, err := f.Write(body); err != nil {
			return fmt.Errorf("dav/recipient: append history row: %w", err)
		}
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("dav/recipient: fsync history: %w", err)
	}
	return nil
}

// ImportEntry is one row of a bulk import driven by the Phase 7-B
// panel-to-agent migrator. Unlike a runtime Submission, every counter
// is supplied by the caller: HitCount is the legacy panel value and
// LastSeenAt is the timestamp from the panel row, not the import wall
// clock. The recorder validates HitCount > 0 and LastSeenAt non-zero
// before any on-disk write.
type ImportEntry struct {
	EmailLower  string
	DisplayName string
	HitCount    uint64
	LastSeenAt  time.Time
}

// Import writes recipient-history rows from a bulk import. Unlike
// Record, which bumps the per-address counter by one, Import preserves
// the supplied HitCount so panel ranking stays stable across the
// migration.
//
// Idempotency: an entry whose canonical address already exists in the
// aggregated history at HitCount >= the supplied value is skipped
// without an on-disk write. This makes the migrator safe to re-run and
// prevents the agent from regressing a runtime-observed counter when
// the SMTP path has already incremented past the legacy baseline.
//
// Concurrency: Import takes the same in-process mutex + recipient-history
// flock as Record so concurrent runtime submissions converge with
// imports. The per-mailbox recipient sequence is advanced by the
// number of newly-written rows so Snapshot(since_seq) replays only the
// new rows.
//
// Returns (imported, skipped) row counts. The first error short-circuits
// the batch; partial writes are still durable but the caller should
// treat the ledger row as failed and inspect the on-disk state before
// retrying.
func (r *Recorder) Import(ctx context.Context, mailboxAddr string, entries []ImportEntry) (imported uint64, skipped uint64, err error) {
	if err = ctx.Err(); err != nil {
		return 0, 0, err
	}
	if r == nil {
		return 0, 0, errors.New("dav/recipient: nil recorder")
	}
	mailbox, err := canonicalAddress(mailboxAddr)
	if err != nil {
		return 0, 0, fmt.Errorf("dav/recipient: mailbox: %w", err)
	}
	if len(entries) == 0 {
		return 0, 0, nil
	}

	canon, err := canonImportEntries(entries)
	if err != nil {
		return 0, 0, err
	}

	if err := store.LockContext(ctx, &r.mu); err != nil {
		return 0, 0, err
	}
	defer r.mu.Unlock()

	dav, err := r.openHistoryDir(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer func() { err = errors.Join(err, dav.Close()) }()

	lock, err := r.lockHistory(ctx, dav)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if unlockErr := closeFlock(lock); unlockErr != nil {
			if err == nil {
				err = unlockErr
			}
		}
	}()

	runHistoryHook("read")
	merged, err := r.aggregate(dav)
	if err != nil {
		return 0, 0, err
	}

	toWrite := make([]Observation, 0, len(canon))
	for _, c := range canon {
		cur, ok := merged[c.EmailLower]
		if ok && cur.HitCount >= c.HitCount {
			skipped++
			continue
		}
		display := c.DisplayName
		if display == "" {
			display = cur.DisplayName
		}
		// A legacy row can carry a higher hit count than a newer
		// runtime observation. Preserve the newer observed timestamp so
		// snapshots do not regress the panel index when they replay the
		// append-only history file.
		lastSeen := c.LastSeenAt
		if ok && cur.LastSeenAt.After(lastSeen) {
			lastSeen = cur.LastSeenAt
		}
		toWrite = append(toWrite, Observation{
			EmailLower:  c.EmailLower,
			DisplayName: display,
			HitCount:    c.HitCount,
			LastSeenAt:  lastSeen,
		})
	}

	if len(toWrite) == 0 {
		return 0, skipped, nil
	}

	seqs := make([]uint64, len(toWrite))
	for i := range toWrite {
		seq, seqErr := r.seq.Increment(ctx, mailbox, store.SeqKindRecipient)
		if seqErr != nil {
			return 0, 0, fmt.Errorf("dav/recipient: bump seq: %w", seqErr)
		}
		seqs[i] = seq
	}

	runHistoryHook("append")
	if err = r.appendLines(dav, toWrite); err != nil {
		return 0, 0, err
	}

	if r.sink != nil {
		seqSink, _ := r.sink.(SeqEmitter)
		for i, o := range toWrite {
			if seqSink != nil {
				seqSink.EmitRecipientSeq(ctx, mailbox, r.identity.TenantID, seqs[i], o)
			} else {
				r.sink.EmitRecipient(ctx, mailbox, o)
			}
		}
	}
	return uint64(len(toWrite)), skipped, nil
}

// canonImportEntries validates + canonicalises a batch up-front and
// dedupes by canonical address. Within the batch the highest HitCount
// wins, the latest LastSeenAt wins, and the first non-empty DisplayName
// wins. Validation failures short-circuit before any on-disk write.
func canonImportEntries(entries []ImportEntry) ([]ImportEntry, error) {
	out := make([]ImportEntry, 0, len(entries))
	seen := make(map[string]int, len(entries))
	for _, e := range entries {
		if e.HitCount == 0 {
			return nil, fmt.Errorf("dav/recipient: import entry %q: hit_count must be > 0", e.EmailLower)
		}
		if e.LastSeenAt.IsZero() {
			return nil, fmt.Errorf("dav/recipient: import entry %q: last_seen_at is required", e.EmailLower)
		}
		email, err := canonicalAddress(e.EmailLower)
		if err != nil {
			return nil, fmt.Errorf("dav/recipient: import entry %q: %w", e.EmailLower, err)
		}
		display := sanitiseDisplayName(strings.TrimSpace(e.DisplayName))
		last := e.LastSeenAt.UTC().Truncate(time.Second)
		if idx, ok := seen[email]; ok {
			if e.HitCount > out[idx].HitCount {
				out[idx].HitCount = e.HitCount
			}
			if last.After(out[idx].LastSeenAt) {
				out[idx].LastSeenAt = last
			}
			if out[idx].DisplayName == "" && display != "" {
				out[idx].DisplayName = display
			}
			continue
		}
		seen[email] = len(out)
		out = append(out, ImportEntry{
			EmailLower:  email,
			DisplayName: display,
			HitCount:    e.HitCount,
			LastSeenAt:  last,
		})
	}
	return out, nil
}
