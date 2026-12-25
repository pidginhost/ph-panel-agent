// Package snapshot implements the AgentDAVService.Snapshot RPC over
// the per-tenant DAV file store. The Snapshot stream lets the panel
// rebuild its trigram-indexed contact / recipient / draft mirrors
// after a resync-required event or initial sync, without ever pulling
// DAV or IMAP body bytes through the control plane.
package snapshot

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/dav/draftimap"
	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// IdentityResolver loads the persisted tenant identity for a
// (tenant_id, expected_username) tuple. Production wires *state.Store;
// tests inject a stub.
type IdentityResolver interface {
	LoadTenantIdentity(tenantID, expectedUsername string) (state.TenantIdentity, error)
}

// MailboxOwner returns the agent-side username that owns a mailbox
// address according to desired state. The Snapshot server uses this
// to verify the panel-supplied tenant_id actually owns the
// mailbox_address it asked the agent to walk.
type MailboxOwner interface {
	OwnerUsername(ctx context.Context, tenantID, mailboxAddress string) (string, error)
}

var (
	ErrMailboxOwnerNotFound  = errors.New("dav/snapshot: mailbox owner not found")
	ErrMailboxOwnerAmbiguous = errors.New("dav/snapshot: mailbox owner is ambiguous")
	ErrMailboxOwnerInvalid   = errors.New("dav/snapshot: mailbox owner resolver is invalid")
	errSnapshotResourceLarge = errors.New("dav/snapshot: resource too large")
)

// StateMailboxOwner resolves Snapshot mailbox ownership through the
// agent's desired-state cache.
type StateMailboxOwner struct {
	store *state.Store
}

func NewStateMailboxOwner(store *state.Store) *StateMailboxOwner {
	return &StateMailboxOwner{store: store}
}

func (r *StateMailboxOwner) OwnerUsername(ctx context.Context, tenantID, mailboxAddress string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r == nil || r.store == nil {
		return "", fmt.Errorf("%w: state store is nil", ErrMailboxOwnerInvalid)
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return "", fmt.Errorf("%w: tenant_id is empty", ErrMailboxOwnerInvalid)
	}
	canonical, err := canonicalMailbox(mailboxAddress)
	if err != nil {
		return "", err
	}
	desired, err := orchestrator.LoadDesiredState(r.store)
	if err != nil {
		return "", fmt.Errorf("dav/snapshot: load desired state: %w", err)
	}
	if desired == nil {
		return "", ErrMailboxOwnerNotFound
	}

	type ownerMatch struct {
		tenantID string
		username string
	}
	matches := make([]ownerMatch, 0, 1)
	for _, tenant := range desired.GetTenants() {
		if tenant == nil || !strings.EqualFold(strings.TrimSpace(tenant.GetStatus()), "active") {
			continue
		}
		for _, email := range tenant.GetEmails() {
			if email == nil {
				continue
			}
			address, err := canonicalMailbox(email.GetAddress())
			if err != nil || address != canonical {
				continue
			}
			matches = append(matches, ownerMatch{
				tenantID: strings.TrimSpace(tenant.GetId()),
				username: tenant.GetUsername(),
			})
			break
		}
	}
	if len(matches) == 0 {
		return "", ErrMailboxOwnerNotFound
	}
	if len(matches) > 1 {
		return "", ErrMailboxOwnerAmbiguous
	}
	if matches[0].tenantID != tenantID {
		return "", ErrMailboxOwnerNotFound
	}
	username := strings.TrimSpace(matches[0].username)
	if username == "" {
		return "", fmt.Errorf("%w: desired-state username is empty", ErrMailboxOwnerInvalid)
	}
	return username, nil
}

// DraftIndexer streams draft summaries for the requested mailbox and
// tenant identity. Production wires DraftIMAPIndexer, which builds a
// per-call draftimap.Wrapper and delegates to Wrapper.Index. Tests
// inject a stub that returns a deterministic list. Returning
// ErrDraftIndexerNotConfigured causes the snapshot Server to surface
// `codes.FailedPrecondition` so the panel knows the indexer was not
// wired (e.g. on an agent that has Dovecot disabled).
type DraftIndexer interface {
	IndexDrafts(ctx context.Context, identity state.TenantIdentity, mailbox string) ([]DraftIndexRecord, error)
}

// DraftIndexRecord is the narrow projection of a draft summary the
// snapshot Server emits. The fields mirror the
// `webmail.draft.changed` event metadata so the panel's consumer
// can reuse a single apply path.
type DraftIndexRecord struct {
	TenantID         string
	Mailbox          string
	DraftID          string
	Revision         string
	Subject          string
	ToPreview        string
	CcPreview        string
	AttachmentCount  int
	AttachmentHashes []string
	UpdatedAt        time.Time
	Seq              uint64
}

// ErrDraftIndexerNotConfigured is the sentinel a DraftIndexer
// returns when its wiring is incomplete (e.g. mail provisioner
// disabled). The snapshot Server maps this to FailedPrecondition.
var ErrDraftIndexerNotConfigured = errors.New("snapshot: draft indexer not configured")

// DraftIMAPIndexer adapts the draftimap wrapper's ref-index reader to
// the Snapshot server's metadata-only DRAFT stream.
type DraftIMAPIndexer struct{}

// NewDraftIMAPIndexer builds the production DRAFT snapshot indexer.
func NewDraftIMAPIndexer() *DraftIMAPIndexer {
	return &DraftIMAPIndexer{}
}

// IndexDrafts implements DraftIndexer without fetching IMAP body
// bytes. draftimap.Wrapper.Index reads the per-tenant refs file only;
// the Dialer below is present to satisfy the wrapper constructor and
// would fail loudly if Index ever regressed into dialing IMAP.
func (i *DraftIMAPIndexer) IndexDrafts(ctx context.Context, identity state.TenantIdentity, mailbox string) ([]DraftIndexRecord, error) {
	if i == nil {
		return nil, ErrDraftIndexerNotConfigured
	}
	paths, err := store.PathsFor(identity.HomeDir)
	if err != nil {
		return nil, fmt.Errorf("resolve draft paths: %w", err)
	}
	wrapper, err := draftimap.New(draftimap.Config{
		Paths:    paths,
		Identity: identity,
		Dialer:   draftIndexOnlyDialer{},
	})
	if err != nil {
		return nil, fmt.Errorf("build draft index reader: %w", err)
	}
	summaries, err := wrapper.Index(ctx, mailbox)
	if err != nil {
		return nil, err
	}
	out := make([]DraftIndexRecord, 0, len(summaries))
	for _, summary := range summaries {
		out = append(out, DraftIndexRecord{
			TenantID:         identity.TenantID,
			Mailbox:          mailbox,
			DraftID:          summary.DraftID,
			Revision:         summary.Revision.String(),
			Subject:          summary.Subject,
			ToPreview:        summary.ToPreview,
			CcPreview:        summary.CcPreview,
			AttachmentCount:  summary.AttachmentCount,
			AttachmentHashes: append([]string(nil), summary.AttachmentHashes...),
			UpdatedAt:        summary.UpdatedAt,
		})
	}
	return out, nil
}

type draftIndexOnlyDialer struct{}

func (draftIndexOnlyDialer) Dial(context.Context, string) (draftimap.Session, error) {
	return nil, errors.New("snapshot: draft index unexpectedly dialed IMAP")
}

// Server implements AgentDAVServiceServer.
type Server struct {
	agentv1.UnimplementedAgentDAVServiceServer
	identity IdentityResolver
	owner    MailboxOwner
	drafts   DraftIndexer
}

// New constructs a Snapshot server. drafts may be nil on agents that
// do not host the webmail draft path; SNAPSHOT_KIND_DRAFT requests
// then return FailedPrecondition.
func New(identity IdentityResolver, owner MailboxOwner, drafts DraftIndexer) *Server {
	return &Server{identity: identity, owner: owner, drafts: drafts}
}

const (
	maxMailboxAddressBytes  = 320
	maxSnapshotContactBytes = int64(4 * 1024 * 1024)
	maxVCardUIDBytes        = 255
	maxVCardNameBytes       = 512
	maxVCardEmailBytes      = 320
)

// Snapshot streams DAV index records to the panel.
func (s *Server) Snapshot(req *agentv1.SnapshotRequest, stream agentv1.AgentDAVService_SnapshotServer) error {
	if err := stream.Context().Err(); err != nil {
		return err
	}
	if s == nil || s.identity == nil || s.owner == nil {
		return status.Errorf(codes.FailedPrecondition, "snapshot server is not fully configured")
	}
	if req.GetTenantId() == "" || req.GetMailboxAddress() == "" {
		return status.Errorf(codes.InvalidArgument, "tenant_id and mailbox_address required")
	}
	if req.GetKind() == agentv1.SnapshotKind_SNAPSHOT_KIND_UNSPECIFIED {
		return status.Errorf(codes.InvalidArgument, "kind required")
	}
	if _, ok := snapshotSeqKind(req.GetKind()); !ok {
		return status.Errorf(codes.InvalidArgument, "unsupported kind %v", req.GetKind())
	}
	mailbox, err := canonicalMailbox(req.GetMailboxAddress())
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "%v", err)
	}
	owner, err := s.owner.OwnerUsername(stream.Context(), req.GetTenantId(), mailbox)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "mailbox ownership lookup failed: %v", err)
	}
	id, err := s.identity.LoadTenantIdentity(req.GetTenantId(), owner)
	if err != nil {
		return status.Errorf(codes.PermissionDenied, "tenant identity lookup failed: %v", err)
	}
	paths, err := store.PathsFor(id.HomeDir)
	if err != nil {
		return status.Errorf(codes.FailedPrecondition, "paths: %v", err)
	}
	if req.GetKind() == agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT && s.drafts == nil {
		return status.Errorf(codes.FailedPrecondition, "draft indexer not configured on this agent")
	}

	seq, err := currentSeq(stream.Context(), paths, mailbox, req.GetKind())
	if err != nil {
		return status.Errorf(codes.Internal, "read dav sequence: %v", err)
	}
	if req.GetSinceSeq() > 0 && seq <= req.GetSinceSeq() {
		return nil
	}

	now := time.Now().UTC()
	switch req.GetKind() {
	case agentv1.SnapshotKind_SNAPSHOT_KIND_ADDRESSBOOK:
		return walkCollectionDirs(stream, paths, store.AddressbooksSubdir, req.GetKind(), now, seq)
	case agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT:
		return walkContacts(stream, paths, now, seq)
	case agentv1.SnapshotKind_SNAPSHOT_KIND_RECIPIENT:
		return walkRecipients(stream, paths, now, seq)
	case agentv1.SnapshotKind_SNAPSHOT_KIND_CALENDAR:
		return walkCollectionDirs(stream, paths, store.CalendarsSubdir, req.GetKind(), now, seq)
	case agentv1.SnapshotKind_SNAPSHOT_KIND_EVENT:
		// Event snapshot stub: the panel does not currently mirror
		// per-event metadata; only sync flags are tracked. Emit zero
		// records.
		return nil
	case agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT:
		return s.walkDrafts(stream, id, mailbox, now, seq)
	default:
		return status.Errorf(codes.InvalidArgument, "unsupported kind %v", req.GetKind())
	}
}

func currentSeq(ctx context.Context, paths store.Paths, mailbox string, kind agentv1.SnapshotKind) (uint64, error) {
	seqKind, ok := snapshotSeqKind(kind)
	if !ok {
		return 0, nil
	}
	return store.NewSeq(paths).Read(ctx, mailbox, seqKind)
}

func snapshotSeqKind(kind agentv1.SnapshotKind) (string, bool) {
	switch kind {
	case agentv1.SnapshotKind_SNAPSHOT_KIND_ADDRESSBOOK, agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT:
		return store.SeqKindAddressbook, true
	case agentv1.SnapshotKind_SNAPSHOT_KIND_RECIPIENT:
		return store.SeqKindRecipient, true
	case agentv1.SnapshotKind_SNAPSHOT_KIND_CALENDAR, agentv1.SnapshotKind_SNAPSHOT_KIND_EVENT:
		return store.SeqKindCalendar, true
	case agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT:
		return store.SeqKindDraft, true
	default:
		return "", false
	}
}

// walkDrafts streams DraftIndexRecord entries from the configured
// DraftIndexer as SNAPSHOT_KIND_DRAFT records. Each record's
// metadata map mirrors `webmail.draft.changed` so the panel
// consumer can apply it through the same code path that handles
// live events.
//
// `now` is the wall-clock the snapshot Server stamped for this
// stream; `seq` is the per-mailbox draft sequence the meta store
// reports. Every emitted record carries the same seq so the panel
// advances its cursor to the snapshot's high-watermark.
func (s *Server) walkDrafts(stream agentv1.AgentDAVService_SnapshotServer, identity state.TenantIdentity, mailbox string, now time.Time, seq uint64) error {
	if s.drafts == nil {
		return status.Errorf(codes.FailedPrecondition, "draft indexer not configured on this agent")
	}
	records, err := s.drafts.IndexDrafts(stream.Context(), identity, mailbox)
	if err != nil {
		if errors.Is(err, ErrDraftIndexerNotConfigured) {
			return status.Errorf(codes.FailedPrecondition, "draft indexer not configured")
		}
		return status.Errorf(codes.Internal, "draft index: %v", err)
	}
	for _, rec := range records {
		md, ok, err := draftRecordMetadata(rec, identity.TenantID, mailbox, seq)
		if err != nil {
			return status.Errorf(codes.Internal, "encode draft metadata: %v", err)
		}
		if !ok {
			continue
		}
		if err := stream.Send(&agentv1.SnapshotRecord{
			Kind:       agentv1.SnapshotKind_SNAPSHOT_KIND_DRAFT,
			Seq:        seq,
			OccurredAt: timestamppb.New(now),
			Metadata:   md,
		}); err != nil {
			return err
		}
	}
	return nil
}

const (
	maxDraftIDBytes       = 128
	maxDraftRevisionBytes = 32
	maxDraftPreviewBytes  = 200
)

func draftRecordMetadata(rec DraftIndexRecord, tenantID, mailbox string, seq uint64) (map[string]string, bool, error) {
	draftID, ok := safeDraftID(rec.DraftID)
	if !ok {
		return nil, false, nil
	}
	revision, ok := safeDraftRevision(rec.Revision)
	if !ok || rec.UpdatedAt.IsZero() || rec.AttachmentCount < 0 {
		return nil, false, nil
	}
	hashes, ok := safeDraftHashes(rec.AttachmentHashes)
	if !ok || rec.AttachmentCount != len(hashes) {
		return nil, false, nil
	}
	hashesJSON, err := jsonHashesPayload(hashes)
	if err != nil {
		return nil, false, err
	}
	md := map[string]string{
		"kind":                   "draft",
		"tenant_id":              tenantID,
		"mailbox":                mailbox,
		"draft_id":               draftID,
		"revision":               revision,
		"attachment_count":       strconv.Itoa(len(hashes)),
		"attachment_hashes_json": hashesJSON,
		"updated_at":             rec.UpdatedAt.UTC().Format(time.RFC3339),
		"seq":                    strconv.FormatUint(seq, 10),
	}
	if subject, ok := safeDraftPreview(rec.Subject); ok && subject != "" {
		md["subject"] = subject
	}
	if toPreview, ok := safeDraftPreview(rec.ToPreview); ok && toPreview != "" {
		md["to_preview"] = toPreview
	}
	if ccPreview, ok := safeDraftPreview(rec.CcPreview); ok && ccPreview != "" {
		md["cc_preview"] = ccPreview
	}
	return md, true, nil
}

func safeDraftID(in string) (string, bool) {
	v := strings.TrimSpace(in)
	if v == "" || len(v) > maxDraftIDBytes {
		return "", false
	}
	for _, r := range v {
		if unicode.IsControl(r) || r == '/' || r == '\\' || r == ':' {
			return "", false
		}
	}
	return v, true
}

func safeDraftRevision(in string) (string, bool) {
	v := strings.TrimSpace(in)
	if v == "" || len(v) > maxDraftRevisionBytes {
		return "", false
	}
	uv, uid, ok := strings.Cut(v, ":")
	if !ok {
		return "", false
	}
	uvN, err := strconv.ParseUint(uv, 10, 32)
	if err != nil || uvN == 0 {
		return "", false
	}
	uidN, err := strconv.ParseUint(uid, 10, 32)
	if err != nil || uidN == 0 {
		return "", false
	}
	return v, true
}

func safeDraftHashes(in []string) ([]string, bool) {
	if len(in) == 0 {
		return []string{}, true
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		hash := strings.ToLower(strings.TrimSpace(raw))
		if err := store.ValidateBlobHash(hash); err != nil {
			return nil, false
		}
		if _, ok := seen[hash]; ok {
			continue
		}
		seen[hash] = struct{}{}
		out = append(out, hash)
	}
	return out, true
}

func safeDraftPreview(in string) (string, bool) {
	v := strings.TrimSpace(in)
	if v == "" {
		return "", true
	}
	if len(v) > maxDraftPreviewBytes {
		return "", false
	}
	for _, r := range v {
		if r == '\uFFFD' || unicode.IsControl(r) {
			return "", false
		}
	}
	return v, true
}

func jsonHashesPayload(hashes []string) (string, error) {
	out, err := json.Marshal(hashes)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// snapshotHook, when set by a test, runs at stage "walk" once a walker has
// resolved the directory it streams and right before it lists or reads
// it: the window in which a tenant can swap that directory for a link.
var snapshotHook func(stage string)

func runSnapshotHook(stage string) {
	if snapshotHook != nil {
		snapshotHook(stage)
	}
}

// openSnapshotDir opens the directory reached from the tenant home through
// names without following links. The agent runs as root and the tenant
// owns every entry below its home, so the walkers list and read only
// relative to this handle: a link swapped in for any entry afterwards
// cannot redirect them to another tenant's files. A missing directory
// returns nil and no error.
func openSnapshotDir(paths store.Paths, names ...string) (*tenantfs.Dir, error) {
	dir, err := store.OpenTenantDir(paths, names...)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "open %s: %v", filepath.Join(names...), err)
	}
	return dir, nil
}

// subdirNames lists the entries of dir that are directories named as valid
// collection slugs, inspected without following links.
func subdirNames(dir *tenantfs.Dir) ([]string, error) {
	names, err := dir.ReadDirNames()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read %s: %v", dir.Path(), err)
	}
	out := make([]string, 0, len(names))
	for _, name := range names {
		if store.ValidateSlug(name) != nil {
			continue
		}
		info, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, status.Errorf(codes.Internal, "inspect %s: %v", name, err)
		}
		if info.IsDir() {
			out = append(out, name)
		}
	}
	return out, nil
}

func walkCollectionDirs(stream agentv1.AgentDAVService_SnapshotServer, paths store.Paths, subdir string, kind agentv1.SnapshotKind, now time.Time, seq uint64) (err error) {
	dir, err := openSnapshotDir(paths, store.DAVDir, subdir)
	if err != nil || dir == nil {
		return err
	}
	defer func() { err = closeSnapshotDir(err, dir) }()
	runSnapshotHook("walk")
	slugs, err := subdirNames(dir)
	if err != nil {
		return err
	}
	for _, slug := range slugs {
		if err := stream.Send(&agentv1.SnapshotRecord{
			Kind:       kind,
			Seq:        seq,
			OccurredAt: timestamppb.New(now),
			Metadata: map[string]string{
				"slug": slug,
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

func walkContacts(stream agentv1.AgentDAVService_SnapshotServer, paths store.Paths, now time.Time, seq uint64) (err error) {
	dir, err := openSnapshotDir(paths, store.DAVDir, store.AddressbooksSubdir)
	if err != nil || dir == nil {
		return err
	}
	defer func() { err = closeSnapshotDir(err, dir) }()
	runSnapshotHook("walk")
	books, err := subdirNames(dir)
	if err != nil {
		return err
	}
	for _, slug := range books {
		if err := walkContactBook(stream, dir, slug, now, seq); err != nil {
			return err
		}
	}
	return nil
}

// walkContactBook streams the contacts of the addressbook slug in
// addressbooks. A link, a FIFO or any other non-regular file among them
// is an error, found without blocking.
func walkContactBook(stream agentv1.AgentDAVService_SnapshotServer, addressbooks *tenantfs.Dir, slug string, now time.Time, seq uint64) (err error) {
	book, err := addressbooks.OpenDir(slug)
	if err != nil {
		return status.Errorf(codes.Internal, "open addressbook %s: %v", slug, err)
	}
	defer func() { err = closeSnapshotDir(err, book) }()
	items, err := book.ReadDirNames()
	if err != nil {
		return status.Errorf(codes.Internal, "read addressbook %s: %v", slug, err)
	}
	for _, item := range items {
		if store.ValidateUID(item) != nil {
			continue
		}
		// Clients may save a contact under a name without the suffix. As in
		// the CardDAV listing, its content then tells it from other files.
		standardName := strings.HasSuffix(item, ".vcf")
		info, err := book.Lstat(item)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return status.Errorf(codes.Internal, "inspect contact %s: %v", item, err)
		}
		if info.IsDir() || (!standardName && (!info.IsRegular() || info.Size > maxSnapshotContactBytes)) {
			continue
		}
		body, err := readRegularFile(book, item, maxSnapshotContactBytes)
		if err != nil {
			if errors.Is(err, errSnapshotResourceLarge) {
				return status.Errorf(codes.ResourceExhausted, "read contact %s: %v", item, err)
			}
			return status.Errorf(codes.Internal, "read contact %s: %v", item, err)
		}
		if !standardName && !bytes.HasPrefix(body, []byte("BEGIN:VCARD\r\n")) {
			continue
		}
		meta := vcardMetadata(body)
		meta["addressbook_slug"] = slug
		meta["etag"] = store.ETag(body)
		if err := stream.Send(&agentv1.SnapshotRecord{
			Kind:       agentv1.SnapshotKind_SNAPSHOT_KIND_CONTACT,
			Seq:        seq,
			OccurredAt: timestamppb.New(now),
			Metadata:   meta,
		}); err != nil {
			return err
		}
	}
	return nil
}

// closeSnapshotDir closes dir, reporting a close failure only when the walk
// itself succeeded so the walk's own status reaches the client unchanged.
func closeSnapshotDir(err error, dir *tenantfs.Dir) error {
	if closeErr := dir.Close(); closeErr != nil && err == nil {
		return status.Errorf(codes.Internal, "close %s: %v", dir.Path(), closeErr)
	}
	return err
}

func walkRecipients(stream agentv1.AgentDAVService_SnapshotServer, paths store.Paths, now time.Time, seq uint64) (err error) {
	dav, err := openSnapshotDir(paths, store.DAVDir)
	if err != nil || dav == nil {
		return err
	}
	defer func() { err = closeSnapshotDir(err, dav) }()
	runSnapshotHook("walk")
	file := store.RecipientHistoryFile
	f, _, err := dav.OpenFile(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return status.Errorf(codes.Internal, "open %s: %v", file, err)
	}
	defer f.Close() //nolint:errcheck // read-only cleanup; read errors are reported above.
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		meta := map[string]string{}
		for k, v := range row {
			meta[k] = fmt.Sprint(v)
		}
		if err := stream.Send(&agentv1.SnapshotRecord{
			Kind:       agentv1.SnapshotKind_SNAPSHOT_KIND_RECIPIENT,
			Seq:        seq,
			OccurredAt: timestamppb.New(now),
			Metadata:   meta,
		}); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return status.Errorf(codes.Internal, "scan %s: %v", file, err)
	}
	return nil
}

func vcardMetadata(body []byte) map[string]string {
	out := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 1024), 64*1024)
	inCard := false
	ended := false
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		switch {
		case strings.EqualFold(strings.TrimSpace(line), "BEGIN:VCARD"):
			inCard = true
			continue
		case strings.EqualFold(strings.TrimSpace(line), "END:VCARD"):
			ended = true
			inCard = false
			continue
		case !inCard:
			continue
		}
		name, value, ok := splitVCardContentLine(line)
		if !ok {
			continue
		}
		switch name {
		case "UID":
			if _, exists := out["uid"]; exists {
				continue
			}
			value, ok := safeVCardMetadataValue(value, maxVCardUIDBytes)
			if !ok || store.ValidateUID(value) != nil {
				continue
			}
			out["uid"] = value
		case "FN":
			if _, exists := out["formatted_name"]; exists {
				continue
			}
			value, ok := safeVCardMetadataValue(value, maxVCardNameBytes)
			if ok {
				out["formatted_name"] = value
			}
		case "EMAIL":
			if _, exists := out["primary_email"]; exists {
				continue
			}
			value, ok := safeVCardMetadataValue(value, maxVCardEmailBytes)
			if !ok {
				continue
			}
			email, err := canonicalMailbox(value)
			if err != nil {
				continue
			}
			out["primary_email"] = email
		}
	}
	if !ended {
		return map[string]string{}
	}
	return out
}

// CanonicalMailbox is the exported wrapper used by the Phase 7-B
// AgentWebmailImportService handler so the import path validates and
// canonicalises mailbox addresses through the same rules the snapshot
// server applies.
func CanonicalMailbox(addr string) (string, error) {
	return canonicalMailbox(addr)
}

func canonicalMailbox(addr string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(addr))
	if trimmed == "" {
		return "", errors.New("mailbox address is empty")
	}
	if len(trimmed) > maxMailboxAddressBytes {
		return "", fmt.Errorf("invalid mailbox %q: exceeds %d bytes", addr, maxMailboxAddressBytes)
	}
	if strings.Count(trimmed, "@") != 1 {
		return "", fmt.Errorf("invalid mailbox %q: must be a full address", addr)
	}
	local, domain, ok := strings.Cut(trimmed, "@")
	if !ok || local == "" || domain == "" {
		return "", fmt.Errorf("invalid mailbox %q: must be a full address", addr)
	}
	if local != strings.TrimSpace(local) || domain != strings.TrimSpace(domain) {
		return "", fmt.Errorf("invalid mailbox %q: contains whitespace", addr)
	}
	if strings.ContainsAny(trimmed, "\x00\r\n\t /\\:") {
		return "", fmt.Errorf("invalid mailbox %q: contains unsafe characters", addr)
	}
	if containsEncodedUnsafeMailboxSegment(local) || containsEncodedUnsafeMailboxSegment(domain) {
		return "", fmt.Errorf("invalid mailbox %q: contains unsafe encoded characters", addr)
	}
	for _, r := range trimmed {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("invalid mailbox %q: contains unsafe characters", addr)
		}
	}
	if strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return "", fmt.Errorf("invalid mailbox %q: has leading or trailing dot", addr)
	}
	return trimmed, nil
}

func containsEncodedUnsafeMailboxSegment(value string) bool {
	lower := strings.ToLower(value)
	return strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00")
}

func splitVCardContentLine(line string) (name, value string, ok bool) {
	before, after, found := strings.Cut(line, ":")
	if !found {
		return "", "", false
	}
	prop, _, _ := strings.Cut(before, ";")
	prop = strings.ToUpper(strings.TrimSpace(prop))
	if prop == "" || strings.ContainsAny(prop, "\x00\r\n\t ") {
		return "", "", false
	}
	return prop, after, true
}

func safeVCardMetadataValue(value string, maxBytes int) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxBytes {
		return "", false
	}
	if containsUnsafeVCardFragment(value) {
		return "", false
	}
	for _, r := range value {
		if r == '\uFFFD' || unicode.IsControl(r) {
			return "", false
		}
	}
	return value, true
}

func containsUnsafeVCardFragment(value string) bool {
	upper := strings.ToUpper(value)
	for _, token := range []string{"BEGIN:VCARD", "END:VCARD", "PHOTO;", "PHOTO:"} {
		if strings.Contains(upper, token) {
			return true
		}
	}
	return false
}

// readRegularFile reads the regular file name in dir, up to maxBytes when
// maxBytes is positive. A link, a FIFO or any other non-regular file is an
// error, found without blocking.
func readRegularFile(dir *tenantfs.Dir, name string, maxBytes int64) ([]byte, error) {
	f, info, err := dir.OpenFile(name)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only cleanup; read errors are reported below.
	if maxBytes > 0 && info.Size > maxBytes {
		return nil, fmt.Errorf("%w: file exceeds %d bytes", errSnapshotResourceLarge, maxBytes)
	}
	reader := io.Reader(f)
	if maxBytes > 0 {
		reader = io.LimitReader(f, maxBytes+1)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", f.Name(), err)
	}
	if maxBytes > 0 && int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("%w: file exceeds %d bytes", errSnapshotResourceLarge, maxBytes)
	}
	return body, nil
}
