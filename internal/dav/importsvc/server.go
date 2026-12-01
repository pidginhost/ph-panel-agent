// Package importsvc implements AgentWebmailImportService, the dedicated
// mTLS-only RPC surface used by the Phase 7-B panel-to-agent migrator
// (`phpanelctl migrate-webmail-tenant`). The handler is reachable only
// over the agent's mTLS-gated gRPC listener; tenant Basic auth, the
// user's IMAP password, and `ProvisioningService.ApplyChange` are not
// involved.
//
// Resolution mirrors AgentDAVService.Snapshot: the request supplies
// `tenant_id` and `mailbox_address`; the handler looks up the mailbox
// owner through the same state-store path, loads the persisted tenant
// identity, then forwards into the per-tenant CardDAV and recipient
// stores through dedicated idempotent import helpers
// (`backend.ImportAddressBook`, `backend.ImportContact`,
// `recipient.Recorder.Import`).
//
// All RPCs are idempotent and conflict-aware: re-running an already
// imported artifact succeeds with the existing identity, while a
// body-hash divergence on the same deterministic path returns
// FailedPrecondition so the migrator's ledger row stays at the failing
// cursor for operator intervention.
package importsvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/draftblobs"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/draftimap"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/recipient"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/snapshot"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

var (
	errMalformedUploadStream = errors.New("importsvc: malformed upload blob stream")
	errUploadSizeMismatch    = errors.New("importsvc: upload blob size mismatch")
)

// RecorderFactory builds a per-tenant recipient.Recorder for one
// AppendRecipientHistory call. The migrator runs the same recorder
// configuration as the runtime SMTP path so import + runtime advance
// the same per-mailbox sequence file; the factory exists so tests can
// substitute a recorder that does not require a real filesystem
// emitter wiring.
type RecorderFactory func(paths store.Paths, id state.TenantIdentity) (*recipient.Recorder, error)

// DraftWrapperFactory builds a per-tenant draftimap.Wrapper for one
// ImportDraft call. The migrator reuses the same wrapper the runtime
// drafthttp path uses so APPEND, refs-file, and event emission stay
// consistent across both surfaces.
type DraftWrapperFactory func(ctx context.Context, id state.TenantIdentity) (*draftimap.Wrapper, error)

// Server implements agentv1.AgentWebmailImportServiceServer. Construct
// with New; the zero value is not usable.
type Server struct {
	agentv1.UnimplementedAgentWebmailImportServiceServer

	identity      snapshot.IdentityResolver
	owner         snapshot.MailboxOwner
	backend       *backend.Backend
	recorder      RecorderFactory
	draftWrappers DraftWrapperFactory
	logger        *slog.Logger
}

// Option customises the import server.
type Option func(*Server)

// WithLogger overrides the default slog.Default() logger so callers
// can route import audit lines to a dedicated channel.
func WithLogger(l *slog.Logger) Option {
	return func(s *Server) {
		if l != nil {
			s.logger = l
		}
	}
}

// WithDraftWrapperFactory enables the Phase 7-B4 ImportDraft RPC. The
// factory is invoked once per ImportDraft call to obtain the
// per-tenant draftimap.Wrapper. When the factory is nil (or this
// option is not set), ImportDraft returns FailedPrecondition so the
// migrator surface degrades cleanly on agents that do not host the
// draftimap path.
func WithDraftWrapperFactory(f DraftWrapperFactory) Option {
	return func(s *Server) {
		s.draftWrappers = f
	}
}

// New constructs an import service handler. identity + owner reuse the
// snapshot interfaces so the agent dials the same state-store lookup
// the panel already trusts. backend supplies the CardDAV import path;
// recorder supplies the recipient-history bulk-import path.
func New(identity snapshot.IdentityResolver, owner snapshot.MailboxOwner, b *backend.Backend, recorder RecorderFactory, opts ...Option) (*Server, error) {
	if identity == nil {
		return nil, errors.New("importsvc: identity resolver is nil")
	}
	if owner == nil {
		return nil, errors.New("importsvc: mailbox owner is nil")
	}
	if b == nil {
		return nil, errors.New("importsvc: dav backend is nil")
	}
	if recorder == nil {
		return nil, errors.New("importsvc: recorder factory is nil")
	}
	s := &Server{
		identity: identity,
		owner:    owner,
		backend:  b,
		recorder: recorder,
		logger:   slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

// CreateAddressBook implements agentv1.AgentWebmailImportServiceServer.
func (s *Server) CreateAddressBook(ctx context.Context, req *agentv1.CreateAddressBookRequest) (*agentv1.CreateAddressBookResponse, error) {
	id, mailbox, err := s.resolveIdentity(ctx, req.GetTenantId(), req.GetMailboxAddress())
	if err != nil {
		return nil, err
	}
	slug := req.GetSlug()
	if slug == "" {
		return nil, status.Error(codes.InvalidArgument, "slug required")
	}
	davID := id
	davID.Username = mailbox
	created, err := s.backend.ImportAddressBook(ctx, davID, slug)
	if err != nil {
		return nil, importError(err, "addressbook")
	}
	s.logger.Info("webmail import addressbook",
		"tenant_id", id.TenantID,
		"mailbox", mailbox,
		"slug", slug,
		"created", created,
	)
	return &agentv1.CreateAddressBookResponse{Slug: slug, AlreadyExisted: !created}, nil
}

// PutContact implements agentv1.AgentWebmailImportServiceServer.
func (s *Server) PutContact(ctx context.Context, req *agentv1.PutContactRequest) (*agentv1.PutContactResponse, error) {
	id, mailbox, err := s.resolveIdentity(ctx, req.GetTenantId(), req.GetMailboxAddress())
	if err != nil {
		return nil, err
	}
	slug := req.GetAddressbookSlug()
	resource := req.GetResourceName()
	body := req.GetVcard()
	if slug == "" {
		return nil, status.Error(codes.InvalidArgument, "addressbook_slug required")
	}
	if resource == "" {
		return nil, status.Error(codes.InvalidArgument, "resource_name required")
	}
	if len(body) == 0 {
		return nil, status.Error(codes.InvalidArgument, "vcard body required")
	}
	if _, err := backend.ValidateContactBody(body); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	davID := id
	davID.Username = mailbox
	etag, created, err := s.backend.ImportContact(ctx, davID, slug, resource, body)
	if err != nil {
		return nil, importError(err, "contact")
	}
	s.logger.Info("webmail import contact",
		"tenant_id", id.TenantID,
		"mailbox", mailbox,
		"slug", slug,
		"resource", resource,
		"created", created,
	)
	return &agentv1.PutContactResponse{Etag: etag, AlreadyExisted: !created}, nil
}

// CreateCalendar implements agentv1.AgentWebmailImportServiceServer.
func (s *Server) CreateCalendar(ctx context.Context, req *agentv1.CreateCalendarRequest) (*agentv1.CreateCalendarResponse, error) {
	id, mailbox, err := s.resolveIdentity(ctx, req.GetTenantId(), req.GetMailboxAddress())
	if err != nil {
		return nil, err
	}
	slug := req.GetSlug()
	if slug == "" {
		return nil, status.Error(codes.InvalidArgument, "slug required")
	}
	davID := id
	davID.Username = mailbox
	created, err := s.backend.ImportCalendar(ctx, davID, slug)
	if err != nil {
		return nil, importError(err, "calendar")
	}
	s.logger.Info("webmail import calendar",
		"tenant_id", id.TenantID,
		"mailbox", mailbox,
		"slug", slug,
		"created", created,
	)
	return &agentv1.CreateCalendarResponse{Slug: slug, AlreadyExisted: !created}, nil
}

// PutEvent implements agentv1.AgentWebmailImportServiceServer.
func (s *Server) PutEvent(ctx context.Context, req *agentv1.PutEventRequest) (*agentv1.PutEventResponse, error) {
	id, mailbox, err := s.resolveIdentity(ctx, req.GetTenantId(), req.GetMailboxAddress())
	if err != nil {
		return nil, err
	}
	slug := req.GetCalendarSlug()
	resource := req.GetResourceName()
	body := req.GetIcal()
	if slug == "" {
		return nil, status.Error(codes.InvalidArgument, "calendar_slug required")
	}
	if resource == "" {
		return nil, status.Error(codes.InvalidArgument, "resource_name required")
	}
	if len(body) == 0 {
		return nil, status.Error(codes.InvalidArgument, "ical body required")
	}
	if _, err := backend.ValidateEventBody(body); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	davID := id
	davID.Username = mailbox
	etag, created, err := s.backend.ImportEvent(ctx, davID, slug, resource, body)
	if err != nil {
		return nil, importError(err, "event")
	}
	s.logger.Info("webmail import event",
		"tenant_id", id.TenantID,
		"mailbox", mailbox,
		"slug", slug,
		"resource", resource,
		"created", created,
	)
	return &agentv1.PutEventResponse{Etag: etag, AlreadyExisted: !created}, nil
}

// ImportUploadBlob implements agentv1.AgentWebmailImportServiceServer.
//
// Stream contract: the first message MUST carry metadata; every
// subsequent message MUST carry a chunk. The server hashes the body
// mid-stream and rejects content whose SHA-256 does not match the
// metadata. Idempotent: a body that matches an existing blob's
// SHA-256 returns OK with already_existed=true without rewriting the
// on-disk bytes.
func (s *Server) ImportUploadBlob(stream agentv1.AgentWebmailImportService_ImportUploadBlobServer) error {
	first, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return status.Error(codes.InvalidArgument, "import upload blob stream is empty")
		}
		return importStreamError(err)
	}
	if first == nil {
		return status.Error(codes.InvalidArgument, "first stream message must carry metadata")
	}
	meta := first.GetMetadata()
	if meta == nil {
		return status.Error(codes.InvalidArgument, "first stream message must carry metadata")
	}
	ctx := stream.Context()
	id, mailbox, err := s.resolveIdentity(ctx, meta.GetTenantId(), meta.GetMailboxAddress())
	if err != nil {
		return err
	}
	hashHex := strings.ToLower(strings.TrimSpace(meta.GetSha256Hex()))
	if err := store.ValidateBlobHash(hashHex); err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid sha256_hex: %v", err)
	}
	const maxImportBlobBytes int64 = 50 * 1024 * 1024
	expectedSize := int64(meta.GetSizeBytes()) // #nosec G115 -- size_bytes is panel-supplied and re-validated against streamed length
	if expectedSize < 0 || expectedSize > maxImportBlobBytes {
		return status.Errorf(codes.InvalidArgument, "size_bytes %d outside [0, %d]", expectedSize, maxImportBlobBytes)
	}

	davID := id
	davID.Username = mailbox
	paths, err := store.PathsFor(davID.HomeDir)
	if err != nil {
		return status.Errorf(codes.FailedPrecondition, "resolve paths: %v", err)
	}

	chunkReader := newExactSizeReader(newStreamChunkReader(stream), expectedSize)
	existed, written, writeErr := draftblobs.WriteBlob(ctx, paths, davID, hashHex, chunkReader, maxImportBlobBytes)
	if writeErr != nil {
		return importBlobError(writeErr)
	}
	if written != expectedSize {
		return status.Errorf(codes.InvalidArgument,
			"size mismatch: expected %d bytes, wrote %d", expectedSize, written)
	}

	s.logger.Info("webmail import upload blob",
		"tenant_id", id.TenantID,
		"mailbox", mailbox,
		"sha256", hashHex,
		"size", written,
		"already_existed", existed,
	)
	return stream.SendAndClose(&agentv1.ImportUploadBlobResponse{
		Sha256Hex:      hashHex,
		AlreadyExisted: existed,
		SizeBytes:      uint64(written), // #nosec G115 -- bounded above by maxImportBlobBytes
	})
}

// ImportDraft implements agentv1.AgentWebmailImportServiceServer.
//
// Wraps the runtime draftimap.Wrapper.Save call with first-time
// (IfMatch=nil) semantics; idempotency rides on a prior revision
// already present in the per-tenant refs file: a second ImportDraft
// for the same draft_id with the same MIME body returns
// already_existed=true without re-APPENDing. A second call with a
// different body returns FailedPrecondition because the migrator
// must not silently replace operator data.
func (s *Server) ImportDraft(ctx context.Context, req *agentv1.ImportDraftRequest) (*agentv1.ImportDraftResponse, error) {
	if s.draftWrappers == nil {
		return nil, status.Error(codes.FailedPrecondition, "draftimap wrappers not enabled on this agent")
	}
	id, mailbox, err := s.resolveIdentity(ctx, req.GetTenantId(), req.GetMailboxAddress())
	if err != nil {
		return nil, err
	}
	draftID := strings.TrimSpace(req.GetDraftId())
	if draftID == "" {
		return nil, status.Error(codes.InvalidArgument, "draft_id required")
	}
	body := req.GetMimeBody()
	if len(body) == 0 {
		return nil, status.Error(codes.InvalidArgument, "mime_body required")
	}
	const maxImportDraftBytes = 50 * 1024 * 1024
	if len(body) > maxImportDraftBytes {
		return nil, status.Errorf(codes.InvalidArgument, "mime_body exceeds %d bytes", maxImportDraftBytes)
	}
	attachments := req.GetAttachmentSha256()

	davID := id
	davID.Username = mailbox
	wrapper, err := s.draftWrappers(ctx, davID)
	if err != nil {
		if st := contextStatus(err); st != nil {
			return nil, st
		}
		return nil, status.Errorf(codes.Internal, "draftimap wrapper: %v", err)
	}

	in := draftimap.SaveInput{
		DraftID:          draftID,
		MIMEBody:         body,
		AttachmentHashes: attachments,
		// IfMatch nil so the wrapper enforces the first-save invariant.
		// A duplicate draft_id will surface via ErrRevisionConflict.
	}
	rev, err := wrapper.Save(ctx, mailbox, in)
	if err != nil {
		if errors.Is(err, draftimap.ErrRevisionConflict) {
			return s.importExistingDraftResponse(ctx, wrapper, id, mailbox, draftID, body, attachments)
		}
		if errors.Is(err, draftimap.ErrBadInput) {
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
		if st := contextStatus(err); st != nil {
			return nil, st
		}
		return nil, status.Errorf(codes.Internal, "draft import failed: %v", err)
	}
	s.logger.Info("webmail import draft",
		"tenant_id", id.TenantID,
		"mailbox", mailbox,
		"draft_id", draftID,
		"revision", rev.String(),
	)
	return &agentv1.ImportDraftResponse{Revision: rev.String()}, nil
}

func (s *Server) importExistingDraftResponse(ctx context.Context, wrapper *draftimap.Wrapper, id state.TenantIdentity, mailbox, draftID string, body []byte, attachments []string) (*agentv1.ImportDraftResponse, error) {
	existingBody, existingHashes, existingRev, err := wrapper.Get(ctx, mailbox, draftID)
	if err != nil {
		if errors.Is(err, draftimap.ErrNotFound) {
			return nil, status.Error(codes.FailedPrecondition, "draft already indexed but existing body is missing")
		}
		if errors.Is(err, draftimap.ErrBadInput) {
			return nil, status.Errorf(codes.InvalidArgument, "%v", err)
		}
		if st := contextStatus(err); st != nil {
			return nil, st
		}
		return nil, status.Errorf(codes.Internal, "verify existing draft: %v", err)
	}
	wantHashes, err := canonicalImportAttachmentHashes(attachments)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "%v", err)
	}
	if !bytes.Equal(existingBody, body) || !slices.Equal(existingHashes, wantHashes) {
		return nil, status.Error(codes.FailedPrecondition, "draft already imported with different body")
	}
	s.logger.Info("webmail import draft",
		"tenant_id", id.TenantID,
		"mailbox", mailbox,
		"draft_id", draftID,
		"revision", existingRev.String(),
		"already_existed", true,
	)
	return &agentv1.ImportDraftResponse{Revision: existingRev.String(), AlreadyExisted: true}, nil
}

// AppendRecipientHistory implements agentv1.AgentWebmailImportServiceServer.
func (s *Server) AppendRecipientHistory(ctx context.Context, req *agentv1.AppendRecipientHistoryRequest) (*agentv1.AppendRecipientHistoryResponse, error) {
	id, mailbox, err := s.resolveIdentity(ctx, req.GetTenantId(), req.GetMailboxAddress())
	if err != nil {
		return nil, err
	}
	entries := req.GetEntries()
	if len(entries) == 0 {
		return &agentv1.AppendRecipientHistoryResponse{}, nil
	}
	paths, err := store.PathsFor(id.HomeDir)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "paths: %v", err)
	}
	rec, err := s.recorder(paths, id)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "recorder: %v", err)
	}
	importEntries := make([]recipient.ImportEntry, 0, len(entries))
	for _, e := range entries {
		ts := e.GetLastSeenAt()
		if ts == nil {
			return nil, status.Errorf(codes.InvalidArgument, "entry %q: last_seen_at required", e.GetEmailLower())
		}
		if err := ts.CheckValid(); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "entry %q: invalid last_seen_at: %v", e.GetEmailLower(), err)
		}
		importEntries = append(importEntries, recipient.ImportEntry{
			EmailLower:  e.GetEmailLower(),
			DisplayName: e.GetDisplayName(),
			HitCount:    e.GetHitCount(),
			LastSeenAt:  ts.AsTime(),
		})
	}
	imported, skipped, err := rec.Import(ctx, mailbox, importEntries)
	if err != nil {
		return nil, importError(err, "recipient")
	}
	s.logger.Info("webmail import recipient",
		"tenant_id", id.TenantID,
		"mailbox", mailbox,
		"imported", imported,
		"skipped", skipped,
	)
	return &agentv1.AppendRecipientHistoryResponse{Imported: imported, Skipped: skipped}, nil
}

// resolveIdentity mirrors the snapshot server's tenant resolution path
// so the import RPC trusts the same state-store data.
func (s *Server) resolveIdentity(ctx context.Context, tenantID, mailboxAddress string) (state.TenantIdentity, string, error) {
	if tenantID == "" || mailboxAddress == "" {
		return state.TenantIdentity{}, "", status.Error(codes.InvalidArgument, "tenant_id and mailbox_address required")
	}
	mailbox, err := snapshot.CanonicalMailbox(mailboxAddress)
	if err != nil {
		return state.TenantIdentity{}, "", status.Errorf(codes.InvalidArgument, "%v", err)
	}
	owner, err := s.owner.OwnerUsername(ctx, tenantID, mailbox)
	if err != nil {
		if st := contextStatus(err); st != nil {
			return state.TenantIdentity{}, "", st
		}
		return state.TenantIdentity{}, "", status.Errorf(codes.PermissionDenied, "mailbox ownership lookup failed: %v", err)
	}
	id, err := s.identity.LoadTenantIdentity(tenantID, owner)
	if err != nil {
		if st := contextStatus(err); st != nil {
			return state.TenantIdentity{}, "", st
		}
		return state.TenantIdentity{}, "", status.Errorf(codes.PermissionDenied, "tenant identity lookup failed: %v", err)
	}
	return id, mailbox, nil
}

// importError maps the dedicated import errors to gRPC codes. A vCard
// body mismatch becomes FailedPrecondition so the migrator's ledger
// row stays at the failing cursor. Validation failures (slug/uid)
// become InvalidArgument. Everything else is Internal.
func importError(err error, kind string) error {
	if err == nil {
		return nil
	}
	if st := contextStatus(err); st != nil {
		return st
	}
	if errors.Is(err, backend.ErrContactBodyMismatch) {
		return status.Errorf(codes.FailedPrecondition, "%s body mismatch: %v", kind, err)
	}
	if errors.Is(err, backend.ErrEventBodyMismatch) {
		return status.Errorf(codes.FailedPrecondition, "%s body mismatch: %v", kind, err)
	}
	if errors.Is(err, backend.ErrAddressBookMissing) {
		return status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	if errors.Is(err, backend.ErrCalendarMissing) {
		return status.Errorf(codes.FailedPrecondition, "%v", err)
	}
	// Validation strings come from backend.ImportAddressBook / ImportContact;
	// the prefix is stable.
	msg := err.Error()
	if isValidationError(msg) {
		return status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return status.Errorf(codes.Internal, "%s import failed: %v", kind, err)
}

func contextStatus(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, context.Canceled.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, context.DeadlineExceeded.Error())
	default:
		return nil
	}
}

// streamChunkReader adapts the ImportUploadBlob server stream to an
// io.Reader so the draftblobs.WriteBlob streaming path can consume
// the body. It enforces the proto stream invariant: every message
// after the first MUST set chunk (oneof.chunk), never metadata.
type streamChunkReader struct {
	stream agentv1.AgentWebmailImportService_ImportUploadBlobServer
	buf    []byte
	done   bool
	err    error
}

func newStreamChunkReader(stream agentv1.AgentWebmailImportService_ImportUploadBlobServer) *streamChunkReader {
	return &streamChunkReader{stream: stream}
}

// Read implements io.Reader. Errors observed during Recv are returned
// as wrapped errors so the WriteBlob path can surface them unchanged;
// importBlobError translates them at the RPC boundary.
func (r *streamChunkReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	for len(r.buf) == 0 && !r.done {
		msg, err := r.stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				r.done = true
				if len(r.buf) == 0 {
					return 0, io.EOF
				}
				break
			}
			r.err = err
			return 0, err
		}
		if msg == nil {
			r.err = fmt.Errorf("%w: stream message after metadata must carry chunk", errMalformedUploadStream)
			return 0, r.err
		}
		switch payload := msg.GetPayload().(type) {
		case *agentv1.ImportUploadBlobRequest_Chunk:
			if len(payload.Chunk) == 0 {
				continue
			}
			r.buf = payload.Chunk
		case *agentv1.ImportUploadBlobRequest_Metadata:
			r.err = fmt.Errorf("%w: metadata may only appear in the first message", errMalformedUploadStream)
			return 0, r.err
		default:
			r.err = fmt.Errorf("%w: stream message after metadata must carry chunk", errMalformedUploadStream)
			return 0, r.err
		}
	}
	if len(r.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

type exactSizeReader struct {
	r    io.Reader
	want int64
	read int64
}

func newExactSizeReader(r io.Reader, want int64) *exactSizeReader {
	return &exactSizeReader{r: r, want: want}
}

func (r *exactSizeReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.read == r.want {
		var probe [1]byte
		n, err := r.r.Read(probe[:])
		if n > 0 {
			r.read += int64(n)
			return 0, fmt.Errorf("%w: expected %d bytes, received more", errUploadSizeMismatch, r.want)
		}
		if errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		return 0, err
	}
	remaining := r.want - r.read
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	n, err := r.r.Read(p)
	if n > 0 {
		r.read += int64(n)
	}
	if errors.Is(err, io.EOF) && r.read < r.want {
		return n, fmt.Errorf("%w: expected %d bytes, received %d", errUploadSizeMismatch, r.want, r.read)
	}
	return n, err
}

// importBlobError translates a draftblobs.WriteBlob error to a gRPC
// status. Hash mismatch -> FailedPrecondition (operator data quality
// issue, ledger stays at failing cursor). Size overflow ->
// InvalidArgument. Everything else -> Internal.
func importBlobError(err error) error {
	if err == nil {
		return nil
	}
	if st := contextStatus(err); st != nil {
		return st
	}
	if errors.Is(err, draftblobs.ErrBlobHashMismatch) {
		return status.Errorf(codes.FailedPrecondition, "blob body mismatch: %v", err)
	}
	if errors.Is(err, draftblobs.ErrBlobSizeOverflow) {
		return status.Errorf(codes.InvalidArgument, "%v", err)
	}
	if errors.Is(err, errMalformedUploadStream) {
		return status.Errorf(codes.InvalidArgument, "%v", err)
	}
	if errors.Is(err, errUploadSizeMismatch) {
		return status.Errorf(codes.InvalidArgument, "%v", err)
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "dav/draftblobs: invalid blob hash") ||
		strings.HasPrefix(msg, "dav/draftblobs: tenant identity required") {
		return status.Errorf(codes.InvalidArgument, "%v", err)
	}
	return status.Errorf(codes.Internal, "blob import failed: %v", err)
}

// importStreamError maps a non-EOF stream Recv error to a gRPC status.
func importStreamError(err error) error {
	if err == nil {
		return nil
	}
	if st := contextStatus(err); st != nil {
		return st
	}
	return status.Errorf(codes.Internal, "stream recv: %v", err)
}

func canonicalImportAttachmentHashes(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		h := strings.ToLower(strings.TrimSpace(raw))
		if err := store.ValidateBlobHash(h); err != nil {
			return nil, fmt.Errorf("attachment hash invalid: %w", err)
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	return out, nil
}

func isValidationError(msg string) bool {
	for _, prefix := range []string{
		"dav/backend: invalid addressbook slug",
		"dav/backend: invalid calendar slug",
		"dav/backend: invalid resource name",
		"dav/backend: empty vcard body",
		"dav/backend: vcard body exceeds",
		"dav/backend: empty ical body",
		"dav/backend: ical body exceeds",
		"dav/backend: parse ical",
		"dav/backend: invalid ical event",
		"dav/backend: tenant identity required",
		"dav/recipient: import entry",
		"dav/recipient: mailbox",
	} {
		if strings.HasPrefix(msg, prefix) {
			return true
		}
	}
	return false
}
