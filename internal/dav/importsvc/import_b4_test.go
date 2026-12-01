package importsvc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/draftimap"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/recipient"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/store"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// fakeUploadStream implements grpc.ClientStreamingServer for
// AgentWebmailImportService_ImportUploadBlob. Tests feed the stream a
// canned sequence of requests; the handler's SendAndClose result lands
// on the resp pointer.
type fakeUploadStream struct {
	ctx  context.Context
	reqs []*agentv1.ImportUploadBlobRequest
	resp *agentv1.ImportUploadBlobResponse
	idx  int
}

func (f *fakeUploadStream) Recv() (*agentv1.ImportUploadBlobRequest, error) {
	if f.idx >= len(f.reqs) {
		return nil, io.EOF
	}
	r := f.reqs[f.idx]
	f.idx++
	return r, nil
}

func (f *fakeUploadStream) SendAndClose(resp *agentv1.ImportUploadBlobResponse) error {
	f.resp = resp
	return nil
}

func (f *fakeUploadStream) Context() context.Context     { return f.ctx }
func (f *fakeUploadStream) SetHeader(metadata.MD) error  { return nil }
func (f *fakeUploadStream) SendHeader(metadata.MD) error { return nil }
func (f *fakeUploadStream) SetTrailer(metadata.MD)       {}
func (f *fakeUploadStream) SendMsg(m any) error          { return nil }
func (f *fakeUploadStream) RecvMsg(m any) error          { return nil }
func (f *fakeUploadStream) Method() string               { return "" }
func (f *fakeUploadStream) RPCService() string           { return "" }

func uploadHashOf(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func newUploadStream(t *testing.T, tenantID, mailbox string, body []byte) *fakeUploadStream {
	t.Helper()
	hash := uploadHashOf(body)
	const chunkSize = 1024
	reqs := []*agentv1.ImportUploadBlobRequest{
		{Payload: &agentv1.ImportUploadBlobRequest_Metadata{Metadata: &agentv1.ImportUploadBlobMetadata{
			TenantId: tenantID, MailboxAddress: mailbox, Sha256Hex: hash, SizeBytes: uint64(len(body)),
		}}},
	}
	for i := 0; i < len(body); i += chunkSize {
		end := i + chunkSize
		if end > len(body) {
			end = len(body)
		}
		reqs = append(reqs, &agentv1.ImportUploadBlobRequest{Payload: &agentv1.ImportUploadBlobRequest_Chunk{Chunk: body[i:end]}})
	}
	return &fakeUploadStream{ctx: context.Background(), reqs: reqs}
}

func TestImportUploadBlobHappyPath(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	body := []byte("the quick brown fox jumps over the lazy dog")
	stream := newUploadStream(t, id.TenantID, "alice@example.org", body)

	require.NoError(t, srv.ImportUploadBlob(stream))
	require.NotNil(t, stream.resp)
	assert.Equal(t, uploadHashOf(body), stream.resp.GetSha256Hex())
	assert.False(t, stream.resp.GetAlreadyExisted())
	assert.Equal(t, uint64(len(body)), stream.resp.GetSizeBytes())

	paths, err := store.PathsFor(id.HomeDir)
	require.NoError(t, err)
	got, err := os.ReadFile(filepath.Join(paths.DraftBlobsDir, uploadHashOf(body)))
	require.NoError(t, err)
	assert.Equal(t, body, got)
}

func TestImportUploadBlobIdempotent(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	body := []byte("idempotent upload body")

	stream1 := newUploadStream(t, id.TenantID, "alice@example.org", body)
	require.NoError(t, srv.ImportUploadBlob(stream1))
	require.False(t, stream1.resp.GetAlreadyExisted())

	stream2 := newUploadStream(t, id.TenantID, "alice@example.org", body)
	require.NoError(t, srv.ImportUploadBlob(stream2))
	assert.True(t, stream2.resp.GetAlreadyExisted())
}

func TestImportUploadBlobRejectsSizeMismatchWithoutCommittingBlob(t *testing.T) {
	body := []byte("body with exact hash but wrong declared size")
	hash := uploadHashOf(body)
	cases := []struct {
		name string
		size uint64
	}{
		{name: "declared too small", size: uint64(len(body) - 1)},
		{name: "declared too large", size: uint64(len(body) + 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			srv, id := newTestServer(t, home)
			stream := &fakeUploadStream{
				ctx: context.Background(),
				reqs: []*agentv1.ImportUploadBlobRequest{
					{Payload: &agentv1.ImportUploadBlobRequest_Metadata{Metadata: &agentv1.ImportUploadBlobMetadata{
						TenantId: id.TenantID, MailboxAddress: "alice@example.org", Sha256Hex: hash, SizeBytes: tc.size,
					}}},
					{Payload: &agentv1.ImportUploadBlobRequest_Chunk{Chunk: body}},
				},
			}

			err := srv.ImportUploadBlob(stream)
			require.Error(t, err)
			st, _ := status.FromError(err)
			assert.Equal(t, codes.InvalidArgument, st.Code())

			paths, pathErr := store.PathsFor(id.HomeDir)
			require.NoError(t, pathErr)
			_, statErr := os.Stat(filepath.Join(paths.DraftBlobsDir, hash))
			assert.True(t, os.IsNotExist(statErr), "size mismatch must not commit the blob")
		})
	}
}

func TestImportUploadBlobRejectsHashMismatch(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	bodyA := []byte("body A")
	bodyB := []byte("body B")
	hashA := uploadHashOf(bodyA)
	// Stream bodyB but advertise hashA.
	stream := &fakeUploadStream{
		ctx: context.Background(),
		reqs: []*agentv1.ImportUploadBlobRequest{
			{Payload: &agentv1.ImportUploadBlobRequest_Metadata{Metadata: &agentv1.ImportUploadBlobMetadata{
				TenantId: id.TenantID, MailboxAddress: "alice@example.org", Sha256Hex: hashA, SizeBytes: uint64(len(bodyB)),
			}}},
			{Payload: &agentv1.ImportUploadBlobRequest_Chunk{Chunk: bodyB}},
		},
	}
	err := srv.ImportUploadBlob(stream)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Contains(t, st.Message(), "blob body mismatch")
}

func TestImportUploadBlobRejectsBadHashHex(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	stream := &fakeUploadStream{
		ctx: context.Background(),
		reqs: []*agentv1.ImportUploadBlobRequest{
			{Payload: &agentv1.ImportUploadBlobRequest_Metadata{Metadata: &agentv1.ImportUploadBlobMetadata{
				TenantId: id.TenantID, MailboxAddress: "alice@example.org", Sha256Hex: "not-a-hash",
			}}},
		},
	}
	err := srv.ImportUploadBlob(stream)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestImportUploadBlobRejectsMetadataAfterFirst(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	body := []byte("x")
	hash := uploadHashOf(body)
	stream := &fakeUploadStream{
		ctx: context.Background(),
		reqs: []*agentv1.ImportUploadBlobRequest{
			{Payload: &agentv1.ImportUploadBlobRequest_Metadata{Metadata: &agentv1.ImportUploadBlobMetadata{
				TenantId: id.TenantID, MailboxAddress: "alice@example.org", Sha256Hex: hash, SizeBytes: 1,
			}}},
			{Payload: &agentv1.ImportUploadBlobRequest_Metadata{Metadata: &agentv1.ImportUploadBlobMetadata{
				TenantId: id.TenantID, MailboxAddress: "alice@example.org", Sha256Hex: hash, SizeBytes: 1,
			}}},
		},
	}
	err := srv.ImportUploadBlob(stream)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestImportUploadBlobRejectsMissingPayloadAfterMetadata(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	body := []byte{}
	hash := uploadHashOf(body)
	stream := &fakeUploadStream{
		ctx: context.Background(),
		reqs: []*agentv1.ImportUploadBlobRequest{
			{Payload: &agentv1.ImportUploadBlobRequest_Metadata{Metadata: &agentv1.ImportUploadBlobMetadata{
				TenantId: id.TenantID, MailboxAddress: "alice@example.org", Sha256Hex: hash, SizeBytes: 0,
			}}},
			{},
		},
	}
	err := srv.ImportUploadBlob(stream)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestImportUploadBlobRejectsEmptyStream(t *testing.T) {
	srv, _ := newTestServer(t, t.TempDir())
	stream := &fakeUploadStream{ctx: context.Background()}
	err := srv.ImportUploadBlob(stream)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestImportUploadBlobRejectsMissingMetadata(t *testing.T) {
	srv, _ := newTestServer(t, t.TempDir())
	stream := &fakeUploadStream{
		ctx: context.Background(),
		reqs: []*agentv1.ImportUploadBlobRequest{
			{Payload: &agentv1.ImportUploadBlobRequest_Chunk{Chunk: []byte("chunk-no-meta")}},
		},
	}
	err := srv.ImportUploadBlob(stream)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestImportUploadBlobRejectsOversizeMetadata(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	body := []byte("oversize")
	hash := uploadHashOf(body)
	stream := &fakeUploadStream{
		ctx: context.Background(),
		reqs: []*agentv1.ImportUploadBlobRequest{
			{Payload: &agentv1.ImportUploadBlobRequest_Metadata{Metadata: &agentv1.ImportUploadBlobMetadata{
				TenantId: id.TenantID, MailboxAddress: "alice@example.org", Sha256Hex: hash, SizeBytes: 100 * 1024 * 1024,
			}}},
		},
	}
	err := srv.ImportUploadBlob(stream)
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

// stubIMAP is a minimal in-memory IMAP that implements
// draftimap.Dialer + draftimap.Session for ImportDraft tests.
type stubIMAP struct {
	mu          sync.Mutex
	uidValidity uint32
	uidNext     uint32
	bodies      map[uint32][]byte
	appendCount int32
}

func newStubIMAP() *stubIMAP {
	return &stubIMAP{uidValidity: 7, uidNext: 200, bodies: map[uint32][]byte{}}
}

func (s *stubIMAP) Dial(_ context.Context, _ string) (draftimap.Session, error) { return s, nil }
func (s *stubIMAP) UIDValidity(_ context.Context, _ string) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.uidValidity, nil
}
func (s *stubIMAP) Append(_ context.Context, _ string, body []byte) (uint32, error) {
	atomic.AddInt32(&s.appendCount, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	uid := s.uidNext
	s.uidNext++
	cp := make([]byte, len(body))
	copy(cp, body)
	s.bodies[uid] = cp
	return uid, nil
}
func (s *stubIMAP) Fetch(_ context.Context, _ string, uid uint32) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	body, ok := s.bodies[uid]
	if !ok {
		return nil, draftimap.ErrNotFound
	}
	out := make([]byte, len(body))
	copy(out, body)
	return out, nil
}
func (s *stubIMAP) MarkDeleted(_ context.Context, _ string, uid uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.bodies[uid]; !ok {
		return draftimap.ErrNotFound
	}
	return nil
}
func (s *stubIMAP) Expunge(_ context.Context, _ string, uid uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.bodies, uid)
	return nil
}
func (s *stubIMAP) Close() error { return nil }

func newImportDraftServer(t *testing.T, home string) (*Server, state.TenantIdentity, *stubIMAP) {
	t.Helper()
	id := state.TenantIdentity{
		TenantID:   "tenant-1",
		Username:   "alice@example.org",
		HomeDir:    home,
		UID:        nonRootUID(),
		GID:        nonRootGID(),
		ResolvedAt: time.Now().UTC(),
	}
	paths, err := store.PathsFor(home)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(paths.MetaDir, 0700))
	require.NoError(t, os.MkdirAll(filepath.Dir(paths.DraftBlobRefsFile), 0700))
	dialer := newStubIMAP()
	recorder := func(paths store.Paths, ident state.TenantIdentity) (*recipient.Recorder, error) {
		return recipient.New(recipient.Config{Paths: paths, Identity: ident})
	}
	factory := func(ctx context.Context, ident state.TenantIdentity) (*draftimap.Wrapper, error) {
		ps, err := store.PathsFor(ident.HomeDir)
		if err != nil {
			return nil, err
		}
		return draftimap.New(draftimap.Config{Paths: ps, Identity: ident, Dialer: dialer})
	}
	srv, err := New(stubIdentity{id: id}, stubOwner{username: "alice@example.org"}, backend.New(), recorder,
		WithDraftWrapperFactory(factory),
	)
	require.NoError(t, err)
	return srv, id, dialer
}

func buildDraftMIME(t *testing.T, draftID, subject string, hashes []string) []byte {
	t.Helper()
	var b strings.Builder
	b.WriteString("From: alice@example.org\r\n")
	b.WriteString("To: bob@example.org\r\n")
	b.WriteString("Subject: " + subject + "\r\n")
	b.WriteString("X-PHPanel-Draft-ID: " + draftID + "\r\n")
	for _, h := range hashes {
		b.WriteString("X-PHPanel-Attachment-SHA256: " + h + "\r\n")
	}
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("\r\n")
	b.WriteString("draft body\r\n")
	return []byte(b.String())
}

func TestImportDraftHappyPath(t *testing.T) {
	srv, id, dialer := newImportDraftServer(t, t.TempDir())
	draftID := "11111111-2222-3333-4444-555555555555"
	body := buildDraftMIME(t, draftID, "subject", nil)
	resp, err := srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId:       id.TenantID,
		MailboxAddress: "alice@example.org",
		DraftId:        draftID,
		MimeBody:       body,
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.GetRevision())
	assert.Equal(t, int32(1), atomic.LoadInt32(&dialer.appendCount))
}

func TestImportDraftSecondIdenticalCallReturnsAlreadyExisted(t *testing.T) {
	srv, id, dialer := newImportDraftServer(t, t.TempDir())
	draftID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	body := buildDraftMIME(t, draftID, "first", nil)
	first, err := srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", DraftId: draftID, MimeBody: body,
	})
	require.NoError(t, err)
	second, err := srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", DraftId: draftID, MimeBody: body,
	})
	require.NoError(t, err)
	assert.Equal(t, first.GetRevision(), second.GetRevision())
	assert.True(t, second.GetAlreadyExisted())
	assert.Equal(t, int32(1), atomic.LoadInt32(&dialer.appendCount))
}

func TestImportDraftSecondDifferentBodyReturnsFailedPrecondition(t *testing.T) {
	srv, id, dialer := newImportDraftServer(t, t.TempDir())
	draftID := "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
	firstBody := buildDraftMIME(t, draftID, "first", nil)
	secondBody := buildDraftMIME(t, draftID, "second", nil)
	_, err := srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", DraftId: draftID, MimeBody: firstBody,
	})
	require.NoError(t, err)
	_, err = srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", DraftId: draftID, MimeBody: secondBody,
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
	assert.Equal(t, int32(1), atomic.LoadInt32(&dialer.appendCount))
}

func TestImportDraftRejectsEmptyMIMEBody(t *testing.T) {
	srv, id, _ := newImportDraftServer(t, t.TempDir())
	_, err := srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", DraftId: "id-1",
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestImportDraftFailsClosedWhenFactoryAbsent(t *testing.T) {
	srv, id := newTestServer(t, t.TempDir())
	_, err := srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", DraftId: "x",
		MimeBody: []byte("BEGIN\r\n\r\nbody"),
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.FailedPrecondition, st.Code())
}

func TestImportDraftRejectsMismatchedDraftIDHeader(t *testing.T) {
	srv, id, _ := newImportDraftServer(t, t.TempDir())
	body := buildDraftMIME(t, "header-id", "subject", nil)
	_, err := srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org", DraftId: "different-id",
		MimeBody: body,
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.InvalidArgument, st.Code())
}

func TestImportDraftFactoryErrorSurfacesAsInternal(t *testing.T) {
	id := state.TenantIdentity{TenantID: "t", Username: "alice@example.org", HomeDir: t.TempDir(), UID: nonRootUID(), GID: nonRootGID()}
	recorder := func(paths store.Paths, ident state.TenantIdentity) (*recipient.Recorder, error) {
		return recipient.New(recipient.Config{Paths: paths, Identity: ident})
	}
	factory := func(ctx context.Context, ident state.TenantIdentity) (*draftimap.Wrapper, error) {
		return nil, errors.New("boom")
	}
	srv, err := New(stubIdentity{id: id}, stubOwner{username: "alice@example.org"}, backend.New(), recorder, WithDraftWrapperFactory(factory))
	require.NoError(t, err)
	_, err = srv.ImportDraft(context.Background(), &agentv1.ImportDraftRequest{
		TenantId: id.TenantID, MailboxAddress: "alice@example.org",
		DraftId:  "11111111-2222-3333-4444-555555555555",
		MimeBody: buildDraftMIME(t, "11111111-2222-3333-4444-555555555555", "x", nil),
	})
	require.Error(t, err)
	st, _ := status.FromError(err)
	assert.Equal(t, codes.Internal, st.Code())
}
