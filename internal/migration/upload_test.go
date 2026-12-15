package migration

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
)

// fakeUploadServer is a test double for agentv1.MigrationService_UploadArchiveServer.
type fakeUploadServer struct {
	chunks   []*agentv1.UploadArchiveRequest
	recvIdx  int
	response *agentv1.UploadArchiveResponse
	// recvErr ends the stream in place of EOF; sendErr fails the response.
	recvErr error
	sendErr error
}

func (f *fakeUploadServer) Recv() (*agentv1.UploadArchiveRequest, error) {
	if f.recvIdx >= len(f.chunks) {
		if f.recvErr != nil {
			return nil, f.recvErr
		}
		return nil, io.EOF
	}
	req := f.chunks[f.recvIdx]
	f.recvIdx++
	return req, nil
}

func (f *fakeUploadServer) SendAndClose(resp *agentv1.UploadArchiveResponse) error {
	if f.sendErr != nil {
		return f.sendErr
	}
	f.response = resp
	return nil
}

func (f *fakeUploadServer) Context() context.Context {
	return context.Background()
}

func (f *fakeUploadServer) RecvMsg(m interface{}) error {
	// Deprecated: not used by our implementation
	return nil
}

func (f *fakeUploadServer) SendHeader(md metadata.MD) error {
	// Optional: not used by our implementation
	return nil
}

func (f *fakeUploadServer) SendMsg(m interface{}) error {
	// Not used: SendAndClose is used instead
	return nil
}

func (f *fakeUploadServer) SetHeader(md metadata.MD) error {
	// Optional: not used by our implementation
	return nil
}

func (f *fakeUploadServer) SetTrailer(md metadata.MD) {
	// Optional: not used by our implementation
}

func TestUploadArchiveMultiChunkStream(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})

	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{
			{StagingId: slot.ID, TenantId: "tenant-1", Offset: 0, Data: []byte("hello ")},
			{StagingId: slot.ID, TenantId: "tenant-1", Offset: 6, Data: []byte("world")},
		},
	}

	err = svc.UploadArchive(stream)
	require.NoError(t, err)
	require.NotNil(t, stream.response)
	require.Equal(t, uint64(11), stream.response.BytesWritten)

	// Verify archive content.
	got, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, "hello world", string(got))
}

func TestUploadArchiveEmptyStreamReturnsError(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default()})

	// Empty stream: immediate EOF, no chunks.
	stream := &fakeUploadServer{chunks: []*agentv1.UploadArchiveRequest{}}
	err := svc.UploadArchive(stream)
	require.Error(t, err)
	require.Contains(t, err.Error(), "upload stream carried no chunks")
}

func TestUploadArchiveOpensASlotWhenTheStreamNamesNone(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default()})

	// An upload-source job never calls StageArchive, so this stream is the
	// only place its slot can come from.
	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{
			{TenantId: "tenant-9", Offset: 0, Data: []byte("hello ")},
			{Offset: 6, Data: []byte("world")},
		},
	}

	require.NoError(t, svc.UploadArchive(stream))
	require.NotNil(t, stream.response)
	require.Equal(t, uint64(11), stream.response.GetBytesWritten())
	require.NotEmpty(t, stream.response.GetStagingId(),
		"the caller has no other way to learn the id of the slot this opened")

	slot, err := svc.staging.Get(stream.response.GetStagingId())
	require.NoError(t, err)
	require.Equal(t, "tenant-9", slot.TenantID)
	require.Empty(t, slot.SourceHost, "an uploaded archive has no remote source")

	got, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, "hello world", string(got))

	info, err := os.Stat(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestUploadArchiveEchoesTheStagingIdTheCallerNamed(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})

	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{{StagingId: slot.ID, TenantId: "tenant-1", Offset: 0, Data: []byte("hi")}},
	}

	require.NoError(t, svc.UploadArchive(stream))
	require.Equal(t, slot.ID, stream.response.GetStagingId())
}

func TestUploadArchiveDiscardsASlotItOpenedWhenTheStreamFails(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default()})

	// The caller only learns the id from the response, so a slot opened by a
	// stream that then fails is unreachable: nothing could ever resume it.
	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{
			{TenantId: "tenant-9", Offset: 0, Data: []byte("hello")},
			{Offset: 99, Data: []byte("world")},
		},
	}

	require.Error(t, svc.UploadArchive(stream))

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestUploadArchiveKeepsASlotTheCallerNamedWhenTheStreamFails(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})

	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{
			{StagingId: slot.ID, TenantId: "tenant-1", Offset: 0, Data: []byte("hello")},
			{StagingId: slot.ID, TenantId: "tenant-1", Offset: 99, Data: []byte("world")},
		},
	}

	require.Error(t, svc.UploadArchive(stream))

	// The caller knows this id, so the partial upload stays resumable.
	_, err = svc.staging.Get(slot.ID)
	require.NoError(t, err)
	got, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
}

// TestUploadArchiveRefusesASlotOpenedForAnotherTenant: the tenant guard was
// one-sided, checked only on the branch that opens a slot. Anything holding a
// slot id could write account B's archive into account A's slot, and ApplyData
// would then apply it, because the slot still says A.
func TestUploadArchiveRefusesASlotOpenedForAnotherTenant(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})

	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{
			{StagingId: slot.ID, TenantId: "tenant-2", Offset: 0, Data: []byte("another account's archive")},
		},
	}

	err = svc.UploadArchive(stream)
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.NotContains(t, err.Error(), "tenant-1", "the owning tenant's id must not leak to the caller")

	_, statErr := os.Stat(slot.ArchivePath())
	require.True(t, os.IsNotExist(statErr), "nothing may be written into another tenant's slot")
}

// TestUploadArchiveCodesItsRefusals: plan 2's job runner has to tell a slot
// that is gone from one that is not its own from a transport failure, and an
// agent restart drops every slot on purpose, so the first of those is routine.
func TestUploadArchiveCodesItsRefusals(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default()})

	for _, tc := range []struct {
		name  string
		chunk *agentv1.UploadArchiveRequest
		want  codes.Code
	}{
		{
			name:  "unknown staging id",
			chunk: &agentv1.UploadArchiveRequest{StagingId: "does-not-exist", TenantId: "tenant-1", Data: []byte("x")},
			want:  codes.NotFound,
		},
		{
			name:  "no tenant id",
			chunk: &agentv1.UploadArchiveRequest{Offset: 0, Data: []byte("x")},
			want:  codes.InvalidArgument,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.UploadArchive(&fakeUploadServer{chunks: []*agentv1.UploadArchiveRequest{tc.chunk}})
			require.Error(t, err)
			require.Equal(t, tc.want, status.Code(err))
		})
	}
}

// TestUploadArchiveDiscardsASlotItOpenedWhenTheResponseFails: the id of a slot
// the stream opened only ever leaves in the response, so a response that
// cannot be sent leaves the slot with no way to reach it.
func TestUploadArchiveDiscardsASlotItOpenedWhenTheResponseFails(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default()})

	stream := &fakeUploadServer{
		chunks:  []*agentv1.UploadArchiveRequest{{TenantId: "tenant-9", Offset: 0, Data: []byte("hello")}},
		sendErr: errors.New("client went away"),
	}

	err := svc.UploadArchive(stream)
	require.Error(t, err)
	require.Equal(t, codes.Unavailable, status.Code(err))

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries)
}

// TestUploadArchiveCodesABrokenStream: a transport failure is Unavailable, so
// the runner retries it rather than reading it as a refusal.
func TestUploadArchiveCodesABrokenStream(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default()})

	stream := &fakeUploadServer{
		chunks:  []*agentv1.UploadArchiveRequest{{TenantId: "tenant-9", Offset: 0, Data: []byte("hello")}},
		recvErr: errors.New("connection reset"),
	}

	err := svc.UploadArchive(stream)
	require.Error(t, err)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Contains(t, err.Error(), "receive upload chunk")

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries)
}

// TestUploadArchiveOpensASlotForTheMigrationWindow: an upload-source job waits
// on an operator-paced review like any other, so its slot gets the same
// lifetime as a fetched one.
func TestUploadArchiveOpensASlotForTheMigrationWindow(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default()})
	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{{TenantId: "tenant-9", Offset: 0, Data: []byte("hello")}},
	}

	before := time.Now()
	require.NoError(t, svc.UploadArchive(stream))

	slot, err := svc.staging.Get(stream.response.GetStagingId())
	require.NoError(t, err)
	require.WithinDuration(t, before.Add(stagingTTL), slot.ExpiresAt(), time.Minute)
	require.Equal(t, filepath.Join(slot.Dir, "archive.tar.gz"), slot.ArchivePath())
}
