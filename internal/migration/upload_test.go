package migration

import (
	"context"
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

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// testUploadCeiling is well above anything these tests write, so a test that
// is not about the ceiling is not constrained by it.
const testUploadCeiling = 1 << 20

func TestWriteArchiveChunkAppendsSequentially(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.tar.gz")

	n, err := writeArchiveChunk(path, 0, []byte("hello "), testUploadCeiling)
	require.NoError(t, err)
	require.Equal(t, uint64(6), n)

	n, err = writeArchiveChunk(path, 6, []byte("world"), testUploadCeiling)
	require.NoError(t, err)
	require.Equal(t, uint64(11), n)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "hello world", string(got))
}

func TestWriteArchiveChunkIsIdempotentOnRepeatedOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.tar.gz")

	_, err := writeArchiveChunk(path, 0, []byte("hello "), testUploadCeiling)
	require.NoError(t, err)
	_, err = writeArchiveChunk(path, 6, []byte("world"), testUploadCeiling)
	require.NoError(t, err)

	// A resumed upload replays the last chunk. Rewriting the same bytes at
	// the same offset must not append a duplicate.
	n, err := writeArchiveChunk(path, 6, []byte("world"), testUploadCeiling)
	require.NoError(t, err)
	require.Equal(t, uint64(11), n)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "hello world", string(got))
}

func TestWriteArchiveChunkRejectsGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.tar.gz")

	_, err := writeArchiveChunk(path, 0, []byte("hello"), testUploadCeiling)
	require.NoError(t, err)

	// Offset 99 would leave a hole of undefined bytes in the middle of a
	// tarball; refuse rather than produce a silently corrupt archive.
	_, err = writeArchiveChunk(path, 99, []byte("world"), testUploadCeiling)
	require.Error(t, err)
	require.Contains(t, err.Error(), "offset")
}

// fakeUploadServer is a test double for agentv1.MigrationService_UploadArchiveServer.
type fakeUploadServer struct {
	chunks   []*agentv1.UploadArchiveRequest
	recvIdx  int
	response *agentv1.UploadArchiveResponse
}

func (f *fakeUploadServer) Recv() (*agentv1.UploadArchiveRequest, error) {
	if f.recvIdx >= len(f.chunks) {
		return nil, io.EOF
	}
	req := f.chunks[f.recvIdx]
	f.recvIdx++
	return req, nil
}

func (f *fakeUploadServer) SendAndClose(resp *agentv1.UploadArchiveResponse) error {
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

func TestUploadArchiveResumedStreamIsIdempotent(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})

	// Initial stream: two chunks.
	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{
			{StagingId: slot.ID, TenantId: "tenant-1", Offset: 0, Data: []byte("hello ")},
			{StagingId: slot.ID, TenantId: "tenant-1", Offset: 6, Data: []byte("world")},
		},
	}
	err = svc.UploadArchive(stream)
	require.NoError(t, err)
	require.Equal(t, uint64(11), stream.response.BytesWritten)

	// Resumed stream: replay last chunk at same offset.
	stream2 := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{
			{StagingId: slot.ID, TenantId: "tenant-1", Offset: 6, Data: []byte("world")},
		},
	}
	err = svc.UploadArchive(stream2)
	require.NoError(t, err)
	require.Equal(t, uint64(11), stream2.response.BytesWritten)

	// Verify archive content is not duplicated.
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

func TestUploadArchiveGappedOffsetReturnsError(t *testing.T) {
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

	err = svc.UploadArchive(stream)
	require.Error(t, err)
	require.Contains(t, err.Error(), "offset")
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

func TestUploadArchiveRejectsAnUnidentifiedStream(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default()})

	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{{Offset: 0, Data: []byte("hello")}},
	}

	err := svc.UploadArchive(stream)
	require.Error(t, err, "an empty tenant would make ApplyData's slot/tenant guard vacuous for upload jobs")
	require.Contains(t, err.Error(), "tenant")

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries, "a rejected stream must leave no slot behind")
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

// TestUploadArchiveRefusesAStreamPastItsCeiling: offset and length both come
// from the caller, so without a ceiling one upload can write as far past the
// end of the archive as it likes and fill the node's staging filesystem.
func TestUploadArchiveRefusesAStreamPastItsCeiling(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})

	stream := &fakeUploadServer{
		chunks: []*agentv1.UploadArchiveRequest{
			{StagingId: slot.ID, TenantId: "tenant-1", MaxBytes: 8, Offset: 0, Data: []byte("hello ")},
			{StagingId: slot.ID, TenantId: "tenant-1", MaxBytes: 8, Offset: 6, Data: []byte("world")},
		},
	}

	err = svc.UploadArchive(stream)
	require.Error(t, err)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))

	// The chunk that would have passed the ceiling is refused whole rather
	// than truncated: a short tarball is silent corruption.
	got, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, "hello ", string(got))
}

func TestWriteArchiveChunkRefusesAChunkPastTheCeiling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.tar.gz")

	_, err := writeArchiveChunk(path, 0, []byte("hello "), 8)
	require.NoError(t, err)

	_, err = writeArchiveChunk(path, 6, []byte("world"), 8)
	require.Error(t, err)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "hello ", string(got), "a refused chunk must not be partly written")
}

// TestUploadArchiveResumesAgainstAConstrainedCeiling drives the resume path
// end to end with an explicit total max_bytes and a partial archive already on
// disk, which is the shape the ceiling regression broke. It pins the wiring
// that TestTransferCeilingCreditsWhatIsAlreadyStaged pins the arithmetic of:
// the size already staged has to be read off the disk and credited, and
// max_bytes has to stay a total rather than quietly becoming a remainder.
func TestUploadArchiveResumesAgainstAConstrainedCeiling(t *testing.T) {
	// Five bytes of room left on the filesystem, which is the shape that
	// matters: the archive being resumed is larger than what is still free,
	// because its own staged bytes are what filled the difference. A test
	// machine's real disk never binds, so the free-space term is injected
	// rather than measured.
	newConstrained := func(t *testing.T, root string) (*Staging, *Slot) {
		t.Helper()
		st := NewStaging(root)
		st.available = func(string) (uint64, error) { return 5, nil }
		slot, err := st.Create("tenant-1", "", time.Hour)
		require.NoError(t, err)
		// A dropped stream left the first six bytes staged.
		require.NoError(t, os.WriteFile(slot.ArchivePath(), []byte("hello "), 0o600))
		return st, slot
	}

	for _, tc := range []struct {
		name     string
		maxBytes uint64
	}{
		// max_bytes is the finished archive's size, not what is left to send:
		// 11 total, of which 6 are already on disk and only 5 still fit.
		{name: "declared total", maxBytes: 11},
		{name: "no declared ceiling", maxBytes: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			st, slot := newConstrained(t, root)
			svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})

			stream := &fakeUploadServer{
				chunks: []*agentv1.UploadArchiveRequest{
					{StagingId: slot.ID, TenantId: "tenant-1", MaxBytes: tc.maxBytes, Offset: 6, Data: []byte("world")},
				},
			}

			require.NoError(t, svc.UploadArchive(stream),
				"a resume must not be refused for the space its own staged bytes already occupy")
			require.Equal(t, uint64(11), stream.response.GetBytesWritten())

			got, err := os.ReadFile(slot.ArchivePath())
			require.NoError(t, err)
			require.Equal(t, "hello world", string(got))
		})
	}

	t.Run("a declared total is still a total", func(t *testing.T) {
		root := t.TempDir()
		st, slot := newConstrained(t, root)
		svc := NewService(Deps{StagingRoot: root, Logger: slog.Default(), Staging: st})

		over := &fakeUploadServer{
			chunks: []*agentv1.UploadArchiveRequest{
				{StagingId: slot.ID, TenantId: "tenant-1", MaxBytes: 8, Offset: 6, Data: []byte("world")},
			},
		}
		err := svc.UploadArchive(over)
		require.Error(t, err, "crediting the staged bytes must not stop max_bytes bounding the finished archive")
		require.Equal(t, codes.ResourceExhausted, status.Code(err))
	})
}

// TestWriteArchiveChunkCodesANodeIOFailure: an I/O failure on this node is not
// something the caller can fix by retrying against a different slot, and
// arriving as codes.Unknown would have the runner treat it as retryable.
func TestWriteArchiveChunkCodesANodeIOFailure(t *testing.T) {
	// A directory where the archive should be: open fails, whatever the caller
	// sent.
	dir := filepath.Join(t.TempDir(), archiveFilename)
	require.NoError(t, os.MkdirAll(dir, 0o700))

	_, err := writeArchiveChunk(dir, 0, []byte("hello"), testUploadCeiling)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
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
