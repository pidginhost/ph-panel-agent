package staging

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// testUploadCeiling is well above anything these tests write, so a test that
// is not about the ceiling is not constrained by it.
const testUploadCeiling = 1 << 20

func TestWriteArchiveChunkAppendsSequentially(t *testing.T) {
	path := filepath.Join(t.TempDir(), testArchiveName)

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
	path := filepath.Join(t.TempDir(), testArchiveName)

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
	path := filepath.Join(t.TempDir(), testArchiveName)

	_, err := writeArchiveChunk(path, 0, []byte("hello"), testUploadCeiling)
	require.NoError(t, err)

	// Offset 99 would leave a hole of undefined bytes in the middle of a
	// tarball; refuse rather than produce a silently corrupt archive.
	_, err = writeArchiveChunk(path, 99, []byte("world"), testUploadCeiling)
	require.Error(t, err)
	require.Contains(t, err.Error(), "offset")
	require.ErrorIs(t, err, ErrBadOffset)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestWriteArchiveChunkRefusesAChunkPastTheCeiling(t *testing.T) {
	path := filepath.Join(t.TempDir(), testArchiveName)

	_, err := writeArchiveChunk(path, 0, []byte("hello "), 8)
	require.NoError(t, err)

	_, err = writeArchiveChunk(path, 6, []byte("world"), 8)
	require.Error(t, err)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.ErrorIs(t, err, ErrNoRoom)

	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "hello ", string(got), "a refused chunk must not be partly written")
}

// TestWriteArchiveChunkCodesANodeIOFailure: an I/O failure on this node is not
// something the caller can fix by retrying against a different slot, and
// arriving as codes.Unknown would have the runner treat it as retryable.
func TestWriteArchiveChunkCodesANodeIOFailure(t *testing.T) {
	// A directory where the archive should be: open fails, whatever the caller
	// sent.
	dir := filepath.Join(t.TempDir(), testArchiveName)
	require.NoError(t, os.MkdirAll(dir, 0o700))

	_, err := writeArchiveChunk(dir, 0, []byte("hello"), testUploadCeiling)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
}

// chunks feeds Receive the way a stream would: one chunk per call, then EOF.
func chunks(cs ...Chunk) func() (Chunk, error) {
	return func() (Chunk, error) {
		if len(cs) == 0 {
			return Chunk{}, io.EOF
		}
		c := cs[0]
		cs = cs[1:]
		return c, nil
	}
}

// receive runs one stream and, when it succeeds, reports the response as sent.
func receive(t *testing.T, st *Staging, next func() (Chunk, error)) (string, uint64, error) {
	t.Helper()
	id, written, done, err := st.Receive(time.Hour, next)
	if err != nil {
		require.Nil(t, done, "a failed stream leaves nothing for its caller to finish")
		return id, written, err
	}
	done(true)
	return id, written, nil
}

func TestReceiveMultiChunkStream(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	id, written, err := receive(t, st, chunks(
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 0, Data: []byte("hello ")},
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 6, Data: []byte("world")},
	))
	require.NoError(t, err)
	require.Equal(t, slot.ID, id, "a named slot is the one written")
	require.Equal(t, uint64(11), written)

	got, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, "hello world", string(got))

	_, release, err := st.Acquire(slot.ID)
	require.NoError(t, err, "a finished stream hands the slot back")
	release()
}

func TestReceiveResumedStreamIsIdempotent(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	_, written, err := receive(t, st, chunks(
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 0, Data: []byte("hello ")},
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 6, Data: []byte("world")},
	))
	require.NoError(t, err)
	require.Equal(t, uint64(11), written)

	// Resumed stream: replay last chunk at same offset.
	_, written, err = receive(t, st, chunks(
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 6, Data: []byte("world")},
	))
	require.NoError(t, err)
	require.Equal(t, uint64(11), written)

	got, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, "hello world", string(got))
}

func TestReceiveEmptyStreamReturnsError(t *testing.T) {
	root := t.TempDir()
	st := newTestStaging(root)

	_, _, err := receive(t, st, chunks())
	require.Error(t, err)
	require.Contains(t, err.Error(), "upload stream carried no chunks")
	require.ErrorIs(t, err, ErrNoChunks)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestReceiveGappedOffsetReturnsError(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	_, _, err = receive(t, st, chunks(
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 0, Data: []byte("hello")},
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 99, Data: []byte("world")},
	))
	require.Error(t, err)
	require.Contains(t, err.Error(), "offset")
}

func TestReceiveOpensASlotWhenTheStreamNamesNone(t *testing.T) {
	st := newTestStaging(t.TempDir())

	// Only the first chunk names the tenant: the slot is resolved once per
	// stream.
	id, written, err := receive(t, st, chunks(
		Chunk{TenantID: "tenant-9", Offset: 0, Data: []byte("hello ")},
		Chunk{Offset: 6, Data: []byte("world")},
	))
	require.NoError(t, err)
	require.Equal(t, uint64(11), written)
	require.NotEmpty(t, id, "the caller has no other way to learn the id of the slot this opened")

	slot, err := st.Get(id)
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

// TestReceiveGivesAnOpenedSlotTheCallersLifetime: each service decides how
// long its uploads may wait, so the lifetime comes from the call.
func TestReceiveGivesAnOpenedSlotTheCallersLifetime(t *testing.T) {
	st := newTestStaging(t.TempDir())

	before := time.Now()
	id, _, done, err := st.Receive(2*time.Hour, chunks(Chunk{TenantID: "tenant-9", Data: []byte("x")}))
	require.NoError(t, err)
	done(true)

	slot, err := st.Get(id)
	require.NoError(t, err)
	require.WithinDuration(t, before.Add(2*time.Hour), slot.ExpiresAt(), time.Minute)
}

func TestReceiveRejectsAnUnidentifiedStream(t *testing.T) {
	root := t.TempDir()
	st := newTestStaging(root)

	_, _, err := receive(t, st, chunks(Chunk{Offset: 0, Data: []byte("hello")}))
	require.Error(t, err, "an empty tenant would make the slot's tenant guard vacuous for upload jobs")
	require.Contains(t, err.Error(), "tenant")
	require.ErrorIs(t, err, ErrNoTenant)

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries, "a rejected stream must leave no slot behind")
}

func TestReceiveDiscardsASlotItOpenedWhenTheStreamFails(t *testing.T) {
	root := t.TempDir()
	st := newTestStaging(root)

	// The caller only learns the id from the response, so a slot opened by a
	// stream that then fails is unreachable: nothing could ever resume it.
	for _, tc := range []struct {
		name string
		next func() (Chunk, error)
	}{
		{"bad chunk", chunks(
			Chunk{TenantID: "tenant-9", Offset: 0, Data: []byte("hello")},
			Chunk{Offset: 99, Data: []byte("world")},
		)},
		{"broken stream", func() func() (Chunk, error) {
			first := true
			return func() (Chunk, error) {
				if first {
					first = false
					return Chunk{TenantID: "tenant-9", Data: []byte("hello")}, nil
				}
				return Chunk{}, errors.New("connection reset")
			}
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := receive(t, st, tc.next)
			require.Error(t, err)

			entries, err := os.ReadDir(root)
			require.NoError(t, err)
			require.Empty(t, entries)
		})
	}
}

// TestReceivePassesTheStreamsOwnErrorThrough: the caller codes a broken
// stream itself, and that code must reach its client unchanged.
func TestReceivePassesTheStreamsOwnErrorThrough(t *testing.T) {
	st := newTestStaging(t.TempDir())
	broken := status.Error(codes.Unavailable, "receive upload chunk: reset")

	_, _, err := receive(t, st, func() (Chunk, error) { return Chunk{}, broken })
	require.ErrorIs(t, err, broken)
	require.Equal(t, codes.Unavailable, status.Code(err))
}

func TestReceiveKeepsASlotTheCallerNamedWhenTheStreamFails(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	_, _, err = receive(t, st, chunks(
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 0, Data: []byte("hello")},
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", Offset: 99, Data: []byte("world")},
	))
	require.Error(t, err)

	// The caller knows this id, so the partial upload stays resumable.
	_, release, err := st.Acquire(slot.ID)
	require.NoError(t, err, "the slot is live and no longer held")
	release()
	got, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
}

// TestReceiveDiscardsSlotItOpenedWhenResponseWasNotSent: the id of a slot this
// call opened only ever leaves in the response, so a response that never
// reached the caller leaves the slot unreachable. A slot the caller named
// survives, since the caller can still resume it.
func TestReceiveDiscardsSlotItOpenedWhenResponseWasNotSent(t *testing.T) {
	t.Run("opened here", func(t *testing.T) {
		root := t.TempDir()
		st := newTestStaging(root)

		id, _, done, err := st.Receive(time.Hour, chunks(Chunk{TenantID: "tenant-9", Data: []byte("hello")}))
		require.NoError(t, err)
		_, _, err = st.Acquire(id)
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "the slot is held until the caller finishes")

		done(false)
		_, err = st.Get(id)
		require.ErrorIs(t, err, ErrUnknownSlot)
		entries, err := os.ReadDir(root)
		require.NoError(t, err)
		require.Empty(t, entries)
	})

	t.Run("named by the caller", func(t *testing.T) {
		st := newTestStaging(t.TempDir())
		slot, err := st.Create("tenant-1", "", time.Hour)
		require.NoError(t, err)

		id, _, done, err := st.Receive(time.Hour, chunks(
			Chunk{StagingID: slot.ID, TenantID: "tenant-1", Data: []byte("hello")},
		))
		require.NoError(t, err)
		require.Equal(t, slot.ID, id)

		done(false)
		_, release, err := st.Acquire(slot.ID)
		require.NoError(t, err, "a named slot survives and is handed back")
		release()
		got, err := os.ReadFile(slot.ArchivePath())
		require.NoError(t, err)
		require.Equal(t, "hello", string(got))
	})

	t.Run("sent", func(t *testing.T) {
		st := newTestStaging(t.TempDir())

		id, _, done, err := st.Receive(time.Hour, chunks(Chunk{TenantID: "tenant-9", Data: []byte("hello")}))
		require.NoError(t, err)
		done(true)
		_, release, err := st.Acquire(id)
		require.NoError(t, err, "once the caller holds the id the slot is resumable")
		release()
	})
}

// TestReceiveRefusesASlotOpenedForAnotherTenant: anything holding a slot id
// could otherwise write account B's archive into account A's slot, and the
// slot would still say A.
func TestReceiveRefusesASlotOpenedForAnotherTenant(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	_, _, err = receive(t, st, chunks(
		Chunk{StagingID: slot.ID, TenantID: "tenant-2", Offset: 0, Data: []byte("another account's archive")},
	))
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.ErrorIs(t, err, ErrWrongTenant)
	require.NotContains(t, err.Error(), "tenant-1", "the owning tenant's id must not leak to the caller")

	_, statErr := os.Stat(slot.ArchivePath())
	require.True(t, os.IsNotExist(statErr), "nothing may be written into another tenant's slot")
	_, release, err := st.Acquire(slot.ID)
	require.NoError(t, err, "the refused stream hands the slot back")
	release()
}

// TestReceiveRefusesAStreamPastItsCeiling: offset and length both come from
// the caller, so without a ceiling one upload can write as far past the end
// of the archive as it likes and fill the node's staging filesystem.
func TestReceiveRefusesAStreamPastItsCeiling(t *testing.T) {
	st := newTestStaging(t.TempDir())
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)

	_, _, err = receive(t, st, chunks(
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", MaxBytes: 8, Offset: 0, Data: []byte("hello ")},
		Chunk{StagingID: slot.ID, TenantID: "tenant-1", MaxBytes: 8, Offset: 6, Data: []byte("world")},
	))
	require.Error(t, err)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.ErrorIs(t, err, ErrNoRoom)

	// The chunk that would have passed the ceiling is refused whole rather
	// than truncated: a short tarball is silent corruption.
	got, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, "hello ", string(got))
}

// TestReceiveResumesAgainstAConstrainedCeiling drives the resume path end to
// end with an explicit total max_bytes and a partial archive already on disk,
// which is the shape the ceiling regression broke. It pins the wiring that
// TestTransferCeilingCreditsWhatIsAlreadyStaged pins the arithmetic of: the
// size already staged has to be read off the disk and credited, and max_bytes
// has to stay a total rather than quietly becoming a remainder.
func TestReceiveResumesAgainstAConstrainedCeiling(t *testing.T) {
	// Five bytes of room left on the filesystem, which is the shape that
	// matters: the archive being resumed is larger than what is still free,
	// because its own staged bytes are what filled the difference. A test
	// machine's real disk never binds, so the free-space term is injected
	// rather than measured.
	newConstrained := func(t *testing.T) (*Staging, *Slot) {
		t.Helper()
		st := newTestStaging(t.TempDir())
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
			st, slot := newConstrained(t)

			_, written, err := receive(t, st, chunks(
				Chunk{StagingID: slot.ID, TenantID: "tenant-1", MaxBytes: tc.maxBytes, Offset: 6, Data: []byte("world")},
			))
			require.NoError(t, err, "a resume must not be refused for the space its own staged bytes already occupy")
			require.Equal(t, uint64(11), written)

			got, err := os.ReadFile(slot.ArchivePath())
			require.NoError(t, err)
			require.Equal(t, "hello world", string(got))
		})
	}

	t.Run("a declared total is still a total", func(t *testing.T) {
		st, slot := newConstrained(t)

		_, _, err := receive(t, st, chunks(
			Chunk{StagingID: slot.ID, TenantID: "tenant-1", MaxBytes: 8, Offset: 6, Data: []byte("world")},
		))
		require.Error(t, err, "crediting the staged bytes must not stop max_bytes bounding the finished archive")
		require.Equal(t, codes.ResourceExhausted, status.Code(err))
	})
}

// TestReceiveCodesItsRefusals: a job runner has to tell a slot that is gone
// from one that is not its own from a transport failure, and an agent restart
// drops every slot on purpose, so the first of those is routine.
func TestReceiveCodesItsRefusals(t *testing.T) {
	st := newTestStaging(t.TempDir())

	for _, tc := range []struct {
		name  string
		chunk Chunk
		want  codes.Code
		kind  error
	}{
		{
			name:  "unknown staging id",
			chunk: Chunk{StagingID: "does-not-exist", TenantID: "tenant-1", Data: []byte("x")},
			want:  codes.NotFound,
			kind:  ErrUnknownSlot,
		},
		{
			name:  "no tenant id",
			chunk: Chunk{Offset: 0, Data: []byte("x")},
			want:  codes.InvalidArgument,
			kind:  ErrNoTenant,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := receive(t, st, chunks(tc.chunk))
			require.Error(t, err)
			require.Equal(t, tc.want, status.Code(err))
			require.ErrorIs(t, err, tc.kind)
		})
	}
}
