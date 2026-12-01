package migration

import (
	"bytes"
	"context"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

func TestServiceRejectsUnknownStagingID(t *testing.T) {
	svc := NewService(Deps{StagingRoot: t.TempDir()})

	_, err := svc.GetStagingStatus(context.Background(), &agentv1.GetStagingStatusRequest{
		StagingId: "does-not-exist",
	})

	require.Error(t, err)
	require.Contains(t, err.Error(), "unknown staging id")
	require.Equal(t, codes.NotFound, status.Code(err),
		"an agent restart drops every slot, so the job runner meets this routinely")
}

// TestGetStagingStatusReportsTheStagingAreaWithoutASlot: the validating phase
// reads the destination's free space to decide whether the account fits, and
// at that point it has staged nothing, so there is no slot id to name.
func TestGetStagingStatusReportsTheStagingAreaWithoutASlot(t *testing.T) {
	svc := NewService(Deps{StagingRoot: filepath.Join(t.TempDir(), "staging")})

	resp, err := svc.GetStagingStatus(context.Background(), &agentv1.GetStagingStatusRequest{})

	require.NoError(t, err, "a job must be able to ask how much room the node has before it commits")
	require.False(t, resp.GetArchivePresent())
	require.Zero(t, resp.GetArchiveBytes())
	require.Greater(t, resp.GetFreeBytes(), uint64(0))
}

// TestStageArchiveWorksOnANodeThatHasNeverStaged: the headroom check statfs's
// the staging root, and a node that has run no migration does not have one
// yet. Create makes it as a side effect of making a slot underneath it, so
// nothing needed it to exist before the check was added.
func TestStageArchiveWorksOnANodeThatHasNeverStaged(t *testing.T) {
	root := filepath.Join(t.TempDir(), "staging")
	svc := NewService(Deps{StagingRoot: root, Fetcher: &stubFetcher{body: []byte("payload")}})

	resp, err := svc.StageArchive(context.Background(), &agentv1.StageArchiveRequest{
		TenantId:    "tenant-1",
		SourceHost:  "cpanel.example.test",
		SourcePort:  21,
		FtpUsername: "u",
		FtpPassword: "p",
		RemoteName:  "backup.tar.gz",
	})

	require.NoError(t, err)
	require.NotEmpty(t, resp.GetStagingId())
	require.Equal(t, uint64(len("payload")), resp.GetArchiveBytes())
}

// TestFetchIntoCodesANodeIOFailure: a staged fetch opens its archive O_EXCL, so
// an archive already sitting in the slot is this node's own inconsistency, not
// something the caller can retry its way past.
func TestFetchIntoCodesANodeIOFailure(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(slot.ArchivePath(), []byte("already here"), 0o600))

	svc := NewService(Deps{StagingRoot: root, Staging: st, Fetcher: &stubFetcher{body: []byte("payload")}})

	_, err = svc.fetchInto(context.Background(), slot, &agentv1.StageArchiveRequest{}, 1<<20)
	require.Error(t, err)
	require.Equal(t, codes.Internal, status.Code(err))
}

// TestDiscardStagingNeedsASlotAndATenant: an empty tenant would match nothing
// and an empty slot id names nothing, so neither is a request to act on.
func TestDiscardStagingNeedsASlotAndATenant(t *testing.T) {
	root := t.TempDir()
	st := NewStaging(root)
	slot, err := st.Create("tenant-1", "", time.Hour)
	require.NoError(t, err)
	svc := NewService(Deps{StagingRoot: root, Staging: st})

	for _, req := range []*agentv1.DiscardStagingRequest{
		{StagingId: slot.ID},
		{TenantId: "tenant-1"},
	} {
		_, err := svc.DiscardStaging(context.Background(), req)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	_, err = os.Stat(slot.Dir)
	require.NoError(t, err)

	resp, err := svc.DiscardStaging(context.Background(), &agentv1.DiscardStagingRequest{StagingId: slot.ID, TenantId: "tenant-1"})
	require.NoError(t, err)
	require.True(t, resp.GetSuccess())
	_, err = os.Stat(slot.Dir)
	require.True(t, os.IsNotExist(err))
}

// oversizeFetcher stands in for a source that keeps sending: the source
// decides when a transfer ends, so nothing but the node's own ceiling bounds
// what reaches its disk.
type oversizeFetcher struct {
	bytes int
}

func (f oversizeFetcher) Fetch(_ context.Context, _ FetchSource, w io.Writer) (int64, error) {
	return io.Copy(w, bytes.NewReader(make([]byte, f.bytes)))
}

// TestStageArchiveRefusesASourceThatRunsPastItsCeiling: staging shares a
// filesystem with the rest of the node, so an unbounded fetch lets one
// migration fill it and take every tenant on that node down.
func TestStageArchiveRefusesASourceThatRunsPastItsCeiling(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Fetcher: oversizeFetcher{bytes: 4096}})

	_, err := svc.StageArchive(context.Background(), &agentv1.StageArchiveRequest{
		TenantId:    "tenant-1",
		SourceHost:  "cpanel.example.test",
		SourcePort:  21,
		FtpUsername: "u",
		FtpPassword: "p",
		RemoteName:  "backup.tar.gz",
		MaxBytes:    1024,
	})

	require.Error(t, err)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries, "a fetch that overran must not leave a partial archive on the node")
}

// TestStageArchiveRefusesAJobLargerThanStagingCanHold: the check runs before
// the slot is opened and before the source is dialled, so a node with no room
// does not create a directory and pull gigabytes into it to find out.
func TestStageArchiveRefusesAJobLargerThanStagingCanHold(t *testing.T) {
	root := t.TempDir()
	fetcher := &stubFetcher{}
	svc := NewService(Deps{StagingRoot: root, Fetcher: fetcher})

	_, err := svc.StageArchive(context.Background(), &agentv1.StageArchiveRequest{
		TenantId:    "tenant-1",
		SourceHost:  "cpanel.example.test",
		SourcePort:  21,
		FtpUsername: "u",
		FtpPassword: "p",
		RemoteName:  "backup.tar.gz",
		MaxBytes:    math.MaxUint64,
	})

	require.Error(t, err)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.Empty(t, fetcher.seen.Host, "the source must not be dialled for an archive that cannot fit")

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries, "a refused job must leave no slot behind")
}
