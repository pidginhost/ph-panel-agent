package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/backup/restore"
	"github.com/pidginhost/phpanel-server-agent/internal/files"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// fakeArchiveStream captures the chunks a StreamBackupArchive handler
// sends so tests can reassemble the tar stream the panel would
// receive.
type fakeArchiveStream struct {
	grpc.ServerStream
	ctx     context.Context
	chunks  [][]byte
	sendErr error
}

// retainingArchiveStream deliberately keeps the message slice after Send
// returns. grpc.ServerStream permits tracing to inspect sent messages lazily,
// so archiveChunkWriter must not leave that slice backed by the caller's
// reusable os/exec buffer.
type retainingArchiveStream struct {
	grpc.ServerStream
	chunks [][]byte
}

func (f *retainingArchiveStream) Send(c *agentv1.BackupArchiveChunk) error {
	f.chunks = append(f.chunks, c.GetData())
	return nil
}

func (f *fakeArchiveStream) Context() context.Context {
	if f.ctx != nil {
		return f.ctx
	}
	return context.Background()
}

func (f *fakeArchiveStream) Send(c *agentv1.BackupArchiveChunk) error {
	if f.sendErr != nil {
		return f.sendErr
	}
	f.chunks = append(f.chunks, append([]byte(nil), c.GetData()...))
	return nil
}

func (f *fakeArchiveStream) body() []byte {
	var out []byte
	for _, c := range f.chunks {
		out = append(out, c...)
	}
	return out
}

// fakeRestoreClient records every call so the service tests can
// assert on the exact restic shape the production client would
// have produced — including the staging target the handler
// computes and the path set after validation.
type fakeRestoreClient struct {
	mu sync.Mutex

	listResp  []restore.Snapshot
	listErr   error
	listArgs  []string
	listBlock <-chan struct{}

	browseResp []restore.Entry
	browseErr  error
	browseArgs []struct {
		Snapshot string
		Path     string
	}

	restoreErr   error
	restoreCalls []restore.RestoreSpec
	// restoreBlock when non-nil blocks each Restore call until
	// the channel is closed. Tests use it to assert the RPC
	// returns the job_id without waiting for the restic call to
	// finish.
	restoreBlock <-chan struct{}

	dumpErr     error
	dumpPayload []byte
	dumpCalls   []string
	dumpBlock   <-chan struct{}

	// restoreNothing makes Restore succeed without writing, as restic does
	// when no requested path is in the snapshot.
	restoreNothing bool
	restoreDirs    bool
	placeErr       error
	placements     []placement
}

// placement is one hand-off to the tenant's file worker.
type placement struct {
	tenant files.TenantInfo
	dest   string
	tree   string
	files  map[string]string
}

func (f *fakeRestoreClient) ListSnapshots(ctx context.Context, tenantID string) ([]restore.Snapshot, error) {
	f.mu.Lock()
	f.listArgs = append(f.listArgs, tenantID)
	out := append([]restore.Snapshot(nil), f.listResp...)
	err := f.listErr
	block := f.listBlock
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	for i := range out {
		if out[i].FullID == "" {
			out[i].FullID = out[i].ID
		}
	}
	return out, err
}

func (f *fakeRestoreClient) Browse(_ context.Context, snapshotID, path string) ([]restore.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.browseArgs = append(f.browseArgs, struct {
		Snapshot string
		Path     string
	}{snapshotID, path})
	return f.browseResp, f.browseErr
}

// Restore lays each requested path out under the target the way restic
// does: the snapshot's absolute path below the target directory.
func (f *fakeRestoreClient) Restore(_ context.Context, spec restore.RestoreSpec) error {
	f.mu.Lock()
	f.restoreCalls = append(f.restoreCalls, spec)
	block := f.restoreBlock
	err := f.restoreErr
	nothing := f.restoreNothing
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	if err != nil || nothing {
		return err
	}
	for _, p := range spec.Paths {
		file := filepath.Join(spec.Target, filepath.FromSlash(strings.TrimPrefix(p, "/")))
		if f.restoreDirs {
			if err := os.MkdirAll(file, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(file, []byte("restored "+p), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// place stands in for the file worker: it records the tenant, destination
// and the tree the agent hands over, read before the agent removes it.
func (f *fakeRestoreClient) place(_ context.Context, tenant *files.TenantInfo, dest, tree string) error {
	got := placement{tenant: *tenant, dest: dest, tree: tree, files: map[string]string{}}
	err := filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := os.ReadFile(p) // #nosec G304 -- test-owned restore tree
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(tree, p)
		if err != nil {
			return err
		}
		got.files[filepath.ToSlash(rel)] = string(body)
		return nil
	})
	f.mu.Lock()
	defer f.mu.Unlock()
	f.placements = append(f.placements, got)
	if err != nil {
		return err
	}
	return f.placeErr
}

func (f *fakeRestoreClient) placementsSnapshot() []placement {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]placement(nil), f.placements...)
}

func (f *fakeRestoreClient) Dump(ctx context.Context, snapshotID string, w io.Writer) error {
	f.mu.Lock()
	f.dumpCalls = append(f.dumpCalls, snapshotID)
	payload := f.dumpPayload
	err := f.dumpErr
	block := f.dumpBlock
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	_, werr := w.Write(payload)
	if werr != nil {
		return fmt.Errorf("restic dump: %w", werr)
	}
	return nil
}

func (f *fakeRestoreClient) dumpCallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.dumpCalls)
}

func (f *fakeRestoreClient) snapshotRestoreCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.restoreCalls)
}

func (f *fakeRestoreClient) snapshotRestoreSpec(i int) restore.RestoreSpec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.restoreCalls[i]
}

func newRestoreFixture(t *testing.T, tenants []*agentv1.Tenant) (*provisioningService, *fakeRestoreClient) {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{Tenants: tenants}))

	fake := &fakeRestoreClient{}
	svc := newProvisioningService(nil, store, nil).
		withRestoreClient(fake, restore.NewJobStore(), restore.NewPool(1))
	svc.restoreStageRoot = t.TempDir()
	svc.restoreAccount = func(username string) (*tenantcmd.Credential, error) {
		if username != "alice" {
			return nil, fmt.Errorf("unexpected account %q", username)
		}
		return &tenantcmd.Credential{UID: 1001, GID: 1001}, nil
	}
	svc.placeRestored = fake.place
	return svc, fake
}

// requireAgentStage checks that restic restored into the agent's own
// root-only stage, never into the tenant home, and that the stage is gone
// once the job ends.
func requireAgentStage(t *testing.T, svc *provisioningService, target string) {
	t.Helper()
	require.Equal(t, svc.restoreStageRoot, filepath.Dir(target), "restic must restore into the agent's own stage")
	assert.False(t, strings.HasPrefix(target, "/home/"), "restic must never write into a tenant home as root")
	require.Eventually(t, func() bool {
		_, err := os.Stat(target)
		return os.IsNotExist(err)
	}, time.Second, 5*time.Millisecond, "the agent's stage must be removed after the job")
}

func TestListBackupSnapshotsReturnsTenantSnapshots(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{
		{ID: "snap-a", Host: "node1", Tags: []string{"tenant=tenant-1"}, Time: time.Now().UTC()},
		{ID: "snap-b", Host: "node1", Tags: []string{"tenant=tenant-1"}, Time: time.Now().UTC()},
	}
	res, err := svc.ListBackupSnapshots(context.Background(), &agentv1.ListBackupSnapshotsRequest{TenantId: "tenant-1"})
	require.NoError(t, err)
	require.Len(t, res.Snapshots, 2)
	assert.Equal(t, "snap-a", res.Snapshots[0].Id)
	assert.Equal(t, "node1", res.Snapshots[0].Host)
	require.Equal(t, []string{"tenant-1"}, fake.listArgs)
}

func TestListBackupSnapshotsRejectsMissingTenantID(t *testing.T) {
	svc, _ := newRestoreFixture(t, nil)
	_, err := svc.ListBackupSnapshots(context.Background(), &agentv1.ListBackupSnapshotsRequest{})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestListBackupSnapshotsRequiresConfiguredClient(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	svc := newProvisioningService(nil, store, nil)
	_, err = svc.ListBackupSnapshots(context.Background(), &agentv1.ListBackupSnapshotsRequest{TenantId: "tenant-1"})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestBrowseBackupSnapshotRejectsPathTraversal(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	_, err := svc.BrowseBackupSnapshot(context.Background(), &agentv1.BrowseBackupSnapshotRequest{
		TenantId:   "tenant-1",
		SnapshotId: "snap-1",
		Path:       "/home/alice/../../../etc",
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, fake.browseArgs, "path validation must run before restic shell-out")
}

func TestBrowseBackupSnapshotRejectsRelativePath(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	_, err := svc.BrowseBackupSnapshot(context.Background(), &agentv1.BrowseBackupSnapshotRequest{
		TenantId:   "tenant-1",
		SnapshotId: "snap-1",
		Path:       "home/alice",
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, fake.browseArgs, "relative path validation must run before restic shell-out")
}

func TestBrowseBackupSnapshotRejectsPatternPath(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	_, err := svc.BrowseBackupSnapshot(context.Background(), &agentv1.BrowseBackupSnapshotRequest{
		TenantId:   "tenant-1",
		SnapshotId: "snap-1",
		Path:       "/home/alice/*",
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, fake.browseArgs, "pattern validation must run before restic shell-out")
}

func TestBrowseBackupSnapshotRejectsUnsafeSnapshotID(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	_, err := svc.BrowseBackupSnapshot(context.Background(), &agentv1.BrowseBackupSnapshotRequest{
		TenantId:   "tenant-1",
		SnapshotId: "../snap-1",
		Path:       "/home/alice",
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, fake.listArgs, "snapshot_id validation must run before restic snapshot lookup")
	assert.Empty(t, fake.browseArgs)
}

func TestBrowseBackupSnapshotPassesArgsThrough(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{
		ID: "snap-1", FullID: "full-snap-1", Tags: []string{"tenant=tenant-1"},
	}}
	fake.browseResp = []restore.Entry{
		{Path: "/home/alice/public_html", IsDir: true},
		{Path: "/home/alice/notes.txt", Size: 42, MTime: time.Now().UTC()},
	}
	res, err := svc.BrowseBackupSnapshot(context.Background(), &agentv1.BrowseBackupSnapshotRequest{
		TenantId:   "tenant-1",
		SnapshotId: "snap-1",
		Path:       "/home/alice",
	})
	require.NoError(t, err)
	require.Len(t, res.Entries, 2)
	assert.True(t, res.Entries[0].IsDir)
	assert.Equal(t, int64(42), res.Entries[1].Size)
	require.Len(t, fake.browseArgs, 1)
	assert.Equal(t, "full-snap-1", fake.browseArgs[0].Snapshot)
	assert.Equal(t, "/home/alice", fake.browseArgs[0].Path)
}

func TestBrowseBackupSnapshotRejectsSnapshotOutsideTenant(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "owned-snap", Tags: []string{"tenant=tenant-1"}}}

	_, err := svc.BrowseBackupSnapshot(context.Background(), &agentv1.BrowseBackupSnapshotRequest{
		TenantId:   "tenant-1",
		SnapshotId: "other-snap",
		Path:       "/home/alice",
	})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Empty(t, fake.browseArgs, "snapshot ownership must be checked before restic ls")
	require.Equal(t, []string{"tenant-1"}, fake.listArgs)
}

func TestRestoreBackupPathsStagingSpawnsJobAndReturnsImmediately(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{
		ID: "snap-1", FullID: "full-snap-1", Tags: []string{"tenant=tenant-1"},
	}}
	gate := make(chan struct{})
	fake.restoreBlock = gate

	res, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/public_html"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.JobId)

	// Worker is blocked on `gate` so job status should still
	// be pending or running, not terminal.
	require.Eventually(t, func() bool {
		job, ok := svc.restoreJobs.Get(res.JobId)
		return ok && (job.Status == restore.JobStatusPending || job.Status == restore.JobStatusRunning)
	}, time.Second, 5*time.Millisecond)

	close(gate)

	require.Eventually(t, func() bool {
		job, ok := svc.restoreJobs.Get(res.JobId)
		return ok && job.Status == restore.JobStatusSucceeded
	}, time.Second, 5*time.Millisecond)

	require.Equal(t, 1, fake.snapshotRestoreCount())
	spec := fake.snapshotRestoreSpec(0)
	assert.Equal(t, "full-snap-1", spec.SnapshotID)
	assert.Equal(t, []string{"/home/alice/public_html"}, spec.Paths)
	requireAgentStage(t, svc, spec.Target)

	placed := fake.placementsSnapshot()
	require.Len(t, placed, 1)
	assert.Equal(t, files.TenantInfo{HomeDir: "/home/alice", Username: "alice", UID: 1001, GID: 1001}, placed[0].tenant,
		"the tenant's worker writes the home")
	assert.Equal(t, ".restore-staging/snap-1", placed[0].dest, "staging lands under the username's home and the snapshot id")
	assert.Equal(t, map[string]string{"home/alice/public_html": "restored /home/alice/public_html"}, placed[0].files)
	job, _ := svc.restoreJobs.Get(res.JobId)
	assert.Equal(t, "/home/alice/.restore-staging/snap-1", job.Target)
}

func TestRestoreBackupPathsOverwriteRejectsActiveTenant(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/public_html"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_OVERWRITE,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Equal(t, 0, fake.snapshotRestoreCount(),
		"overwrite gate must run before any restic invocation")
}

func TestRestoreBackupPathsOverwriteAllowsSuspendedTenant(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "suspended",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
	res, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/public_html"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_OVERWRITE,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.JobId)
	require.Eventually(t, func() bool {
		job, ok := svc.restoreJobs.Get(res.JobId)
		return ok && job.Status == restore.JobStatusSucceeded
	}, time.Second, 5*time.Millisecond)
	require.Equal(t, 1, fake.snapshotRestoreCount())
	requireAgentStage(t, svc, fake.snapshotRestoreSpec(0).Target)
	placed := fake.placementsSnapshot()
	require.Len(t, placed, 1)
	assert.Equal(t, ".", placed[0].dest, "overwrite mode places into the live tenant home")
	assert.Equal(t, map[string]string{"public_html": "restored /home/alice/public_html"}, placed[0].files,
		"paths are placed relative to the home")
}

func TestRestoreBackupPathsRejectsPathTraversal(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/../etc"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Equal(t, 0, fake.snapshotRestoreCount(),
		"validation must reject before restic runs")
}

func TestRestoreBackupPathsRejectsSnapshotOutsideTenant(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "owned-snap", Tags: []string{"tenant=tenant-1"}}}

	_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "other-snap",
		Paths:       []string{"/home/alice/notes.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Equal(t, 0, fake.snapshotRestoreCount(),
		"snapshot ownership must be checked before queueing restore")
	assert.Empty(t, svc.restoreJobs.List(), "rejected restore must not create a job")
}

func TestRestoreBackupPathsRejectsUnsafeSnapshotID(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})

	_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "../../escape",
		Paths:       []string{"/home/alice/notes.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, fake.listArgs, "snapshot_id validation must run before restic snapshot lookup")
	assert.Equal(t, 0, fake.snapshotRestoreCount())
}

func TestRestoreBackupPathsRejectsRelativeAndRootPaths(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{name: "relative", path: "home/alice/notes.txt"},
		{name: "root", path: "/"},
		{name: "glob star", path: "/home/alice/*"},
		{name: "glob question", path: "/home/alice/file?.txt"},
		{name: "glob class", path: "/home/alice/[abc].txt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
				Id: "tenant-1", Username: "alice", Status: "active",
			}})
			_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
				TenantId:    "tenant-1",
				SnapshotId:  "snap-1",
				Paths:       []string{tt.path},
				Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
				RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Empty(t, fake.listArgs)
			assert.Equal(t, 0, fake.snapshotRestoreCount())
		})
	}
}

func TestRestoreBackupPathsRejectsMissingMode(t *testing.T) {
	svc, _ := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/notes.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_UNSPECIFIED,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestRestoreBackupPathsRejectsMissingRestoreKind(t *testing.T) {
	svc, _ := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:   "tenant-1",
		SnapshotId: "snap-1",
		Paths:      []string{"/home/alice/notes.txt"},
		Mode:       agentv1.RestoreMode_RESTORE_MODE_STAGING,
	})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestRestoreBackupPathsRejectsUnknownTenant(t *testing.T) {
	svc, _ := newRestoreFixture(t, nil)
	_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "missing",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/notes.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestRestoreBackupPathsRecordsFailureFromClient(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
	fake.restoreErr = errors.New("restic restore exit 1: simulated")
	res, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/notes.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.NoError(t, err, "RPC succeeds; the job's failure is in JobStore")
	require.Eventually(t, func() bool {
		job, ok := svc.restoreJobs.Get(res.JobId)
		return ok && job.Status == restore.JobStatusFailed
	}, time.Second, 5*time.Millisecond)
	job, _ := svc.restoreJobs.Get(res.JobId)
	assert.Contains(t, job.Error, "simulated")
}

func TestRestoreBackupPathsRechecksSuspendedTenantWhenWorkerStarts(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "suspended",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
	gate := make(chan struct{})
	fake.restoreBlock = gate

	first, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/stage-first.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.NoError(t, err)
	require.NotEmpty(t, first.JobId)
	require.Eventually(t, func() bool {
		return fake.snapshotRestoreCount() == 1
	}, time.Second, 5*time.Millisecond)

	overwrite, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/live.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_OVERWRITE,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.NoError(t, err)
	require.NoError(t, orchestrator.SaveDesiredState(svc.store, &agentv1.DesiredState{Tenants: []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}}}))

	close(gate)

	require.Eventually(t, func() bool {
		job, ok := svc.restoreJobs.Get(overwrite.JobId)
		return ok && job.Status == restore.JobStatusFailed
	}, time.Second, 5*time.Millisecond)
	assert.Equal(t, 1, fake.snapshotRestoreCount(),
		"overwrite restore must re-check suspension after waiting in the worker queue")
}

func TestJobStoreListExposesQueuedRestores(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
	res, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/notes.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		// The RPC returns before the worker finishes. Keep the fixture's
		// stage and state store alive until that worker has cleaned up.
		require.Eventually(t, func() bool {
			job, ok := svc.restoreJobs.Get(res.JobId)
			return ok && job.Status == restore.JobStatusSucceeded
		}, 5*time.Second, 5*time.Millisecond)
	})
	require.Eventually(t, func() bool {
		jobs := svc.restoreJobs.List()
		return len(jobs) == 1 && jobs[0].ID == res.JobId
	}, time.Second, 5*time.Millisecond)
}

func TestStreamBackupArchiveStreamsSnapshot(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-a", Tags: []string{"tenant=tenant-1"}}}
	fake.dumpPayload = []byte("tar-archive-bytes")

	stream := &fakeArchiveStream{}
	err := svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
		TenantId:   "tenant-1",
		SnapshotId: "snap-a",
	}, stream)
	require.NoError(t, err)
	assert.Equal(t, []byte("tar-archive-bytes"), stream.body())
	assert.Equal(t, []string{"snap-a"}, fake.dumpCalls)
}

func TestStreamBackupArchiveResolvesTenantSnapshotToFullID(t *testing.T) {
	const fullID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tests := []struct {
		name      string
		requestID string
	}{
		{name: "short id", requestID: "01234567"},
		{name: "full id", requestID: fullID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
				Id: "tenant-1", Username: "alice", Status: "active",
			}})
			fake.listResp = []restore.Snapshot{
				{
					ID: "01234567", FullID: strings.Repeat("f", 64),
					Tags: []string{"tenant=tenant-2"},
				},
				{
					ID: "01234567", FullID: fullID,
					Tags: []string{"tenant=tenant-1"},
				},
			}

			err := svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
				TenantId:   "tenant-1",
				SnapshotId: tt.requestID,
			}, &fakeArchiveStream{})

			require.NoError(t, err)
			assert.Equal(t, []string{fullID}, fake.dumpCalls,
				"a colliding short id from another tenant must not be selected")
		})
	}
}

func TestArchiveChunkWriterCopiesReusableInput(t *testing.T) {
	stream := &retainingArchiveStream{}
	w := &archiveChunkWriter{stream: stream}
	input := []byte("first-buffer-value")

	n, err := w.Write(input)
	require.NoError(t, err)
	assert.Equal(t, len(input), n)
	require.Len(t, stream.chunks, 1)

	copy(input, []byte("reused-buffer-data"))
	assert.Equal(t, []byte("first-buffer-value"), stream.chunks[0])
}

func TestArchiveChunkWriterBoundsMessages(t *testing.T) {
	stream := &retainingArchiveStream{}
	w := &archiveChunkWriter{stream: stream}
	input := bytes.Repeat([]byte("x"), 2*archiveChunkBytes+1)

	n, err := w.Write(input)
	require.NoError(t, err)
	assert.Equal(t, len(input), n)
	require.Len(t, stream.chunks, 3)
	for _, chunk := range stream.chunks {
		assert.LessOrEqual(t, len(chunk), archiveChunkBytes)
	}
	assert.Equal(t, input, bytes.Join(stream.chunks, nil))
}

func TestStreamBackupArchiveRejectsInvalidTenantID(t *testing.T) {
	tests := []struct {
		name string
		req  *agentv1.StreamBackupArchiveRequest
	}{
		{name: "nil request"},
		{name: "missing", req: &agentv1.StreamBackupArchiveRequest{SnapshotId: "snap-a"}},
		{name: "oversized", req: &agentv1.StreamBackupArchiveRequest{
			TenantId: strings.Repeat("a", maxTenantIDBytes+1), SnapshotId: "snap-a",
		}},
		{name: "oversized whitespace padding", req: &agentv1.StreamBackupArchiveRequest{
			TenantId: strings.Repeat(" ", maxTenantIDBytes) + "tenant-1", SnapshotId: "snap-a",
		}},
		{name: "control character", req: &agentv1.StreamBackupArchiveRequest{
			TenantId: "tenant-1\nother", SnapshotId: "snap-a",
		}},
		{name: "leading control character", req: &agentv1.StreamBackupArchiveRequest{
			TenantId: "\ntenant-1", SnapshotId: "snap-a",
		}},
		{name: "trailing control character", req: &agentv1.StreamBackupArchiveRequest{
			TenantId: "tenant-1\t", SnapshotId: "snap-a",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, fake := newRestoreFixture(t, nil)
			err := svc.StreamBackupArchive(tt.req, &fakeArchiveStream{})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Empty(t, fake.listArgs)
			assert.Empty(t, fake.dumpCalls)
		})
	}
}

func TestStreamBackupArchiveRejectsInvalidSnapshotID(t *testing.T) {
	tests := []struct {
		name       string
		snapshotID string
	}{
		{name: "path traversal", snapshotID: "../etc/passwd"},
		{name: "oversized", snapshotID: strings.Repeat("a", maxSnapshotIDBytes+1)},
		{name: "oversized whitespace padding", snapshotID: strings.Repeat(" ", maxSnapshotIDBytes) + "snap-a"},
		{name: "leading control character", snapshotID: "\nsnap-a"},
		{name: "trailing control character", snapshotID: "snap-a\t"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
				Id: "tenant-1", Username: "alice", Status: "active",
			}})
			err := svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
				TenantId:   "tenant-1",
				SnapshotId: tt.snapshotID,
			}, &fakeArchiveStream{})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Empty(t, fake.listArgs)
			assert.Empty(t, fake.dumpCalls)
		})
	}
}

func TestStreamBackupArchiveRejectsSnapshotOutsideTenant(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{Id: "tenant-1", Username: "alice", Status: "active"}})
	fake.listResp = []restore.Snapshot{{ID: "owned-snap", Tags: []string{"tenant=tenant-1"}}}

	err := svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
		TenantId:   "tenant-1",
		SnapshotId: "other-snap",
	}, &fakeArchiveStream{})
	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Empty(t, fake.dumpCalls, "snapshot ownership must be checked before restic dump")
}

func TestStreamBackupArchiveRejectsUntaggedSnapshotResult(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-a", Tags: []string{"tenant=tenant-2"}}}

	err := svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
		TenantId: "tenant-1", SnapshotId: "snap-a",
	}, &fakeArchiveStream{})

	require.Error(t, err)
	assert.Equal(t, codes.NotFound, status.Code(err))
	assert.Empty(t, fake.dumpCalls,
		"the server must verify the exact tenant tag returned by the client")
}

func TestStreamBackupArchiveRejectsAmbiguousTenantTags(t *testing.T) {
	tests := []struct {
		name string
		tags []string
	}{
		{name: "different second tenant", tags: []string{"tenant=tenant-1", "tenant=tenant-2"}},
		{name: "duplicate tenant tag", tags: []string{"tenant=tenant-1", "tenant=tenant-1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
				Id: "tenant-1", Username: "alice", Status: "active",
			}})
			fake.listResp = []restore.Snapshot{{ID: "snap-a", Tags: tt.tags}}

			err := svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
				TenantId: "tenant-1", SnapshotId: "snap-a",
			}, &fakeArchiveStream{})

			require.Error(t, err)
			assert.Equal(t, codes.NotFound, status.Code(err))
			assert.Empty(t, fake.dumpCalls,
				"a snapshot with ambiguous tenant ownership must never be dumped")
		})
	}
}

func TestStreamBackupArchiveRequiresConfiguredClient(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	svc := newProvisioningService(nil, store, nil)
	err = svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
		TenantId:   "tenant-1",
		SnapshotId: "snap-a",
	}, &fakeArchiveStream{})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestStreamBackupArchiveSurfacesDumpError(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{Id: "tenant-1", Username: "alice", Status: "active"}})
	fake.listResp = []restore.Snapshot{{ID: "snap-a", Tags: []string{"tenant=tenant-1"}}}
	fake.dumpErr = errors.New("restic dump exit 1")

	err := svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
		TenantId:   "tenant-1",
		SnapshotId: "snap-a",
	}, &fakeArchiveStream{})
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
}

func TestStreamBackupArchivePreservesSendStatus(t *testing.T) {
	tests := []struct {
		name string
		code codes.Code
	}{
		{name: "client canceled", code: codes.Canceled},
		{name: "transport unavailable", code: codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
				Id: "tenant-1", Username: "alice", Status: "active",
			}})
			fake.listResp = []restore.Snapshot{{ID: "snap-a", Tags: []string{"tenant=tenant-1"}}}
			fake.dumpPayload = []byte("tar-archive-bytes")
			stream := &fakeArchiveStream{sendErr: status.Error(tt.code, "stream closed")}

			err := svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
				TenantId:   "tenant-1",
				SnapshotId: "snap-a",
			}, stream)

			require.Error(t, err)
			assert.Equal(t, tt.code, status.Code(err))
		})
	}
}

func TestStreamBackupArchiveSharesRestoreConcurrencyLimit(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	svc.restorePool = restore.NewPool(1)
	fake.listResp = []restore.Snapshot{{ID: "snap-a", Tags: []string{"tenant=tenant-1"}}}
	block := make(chan struct{})
	fake.dumpBlock = block
	unblocked := false
	t.Cleanup(func() {
		if !unblocked {
			close(block)
		}
	})

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
			TenantId: "tenant-1", SnapshotId: "snap-a",
		}, &fakeArchiveStream{})
	}()
	require.Eventually(t, func() bool {
		return fake.dumpCallCount() == 1
	}, time.Second, 5*time.Millisecond)

	waitingCtx, cancel := context.WithCancel(context.Background())
	secondDone := make(chan error, 1)
	secondStarted := make(chan struct{})
	go func() {
		close(secondStarted)
		secondDone <- svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
			TenantId: "tenant-1", SnapshotId: "snap-a",
		}, &fakeArchiveStream{ctx: waitingCtx})
	}()
	<-secondStarted
	assert.Never(t, func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return len(fake.listArgs) > 1 || len(fake.dumpCalls) > 1
	}, 100*time.Millisecond, 5*time.Millisecond,
		"snapshot lookup and dump must both wait for the shared restore slot")

	cancel()
	err := <-secondDone
	require.Error(t, err)
	assert.Equal(t, codes.Canceled, status.Code(err))
	assert.Equal(t, 1, fake.dumpCallCount(),
		"a canceled waiter must not start another restic process")

	close(block)
	unblocked = true
	require.NoError(t, <-firstDone)
}

func TestStreamBackupArchiveCancellationStopsActiveDump(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-a", Tags: []string{"tenant=tenant-1"}}}
	fake.dumpBlock = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	stream := &fakeArchiveStream{ctx: ctx}
	done := make(chan error, 1)

	go func() {
		done <- svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
			TenantId: "tenant-1", SnapshotId: "snap-a",
		}, stream)
	}()
	require.Eventually(t, func() bool {
		return fake.dumpCallCount() == 1
	}, time.Second, 5*time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.Equal(t, codes.Canceled, status.Code(err))
	case <-time.After(time.Second):
		t.Fatal("archive dump did not stop after stream cancellation")
	}
}

func TestStreamBackupArchiveCancellationStopsSnapshotLookup(t *testing.T) {
	svc, fake := newRestoreFixture(t, nil)
	fake.listBlock = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- svc.StreamBackupArchive(&agentv1.StreamBackupArchiveRequest{
			TenantId: "tenant-1", SnapshotId: "snap-a",
		}, &fakeArchiveStream{ctx: ctx})
	}()
	require.Eventually(t, func() bool {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		return len(fake.listArgs) == 1
	}, time.Second, 5*time.Millisecond)
	cancel()

	select {
	case err := <-done:
		require.Error(t, err)
		assert.Equal(t, codes.Canceled, status.Code(err))
		assert.Empty(t, fake.dumpCalls)
	case <-time.After(time.Second):
		t.Fatal("snapshot lookup did not stop after stream cancellation")
	}
}

// TestRestoreBackupPathsOverwriteRefusesPathsOutsideTheHome: the tenant's
// worker can only write the home, and a snapshot holds nothing else a
// tenant owns.
func TestRestoreBackupPathsOverwriteRefusesPathsOutsideTheHome(t *testing.T) {
	for _, p := range []string{"/var/lib/phpanel/backup-stage/alice/db-mariadb-x.sql", "/home/alicex/file", "/home/bob/file"} {
		t.Run(p, func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
				Id: "tenant-1", Username: "alice", Status: "suspended",
			}})
			fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
			_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
				TenantId:    "tenant-1",
				SnapshotId:  "snap-1",
				Paths:       []string{"/home/alice/ok.txt", p},
				Mode:        agentv1.RestoreMode_RESTORE_MODE_OVERWRITE,
				RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
			})
			require.Error(t, err)
			assert.Equal(t, codes.InvalidArgument, status.Code(err))
			assert.Equal(t, 0, fake.snapshotRestoreCount())
			assert.Empty(t, svc.restoreJobs.List())
		})
	}
}

func TestRestoreBackupPathsRefusesWithoutTheTenantAccount(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
	svc.restoreAccount = func(string) (*tenantcmd.Credential, error) { return nil, errors.New("unknown user alice") }
	_, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/notes.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.Error(t, err)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Equal(t, 0, fake.snapshotRestoreCount(), "no restore may start without the account the worker runs as")
	assert.Empty(t, svc.restoreJobs.List())
}

func TestRestoreBackupPathsFailsWhenTheSnapshotHoldsNoneOfThePaths(t *testing.T) {
	for _, mode := range []agentv1.RestoreMode{agentv1.RestoreMode_RESTORE_MODE_STAGING, agentv1.RestoreMode_RESTORE_MODE_OVERWRITE} {
		t.Run(mode.String(), func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
				Id: "tenant-1", Username: "alice", Status: "suspended",
			}})
			fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
			fake.restoreNothing = true
			res, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
				TenantId:    "tenant-1",
				SnapshotId:  "snap-1",
				Paths:       []string{"/home/alice/missing.txt"},
				Mode:        mode,
				RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
			})
			require.NoError(t, err)
			require.Eventually(t, func() bool {
				job, ok := svc.restoreJobs.Get(res.JobId)
				return ok && job.Status == restore.JobStatusFailed
			}, time.Second, 5*time.Millisecond)
			job, _ := svc.restoreJobs.Get(res.JobId)
			assert.Contains(t, job.Error, "none of the requested paths")
			assert.Empty(t, fake.placementsSnapshot())
		})
	}
}

func TestRestoreBackupPathsReportsAPlacementFailure(t *testing.T) {
	svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{
		Id: "tenant-1", Username: "alice", Status: "active",
	}})
	fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
	fake.placeErr = errors.New("file worker restore-paths failed: disk quota exceeded")
	res, err := svc.RestoreBackupPaths(context.Background(), &agentv1.RestoreBackupPathsRequest{
		TenantId:    "tenant-1",
		SnapshotId:  "snap-1",
		Paths:       []string{"/home/alice/notes.txt"},
		Mode:        agentv1.RestoreMode_RESTORE_MODE_STAGING,
		RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
	})
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		job, ok := svc.restoreJobs.Get(res.JobId)
		return ok && job.Status == restore.JobStatusFailed
	}, time.Second, 5*time.Millisecond)
	job, _ := svc.restoreJobs.Get(res.JobId)
	assert.Contains(t, job.Error, "disk quota exceeded")
	requireAgentStage(t, svc, fake.snapshotRestoreSpec(0).Target)
}

func TestRestoreBackupPathsRevalidatesBeforePlacement(t *testing.T) {
	for _, tc := range []struct {
		name       string
		username   string
		status     string
		removed    bool
		credential *tenantcmd.Credential
		accountErr error
	}{
		{name: "resumed", username: "alice", status: "active"},
		{name: "deleted", removed: true},
		{name: "renamed", username: "bob", status: "suspended"},
		{name: "uid changed", username: "alice", status: "suspended", credential: &tenantcmd.Credential{UID: 1002, GID: 1001}},
		{name: "gid changed", username: "alice", status: "suspended", credential: &tenantcmd.Credential{UID: 1001, GID: 1002}},
		{name: "account missing", username: "alice", status: "suspended", accountErr: errors.New("account removed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{Id: "tenant-1", Username: "alice", Status: "suspended"}})
			fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
			changed := make(chan struct{})
			svc.restoreAccount = func(string) (*tenantcmd.Credential, error) {
				select {
				case <-changed:
					if tc.accountErr != nil || tc.credential != nil {
						return tc.credential, tc.accountErr
					}
				default:
				}
				return &tenantcmd.Credential{UID: 1001, GID: 1001}, nil
			}
			gate := make(chan struct{})
			var release sync.Once
			t.Cleanup(func() { release.Do(func() { close(gate) }) })
			fake.restoreBlock = gate
			res, err := svc.RestoreBackupPaths(t.Context(), &agentv1.RestoreBackupPathsRequest{
				TenantId: "tenant-1", SnapshotId: "snap-1", Paths: []string{"/home/alice/file"},
				Mode: agentv1.RestoreMode_RESTORE_MODE_OVERWRITE, RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
			})
			require.NoError(t, err)
			require.Eventually(t, func() bool { return fake.snapshotRestoreCount() == 1 }, time.Second, time.Millisecond)
			updated := &agentv1.DesiredState{}
			if !tc.removed {
				updated.Tenants = []*agentv1.Tenant{{Id: "tenant-1", Username: tc.username, Status: tc.status}}
			}
			require.NoError(t, orchestrator.SaveDesiredState(svc.store, updated))
			close(changed)
			release.Do(func() { close(gate) })
			require.Eventually(t, func() bool {
				job, _ := svc.restoreJobs.Get(res.JobId)
				return job.Status == restore.JobStatusFailed || job.Status == restore.JobStatusSucceeded
			}, time.Second, time.Millisecond)
			job, _ := svc.restoreJobs.Get(res.JobId)
			assert.Equal(t, restore.JobStatusFailed, job.Status)
			assert.Empty(t, fake.placementsSnapshot(), "stale status or identity must never reach the file worker")
			requireAgentStage(t, svc, fake.snapshotRestoreSpec(0).Target)
		})
	}
}

func TestRestoreBackupPathsLocksTenantDuringPlacement(t *testing.T) {
	for _, mode := range []agentv1.RestoreMode{agentv1.RestoreMode_RESTORE_MODE_STAGING, agentv1.RestoreMode_RESTORE_MODE_OVERWRITE} {
		t.Run(mode.String(), func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{Id: "tenant-1", Username: "alice", Status: "suspended"}})
			fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
			lockErrors := make(chan error, 2)
			svc.placeRestored = func(ctx context.Context, tenant *files.TenantInfo, dest, tree string) error {
				for _, id := range []string{"tenant-1", "tenant-2"} {
					waitCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
					unlock, err := svc.store.TenantLocks().Lock(waitCtx, id)
					if err == nil {
						unlock()
					}
					cancel()
					lockErrors <- err
				}
				return fake.place(ctx, tenant, dest, tree)
			}
			res, err := svc.RestoreBackupPaths(t.Context(), &agentv1.RestoreBackupPathsRequest{
				TenantId: "tenant-1", SnapshotId: "snap-1", Paths: []string{"/home/alice/file"},
				Mode: mode, RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
			})
			require.NoError(t, err)
			require.Eventually(t, func() bool {
				job, _ := svc.restoreJobs.Get(res.JobId)
				return job.Status == restore.JobStatusSucceeded
			}, time.Second, time.Millisecond)
			assert.ErrorIs(t, <-lockErrors, context.DeadlineExceeded, "resume and deletion must wait for placement")
			assert.NoError(t, <-lockErrors, "other tenants remain independent")
		})
	}
}

func TestRestoreBackupPathsAllowsEmptyHome(t *testing.T) {
	for _, mode := range []agentv1.RestoreMode{agentv1.RestoreMode_RESTORE_MODE_STAGING, agentv1.RestoreMode_RESTORE_MODE_OVERWRITE} {
		t.Run(mode.String(), func(t *testing.T) {
			svc, fake := newRestoreFixture(t, []*agentv1.Tenant{{Id: "tenant-1", Username: "alice", Status: "suspended"}})
			fake.listResp = []restore.Snapshot{{ID: "snap-1", Tags: []string{"tenant=tenant-1"}}}
			fake.restoreDirs = true
			res, err := svc.RestoreBackupPaths(t.Context(), &agentv1.RestoreBackupPathsRequest{
				TenantId: "tenant-1", SnapshotId: "snap-1", Paths: []string{"/home/alice"},
				Mode: mode, RestoreKind: agentv1.RestoreKind_RESTORE_KIND_SITE_FILES,
			})
			require.NoError(t, err)
			require.Eventually(t, func() bool {
				job, _ := svc.restoreJobs.Get(res.JobId)
				return job.Status == restore.JobStatusFailed || job.Status == restore.JobStatusSucceeded
			}, time.Second, time.Millisecond)
			job, _ := svc.restoreJobs.Get(res.JobId)
			assert.Equal(t, restore.JobStatusSucceeded, job.Status, "an existing empty home is not a missing path: %s", job.Error)
			require.Len(t, fake.placementsSnapshot(), 1)
			assert.Empty(t, fake.placementsSnapshot()[0].files)
			requireAgentStage(t, svc, fake.snapshotRestoreSpec(0).Target)
		})
	}
}
