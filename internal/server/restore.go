package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/backup"
	"github.com/pidginhost/phpanel-server-agent/internal/backup/restore"
	"github.com/pidginhost/phpanel-server-agent/internal/files"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// restoreStagingDir is the per-tenant staging tree, relative to the
// tenant home, the panel can diff against the live tree before
// promoting. restic first restores the selected paths into a root-only
// directory under the backup stage, outside the home; the restore client
// refuses a selection that would not leave the stage filesystem's reserve
// free. The tenant's file worker then copies that tree here as the
// tenant, so the copy counts against the tenant's disk quota, and the
// tenant can read it through the file manager. The snapshot id is
// appended one level deeper so two concurrent staging restores from
// different snapshots don't collide.
const restoreStagingDir = ".restore-staging"

const (
	maxRestorePathBytes = 4096
	maxRestorePaths     = 256
	maxTenantIDBytes    = 128
	maxSnapshotIDBytes  = 128
	archiveChunkBytes   = 32 * 1024
)

// restoreClient is the slice of the restic-backed Client the
// service depends on. Mirrors the package's exported interface so
// tests can plug a fake without dragging in a real subprocess.
type restoreClient interface {
	ListSnapshots(ctx context.Context, tenantID string) ([]restore.Snapshot, error)
	Browse(ctx context.Context, snapshotID, path string) ([]restore.Entry, error)
	Restore(ctx context.Context, spec restore.RestoreSpec) error
	Dump(ctx context.Context, snapshotID string, w io.Writer) error
}

// withRestoreClient wires the restic-backed Client + a job
// tracker + a worker pool onto the provisioning service. All
// three are optional; if any is nil the granular-restore RPCs
// return FailedPrecondition rather than crashing.
func (s *provisioningService) withRestoreClient(c restoreClient, jobs *restore.JobStore, pool *restore.Pool) *provisioningService {
	s.restoreClient = c
	s.restoreJobs = jobs
	s.restorePool = pool
	s.restoreStageRoot = backup.DefaultStageRoot
	s.restoreAccount = tenantcmd.LookupAccount
	s.placeRestored = placeRestoredAsTenant
	return s
}

// placeRestoredAsTenant hands a restored tree to the file worker, which
// re-executes the agent under the tenant's uid and gid and places the tree
// under dest in the home. Root only reads its own restore tree.
func placeRestoredAsTenant(ctx context.Context, tenant *files.TenantInfo, dest, tree string) error {
	worker, err := files.NewWorkerClient()
	if err != nil {
		return err
	}
	return files.StreamTree(ctx, tree, func(archive io.Reader) error {
		return worker.RestorePaths(ctx, tenant, dest, archive)
	})
}

// restorePlacement is where a granular restore lands. restic writes each
// snapshot path below its target at the path's absolute location; source
// picks the part of that tree the worker places, and dest is where in the
// tenant home it goes.
type restorePlacement struct {
	home      string
	dest      string
	source    string
	tenantID  string
	overwrite bool
}

// target is the placement's location on disk, for the job record.
func (p restorePlacement) target() string {
	return filepath.Join(p.home, p.dest)
}

// runGranularRestore restores into a fresh root-only directory in the
// agent's stage and hands the result to the tenant's file worker. restic
// runs as root, so it never writes into a tenant home: the tenant owns every
// entry there and can swap any of them for a symlink mid-restore.
func (s *provisioningService) runGranularRestore(ctx context.Context, jobID string, spec restore.RestoreSpec, p restorePlacement, tenant *files.TenantInfo) (retErr error) {
	if err := os.MkdirAll(s.restoreStageRoot, 0o700); err != nil {
		return fmt.Errorf("prepare restore stage: %w", err)
	}
	dir := filepath.Join(s.restoreStageRoot, ".granular-"+jobID)
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("prepare restore stage: %w", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("prepare restore stage: %w", err)
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			slog.Warn("granular restore stage cleanup failed", "job_id", jobID, "dir", dir, "error", err)
		}
	}()
	spec.Target = dir
	if err := s.restoreClient.Restore(ctx, spec); err != nil {
		return err
	}
	tree := filepath.Join(dir, filepath.FromSlash(p.source))
	entries, err := os.ReadDir(tree)
	// An explicitly selected home can be an empty directory. It still
	// exists in the snapshot; merging it simply has no child entries to add.
	emptyHome := p.overwrite && slices.Contains(spec.Paths, p.home)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(entries) == 0 && !emptyHome) {
		return errors.New("the snapshot holds none of the requested paths")
	}
	if err != nil {
		return fmt.Errorf("read restored tree: %w", err)
	}
	// Staging may take minutes. Revalidate under the lifecycle lock before
	// touching the home, and hold it until the worker finishes so resume,
	// deletion, account recreation and other restores cannot interleave.
	unlock, err := s.store.TenantLocks().Lock(ctx, p.tenantID)
	if err != nil {
		return err
	}
	defer unlock()
	username, err := s.usernameForTenant(p.tenantID)
	if err != nil {
		return err
	}
	if username != tenant.Username {
		return errors.New("tenant account changed while restore was staged")
	}
	if p.overwrite {
		if err := s.requireSuspendedTenant(p.tenantID); err != nil {
			return err
		}
	}
	cred, err := s.restoreAccount(username)
	if err != nil {
		return fmt.Errorf("resolve tenant account before placement: %w", err)
	}
	current := files.TenantInfo{HomeDir: p.home, Username: username}
	if cred != nil {
		current.UID, current.GID = cred.UID, cred.GID
	}
	if current != *tenant {
		return errors.New("tenant uid/gid changed while restore was staged")
	}
	if err := s.placeRestored(ctx, tenant, p.dest, tree); err != nil {
		return fmt.Errorf("place restored paths: %w", err)
	}
	return nil
}

// ListBackupSnapshots returns every snapshot tagged for the
// tenant. Empty tenant_id is rejected — the panel always passes
// a real tenant; unconditional listings would let an operator
// browse another tenant's snapshot inventory via the same RPC,
// which is wrong even though the snapshot bodies stay encrypted
// at rest.
func (s *provisioningService) ListBackupSnapshots(ctx context.Context, req *agentv1.ListBackupSnapshotsRequest) (*agentv1.ListBackupSnapshotsResponse, error) {
	if s.restoreClient == nil {
		return nil, status.Error(codes.FailedPrecondition, "restore client not configured")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "tenant_id required")
	}
	tenantID, err := normalizeTenantID(req.TenantId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid tenant_id: %v", err)
	}
	snaps, err := s.restoreClient.ListSnapshots(ctx, tenantID)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "list snapshots: %v", err)
	}
	out := &agentv1.ListBackupSnapshotsResponse{Snapshots: make([]*agentv1.BackupSnapshot, 0, len(snaps))}
	for _, sn := range snaps {
		out.Snapshots = append(out.Snapshots, &agentv1.BackupSnapshot{
			Id:   sn.ID,
			Time: timestamppb.New(sn.Time),
			Host: sn.Host,
			Tags: append([]string(nil), sn.Tags...),
		})
	}
	return out, nil
}

// BrowseBackupSnapshot lists the immediate children of `path`
// inside `snapshot_id` for `tenant_id`. Path traversal is
// rejected before the restic shell-out — the agent does not
// trust the path even though restic itself is robust against
// `..`-style attacks.
func (s *provisioningService) BrowseBackupSnapshot(ctx context.Context, req *agentv1.BrowseBackupSnapshotRequest) (*agentv1.BrowseBackupSnapshotResponse, error) {
	if s.restoreClient == nil {
		return nil, status.Error(codes.FailedPrecondition, "restore client not configured")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "tenant_id required")
	}
	tenantID, err := normalizeTenantID(req.TenantId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid tenant_id: %v", err)
	}
	snapshotID, err := normalizeSnapshotID(req.SnapshotId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid snapshot_id: %v", err)
	}
	browsePath, err := normalizeBrowsePath(req.Path)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid path: %v", err)
	}
	snapshotID, err = s.resolveSnapshotForTenant(ctx, tenantID, snapshotID)
	if err != nil {
		return nil, err
	}
	entries, err := s.restoreClient.Browse(ctx, snapshotID, browsePath)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "browse: %v", err)
	}
	out := &agentv1.BrowseBackupSnapshotResponse{Entries: make([]*agentv1.BackupEntry, 0, len(entries))}
	for _, e := range entries {
		out.Entries = append(out.Entries, &agentv1.BackupEntry{
			Path:  e.Path,
			Size:  e.Size,
			Mtime: timestamppb.New(e.MTime),
			IsDir: e.IsDir,
		})
	}
	return out, nil
}

// RestoreBackupPaths queues a granular restore and returns the
// job_id immediately. The actual restic invocation runs inside
// the configured worker pool — the RPC returns as soon as the
// job has been queued so the caller does not wait for a
// multi-minute restic restore.
//
// OVERWRITE mode is gated against the tenant being in
// `suspended` desired-state. The gate runs synchronously here so
// an attempt against an active tenant returns FailedPrecondition
// without consuming a worker slot, and it runs again inside the
// worker so a queued overwrite cannot start after the tenant has
// been resumed.
func (s *provisioningService) RestoreBackupPaths(ctx context.Context, req *agentv1.RestoreBackupPathsRequest) (*agentv1.RestoreBackupPathsResponse, error) {
	if s.restoreClient == nil || s.restoreJobs == nil || s.restorePool == nil {
		return nil, status.Error(codes.FailedPrecondition, "restore client not configured")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	tenantID, err := normalizeTenantID(req.TenantId)
	snapshotID := strings.TrimSpace(req.SnapshotId)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid tenant_id: %v", err)
	}
	snapshotID, err = normalizeSnapshotID(snapshotID)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid snapshot_id: %v", err)
	}
	if len(req.Paths) == 0 {
		return nil, status.Error(codes.InvalidArgument, "at least one path required")
	}
	if len(req.Paths) > maxRestorePaths {
		return nil, status.Errorf(codes.InvalidArgument, "too many paths: max %d", maxRestorePaths)
	}
	paths := make([]string, 0, len(req.Paths))
	for _, p := range req.Paths {
		normalized, err := normalizeRestorePath(p)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "invalid path %q: %v", p, err)
		}
		paths = append(paths, normalized)
	}
	if err := validateRestoreKind(req.RestoreKind); err != nil {
		return nil, err
	}
	if err := validateRestoreMode(req.Mode); err != nil {
		return nil, err
	}

	username, err := s.usernameForTenant(tenantID)
	if err != nil {
		return nil, err
	}

	placement, err := s.resolveRestorePlacement(tenantID, username, snapshotID, req.Mode, paths)
	if err != nil {
		return nil, err
	}
	cred, err := s.restoreAccount(username)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "resolve tenant account: %v", err)
	}
	tenant := &files.TenantInfo{HomeDir: placement.home, Username: username}
	if cred != nil {
		tenant.UID, tenant.GID = cred.UID, cred.GID
	}
	snapshotID, err = s.resolveSnapshotForTenant(ctx, tenantID, snapshotID)
	if err != nil {
		return nil, err
	}

	job := &restore.Job{
		TenantID:   tenantID,
		SnapshotID: snapshotID,
		Paths:      append([]string(nil), paths...),
		Kind:       req.RestoreKind.String(),
		Mode:       req.Mode.String(),
		Target:     placement.target(),
	}
	jobID, err := s.restoreJobs.Create(job)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "create job: %v", err)
	}

	jobs := s.restoreJobs
	spec := restore.RestoreSpec{
		SnapshotID: snapshotID,
		Paths:      append([]string(nil), paths...),
	}
	mode := req.Mode

	s.restorePool.Submit(func(workerCtx context.Context) {
		jobs.MarkRunning(jobID)
		if mode == agentv1.RestoreMode_RESTORE_MODE_OVERWRITE {
			if err := s.requireSuspendedTenant(tenantID); err != nil {
				msg := restoreJobErrorMessage(err)
				slog.Warn("granular overwrite restore precondition failed",
					"job_id", jobID, "tenant_id", tenantID, "snapshot_id", snapshotID, "error", msg)
				jobs.MarkFailed(jobID, msg)
				return
			}
		}
		if err := s.runGranularRestore(workerCtx, jobID, spec, placement, tenant); err != nil {
			slog.Warn("granular restore failed",
				"job_id", jobID, "tenant_id", tenantID, "snapshot_id", snapshotID, "error", err)
			jobs.MarkFailed(jobID, err.Error())
			return
		}
		jobs.MarkSucceeded(jobID)
	})

	return &agentv1.RestoreBackupPathsResponse{JobId: jobID}, nil
}

// StreamBackupArchive streams the whole snapshot to the caller as a
// tar archive. The snapshot is verified to belong to `tenant_id`
// before any bytes flow — the same tag-scoped ownership check the
// browse/restore RPCs run — so a tenant cannot pull another tenant's
// snapshot. The archive is produced by `restic dump --archive tar`
// and forwarded chunk-by-chunk; nothing is staged on disk.
func (s *provisioningService) StreamBackupArchive(req *agentv1.StreamBackupArchiveRequest, stream agentv1.ProvisioningService_StreamBackupArchiveServer) error {
	if s.restoreClient == nil || s.restorePool == nil {
		return status.Error(codes.FailedPrecondition, "restore client not configured")
	}
	if req == nil {
		return status.Error(codes.InvalidArgument, "tenant_id required")
	}
	tenantID, err := normalizeTenantID(req.TenantId)
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid tenant_id: %v", err)
	}
	snapshotID, err := normalizeSnapshotID(req.SnapshotId)
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid snapshot_id: %v", err)
	}
	ctx := stream.Context()
	err = s.restorePool.Run(ctx, func(runCtx context.Context) error {
		resolvedID, resolveErr := s.resolveSnapshotForTenant(runCtx, tenantID, snapshotID)
		if resolveErr != nil {
			return resolveErr
		}
		return s.restoreClient.Dump(runCtx, resolvedID, &archiveChunkWriter{stream: stream})
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return status.FromContextError(ctxErr).Err()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return status.FromContextError(err).Err()
		}
		if streamStatus, ok := status.FromError(err); ok && streamStatus.Code() != codes.Unknown {
			return streamStatus.Err()
		}
		return status.Errorf(codes.Internal, "dump snapshot: %v", err)
	}
	return nil
}

// archiveChunkWriter adapts the gRPC server stream to an io.Writer so
// the restic dump's stdout can be forwarded chunk-by-chunk. Large writes are
// split into bounded BackupArchiveChunk messages. gRPC marshals into its wire
// buffer synchronously, but its tracing contract permits retaining the
// original message after Send returns, so each chunk must own a copy rather
// than the reusable os/exec read buffer.
type archiveChunkWriter struct {
	stream agentv1.ProvisioningService_StreamBackupArchiveServer
}

func (w *archiveChunkWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > archiveChunkBytes {
			chunkLen = archiveChunkBytes
		}
		chunk := append([]byte(nil), p[:chunkLen]...)
		if err := w.stream.Send(&agentv1.BackupArchiveChunk{Data: chunk}); err != nil {
			return written, err
		}
		written += chunkLen
		p = p[chunkLen:]
	}
	return written, nil
}

// resolveRestorePlacement decides where a restore job lands in the tenant
// home. STAGING keeps restic's absolute-path layout under
// .restore-staging/<snapshot_id>; OVERWRITE gates on suspended status and
// places the paths at their live locations, which must be inside the home
// because the tenant's worker writes nothing else.
func (s *provisioningService) resolveRestorePlacement(tenantID, username, snapshotID string, mode agentv1.RestoreMode, paths []string) (restorePlacement, error) {
	home := homeDirFor(username)
	switch mode {
	case agentv1.RestoreMode_RESTORE_MODE_STAGING:
		// .restore-staging/<snapshot_id>/ keeps two staging restores
		// from the same tenant separate so the operator can compare
		// across snapshots before promoting one.
		return restorePlacement{home: home, dest: path.Join(restoreStagingDir, snapshotID), source: ".", tenantID: tenantID}, nil
	case agentv1.RestoreMode_RESTORE_MODE_OVERWRITE:
		if err := s.requireSuspendedTenant(tenantID); err != nil {
			return restorePlacement{}, err
		}
		for _, p := range paths {
			if p != home && !strings.HasPrefix(p, home+"/") {
				return restorePlacement{}, status.Errorf(codes.InvalidArgument, "overwrite restores only paths inside %s, not %q", home, p)
			}
		}
		return restorePlacement{home: home, dest: ".", source: strings.TrimPrefix(home, "/"), tenantID: tenantID, overwrite: true}, nil
	default:
		return restorePlacement{}, status.Error(codes.InvalidArgument, "unsupported restore mode")
	}
}

// usernameForTenant looks up the posix username for the tenant
// in the agent's DesiredState cache. STAGING needs it to build
// the per-tenant staging root path; OVERWRITE doesn't strictly
// need it but the lookup happens before the suspended gate to
// surface unknown tenants as NotFound rather than
// FailedPrecondition.
func (s *provisioningService) usernameForTenant(tenantID string) (string, error) {
	if s.store == nil {
		return "", status.Error(codes.FailedPrecondition, "agent state store unavailable")
	}
	ds, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return "", status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	if ds == nil {
		return "", status.Errorf(codes.NotFound, "tenant %s not in desired state", tenantID)
	}
	for _, t := range ds.GetTenants() {
		if t.GetId() == tenantID {
			username := t.GetUsername()
			if username == "" {
				return "", status.Errorf(codes.FailedPrecondition, "tenant %s has no username", tenantID)
			}
			if err := platform.ValidateUsername(username); err != nil {
				return "", status.Errorf(codes.FailedPrecondition, "tenant %s has invalid username: %v", tenantID, err)
			}
			return username, nil
		}
	}
	return "", status.Errorf(codes.NotFound, "tenant %s not in desired state", tenantID)
}

// resolveSnapshotForTenant verifies both the exact tenant tag and the caller's
// requested short or full id, then returns the immutable full restic id. Using
// the full id for the subsequent command prevents a repository-wide prefix
// lookup from selecting an identically-prefixed snapshot owned by another
// tenant.
func (s *provisioningService) resolveSnapshotForTenant(ctx context.Context, tenantID, snapshotID string) (string, error) {
	snaps, err := s.restoreClient.ListSnapshots(ctx, tenantID)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", status.FromContextError(ctxErr).Err()
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", status.FromContextError(err).Err()
		}
		return "", status.Errorf(codes.Internal, "list snapshots: %v", err)
	}
	for _, sn := range snaps {
		if !hasExclusiveTenantTag(sn.Tags, tenantID) || (sn.ID != snapshotID && sn.FullID != snapshotID) {
			continue
		}
		resolvedID := sn.FullID
		if resolvedID == "" {
			return "", status.Error(codes.Internal, "snapshot lookup returned no full id")
		}
		resolvedID, err = normalizeSnapshotID(resolvedID)
		if err != nil {
			return "", status.Error(codes.Internal, "snapshot lookup returned an invalid id")
		}
		return resolvedID, nil
	}
	return "", status.Errorf(codes.NotFound, "snapshot %s not found for tenant %s", snapshotID, tenantID)
}

func hasExclusiveTenantTag(tags []string, tenantID string) bool {
	want := "tenant=" + tenantID
	found := false
	for _, tag := range tags {
		if !strings.HasPrefix(tag, "tenant=") {
			continue
		}
		if found || tag != want {
			return false
		}
		found = true
	}
	return found
}

func normalizeTenantID(id string) (string, error) {
	if len(id) > maxTenantIDBytes {
		return "", fmt.Errorf("tenant_id too long: max %d bytes", maxTenantIDBytes)
	}
	if strings.IndexFunc(id, unicode.IsControl) >= 0 {
		return "", errors.New("tenant_id contains a control character")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return "", errors.New("tenant_id required")
	}
	return id, nil
}

func normalizeSnapshotID(id string) (string, error) {
	if len(id) > maxSnapshotIDBytes {
		return "", fmt.Errorf("snapshot_id too long: max %d bytes", maxSnapshotIDBytes)
	}
	if strings.IndexFunc(id, unicode.IsControl) >= 0 {
		return "", errors.New("snapshot_id contains a control character")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return "", errors.New("snapshot_id required")
	}
	if id == "." || id == ".." || strings.ContainsAny(id, `/\`) {
		return "", errors.New("snapshot_id must be a single path segment")
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return "", errors.New("snapshot_id contains unsupported characters")
	}
	return id, nil
}

// normalizeBrowsePath returns the restic path the agent will pass to
// `restic ls`. Empty string and "/" both mean snapshot root.
func normalizeBrowsePath(p string) (string, error) {
	if p == "" || p == "/" {
		return "", nil
	}
	if len(p) > maxRestorePathBytes {
		return "", fmt.Errorf("path too long: max %d bytes", maxRestorePathBytes)
	}
	if strings.ContainsRune(p, '\x00') {
		return "", errors.New("NUL byte rejected")
	}
	if strings.Contains(p, `\`) {
		return "", errors.New("backslash rejected in snapshot path")
	}
	if strings.ContainsAny(p, `*?[]`) {
		return "", errors.New("pattern metacharacter rejected in snapshot path")
	}
	if !strings.HasPrefix(p, "/") {
		return "", errors.New("absolute path required")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", errors.New("path traversal segment `..` rejected")
		}
	}
	clean := path.Clean(p)
	if clean == "/" {
		return "", nil
	}
	return clean, nil
}

func normalizeRestorePath(p string) (string, error) {
	clean, err := normalizeBrowsePath(p)
	if err != nil {
		return "", err
	}
	if clean == "" {
		return "", errors.New("restore path must not be empty or root")
	}
	return clean, nil
}

func validateRestoreKind(kind agentv1.RestoreKind) error {
	switch kind {
	case agentv1.RestoreKind_RESTORE_KIND_MAILDIR_FOLDER,
		agentv1.RestoreKind_RESTORE_KIND_VCARD,
		agentv1.RestoreKind_RESTORE_KIND_CALENDAR,
		agentv1.RestoreKind_RESTORE_KIND_DATABASE,
		agentv1.RestoreKind_RESTORE_KIND_SITE_FILES:
		return nil
	case agentv1.RestoreKind_RESTORE_KIND_UNSPECIFIED:
		return status.Error(codes.InvalidArgument, "restore_kind required")
	default:
		return status.Error(codes.InvalidArgument, "unsupported restore_kind")
	}
}

func validateRestoreMode(mode agentv1.RestoreMode) error {
	switch mode {
	case agentv1.RestoreMode_RESTORE_MODE_STAGING, agentv1.RestoreMode_RESTORE_MODE_OVERWRITE:
		return nil
	case agentv1.RestoreMode_RESTORE_MODE_UNSPECIFIED:
		return status.Error(codes.InvalidArgument, "restore mode required")
	default:
		return status.Error(codes.InvalidArgument, "unsupported restore mode")
	}
}

func restoreJobErrorMessage(err error) string {
	if st, ok := status.FromError(err); ok {
		return st.Message()
	}
	return err.Error()
}
