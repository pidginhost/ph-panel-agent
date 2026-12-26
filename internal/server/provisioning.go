package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/backup/restore"
	"github.com/pidginhost/ph-panel-agent/internal/backupcfg"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/fleetcfg"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	dbprov "github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// opLockEntry is a ref-counted per-operation_id mutex. It serialises
// all concurrent ApplyChange callers that share an operation_id so the
// cache check inside the critical section is authoritative for every
// caller. Ref counting bounds the map to currently-in-flight ops.
type opLockEntry struct {
	mu       sync.Mutex
	refCount int
}

// deterministicProto marshals messages with sorted map keys so the
// resulting bytes are stable across calls. Idempotency hashing relies
// on that stability: two retries of the same logical request must
// produce the same hash even if Go's map iteration order differs.
var deterministicProto = proto.MarshalOptions{Deterministic: true}

// provisionWorkTimeout bounds the detached provisioning Sync in
// executeApplyChange: the longest the agent keeps applying a single
// ApplyChange after the inbound RPC ctx is gone. Generous enough for a cold
// ACME issuance (DNS-01 propagation + Let's Encrypt round-trips). It is only a
// backstop for steps that honour ctx cancellation — a step that ignores ctx
// (e.g. lego's Obtain) is bounded by its own internal HTTP timeouts, not this
// ceiling, so this is not a hard cap on every possible step. Shutdown is the
// other bound: see detachedSyncContext / withBaseContext.
const provisionWorkTimeout = 5 * time.Minute

// detachedSyncContext decouples the provisioning Sync's lifetime from the
// inbound RPC while preserving the request's context values. Cancellation and
// deadline come from the embedded context (a child of the agent's lifetime ctx
// bounded by provisionWorkTimeout); Value lookups fall through to values (the
// RPC ctx) so trace spans and peer info survive. This is the mechanism behind
// the asymmetry documented in executeApplyChange: a panel cancel (its per-call
// ApplyChange deadline is far shorter than a cold ACME issuance) does NOT abort
// provisioning, while an agent shutdown does.
type detachedSyncContext struct {
	context.Context                 // lifetime: agent base ctx + provisionWorkTimeout
	values          context.Context // request scope, consulted by Value() only
}

func (c detachedSyncContext) Value(key any) any { return c.values.Value(key) }

// RuntimeReloader is the slice of the runtime Provisioner this
// service needs to materialise an admin-pushed runtime registry on
// disk and signal the orchestrator to re-scan. Modeled as an
// interface so the package can stay free of an internal/provisioner/
// runtime import (avoids a cycle) and tests can plug a stub.
type RuntimeReloader interface {
	// OperatorDefsDir is the on-disk directory the SetRuntimes
	// handler writes panel-managed YAMLs into. Typically
	// /etc/phpanel/runtimes/operator. Returning empty disables the
	// SetRuntimes RPC at runtime.
	OperatorDefsDir() string
	// LoadAll re-scans the layered runtime YAML directories
	// (builtin → SSH overrides → operator) and returns the merged
	// definition map. Used by the handler to refresh the in-memory
	// registry after writing the operator layer.
	LoadAll() (map[string]*runtime.Definition, error)
	// SetDefinitions swaps the active registry. Existing
	// supervisors keep running; the next Provision pass picks up
	// changed binaries.
	SetDefinitions(map[string]*runtime.Definition)
}

type backupRunner interface {
	InitRepo(ctx context.Context) (bool, error)
	Backup(ctx context.Context, t backup.TenantSpec) (*backup.Result, string, error)
	Restore(ctx context.Context, t backup.TenantSpec, snapshotID string) (string, error)
	Forget(ctx context.Context, snapshotID string) (bool, error)
}

type provisioningService struct {
	agentv1.UnimplementedProvisioningServiceServer
	orch         *orchestrator.Orchestrator
	store        *state.Store
	idempotency  *state.Idempotency // optional; nil disables dedup
	fleet        *fleetcfg.Store    // optional; nil disables SetFleetConfig
	runtimes     RuntimeReloader    // optional; nil disables SetRuntimes
	backups      *backupcfg.Store   // optional; nil disables SetBackupConfig
	backupRunner backupRunner       // optional; nil disables Init/Backup/Restore/Forget RPCs
	appStore     *apps.Store        // optional; nil disables SetApps

	// restoreClient + restoreJobs + restorePool drive the
	// granular ListBackupSnapshots / BrowseBackupSnapshot /
	// RestoreBackupPaths / StreamBackupArchive RPCs. All three nil
	// disables the group; existing test paths leave them nil.
	restoreClient restoreClient
	restoreJobs   *restore.JobStore
	restorePool   *restore.Pool
	// restoreStageRoot is the root-only directory restic restores into
	// before the tenant's file worker places the result in the home;
	// restoreAccount resolves the account that worker runs as, and
	// placeRestored hands it the tree.
	restoreStageRoot string
	restoreAccount   func(username string) (*tenantcmd.Credential, error)
	placeRestored    func(ctx context.Context, tenant *files.TenantInfo, dest, tree string) error

	opLocksMu sync.Mutex
	opLocks   map[string]*opLockEntry

	// baseCtx is the agent's lifetime context (canceled on shutdown). The
	// detached provisioning Sync in executeApplyChange derives its deadline
	// from it so a SIGTERM cancels in-flight work instead of letting
	// GracefulStop block on it. nil is treated as context.Background() — the
	// legacy/test path where no shutdown ctx is wired.
	baseCtx context.Context
}

// newProvisioningService builds the service. A nil idempotency disables
// deduplication — ApplyChange then reverts to its pre-Phase 2 behaviour
// of executing every call directly. This nil-safety is what lets the
// existing test suite and the NewInsecureWithProvisioning path continue
// to work without every caller having to construct a cache.
func newProvisioningService(orch *orchestrator.Orchestrator, store *state.Store, idempotency *state.Idempotency) *provisioningService {
	return &provisioningService{
		orch:        orch,
		store:       store,
		idempotency: idempotency,
		opLocks:     make(map[string]*opLockEntry),
	}
}

// withFleetStore attaches the fleetcfg.Store so SetFleetConfig RPCs
// can persist panel-pushed settings. Without it, SetFleetConfig
// returns FailedPrecondition rather than silently no-oping — that
// surfaces misconfiguration loudly during integration testing.
func (s *provisioningService) withFleetStore(fs *fleetcfg.Store) *provisioningService {
	s.fleet = fs
	return s
}

// withBaseContext wires the agent lifetime context so the detached
// provisioning Sync in executeApplyChange is canceled on shutdown. Without it
// the service falls back to context.Background() and the detached Sync is
// bounded only by provisionWorkTimeout.
func (s *provisioningService) withBaseContext(ctx context.Context) *provisioningService {
	s.baseCtx = ctx
	return s
}

// withRuntimes attaches a RuntimeReloader so the SetRuntimes RPC has
// somewhere to write the panel-managed runtime YAMLs and a way to
// signal the runtime registry to re-scan after the disk write.
func (s *provisioningService) withRuntimes(r RuntimeReloader) *provisioningService {
	s.runtimes = r
	return s
}

// withBackupStore attaches the backupcfg.Store so SetBackupConfig
// RPCs can persist panel-pushed backup credentials. Without it,
// SetBackupConfig returns FailedPrecondition rather than silently
// no-oping — that surfaces misconfiguration loudly.
func (s *provisioningService) withBackupStore(bs *backupcfg.Store) *provisioningService {
	s.backups = bs
	return s
}

// withAppStore attaches the apps.Store so SetApps RPCs can
// persist the panel-pushed app catalog to disk. Without it,
// SetApps returns FailedPrecondition rather than silently
// no-oping — that surfaces misconfiguration loudly.
func (s *provisioningService) withAppStore(st *apps.Store) *provisioningService {
	s.appStore = st
	return s
}

// withBackupRunner attaches the restic-backed runner that
// services InitRepo / BackupTenant / RestoreTenant /
// ForgetBackup. Wired separately from the config store so test
// builds that only need SetBackupConfig persistence don't have
// to stand up restic.
func (s *provisioningService) withBackupRunner(br backupRunner) *provisioningService {
	s.backupRunner = br
	return s
}

// InitRepo runs `restic init` against the panel-configured S3
// repo. Idempotent: pre-existing repos return success with
// already_initialised=true.
func (s *provisioningService) InitRepo(ctx context.Context, _ *agentv1.InitRepoRequest) (*agentv1.InitRepoResult, error) {
	if s.backupRunner == nil {
		return nil, status.Error(codes.FailedPrecondition, "backup runner not configured")
	}
	already, err := s.backupRunner.InitRepo(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "init repo: %v", err)
	}
	msg := "initialised"
	if already {
		msg = "already initialised"
	}
	return &agentv1.InitRepoResult{Success: true, AlreadyInitialised: already, Message: msg}, nil
}

// BackupTenant runs the per-tenant snapshot pipeline. Reads the
// tenant's home dir + database list from DesiredState because
// the panel's BackupTenantRequest only carries identifiers — the
// agent already has the full tenant view in bbolt.
func (s *provisioningService) BackupTenant(ctx context.Context, req *agentv1.BackupTenantRequest) (*agentv1.BackupTenantResult, error) {
	if s.backupRunner == nil {
		return nil, status.Error(codes.FailedPrecondition, "backup runner not configured")
	}
	if req == nil || req.TenantId == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id required")
	}
	// Queue behind any in-flight change for this tenant. The backup runs
	// on the caller's context, so a caller that gives up leaves the queue.
	unlock, err := s.store.TenantLocks().Lock(ctx, req.TenantId)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()
	spec, err := s.tenantSpecFromState(req.TenantId, req.Username, req.RetentionClass, req.CatalogId)
	if err != nil {
		return nil, backupSpecError(err)
	}
	res, failedStep, err := s.backupRunner.Backup(ctx, spec)
	if err != nil {
		// Per-step failures (dump / restic_backup / manifest) come
		// back as success=false in the result, not a gRPC error,
		// so the panel can mark the catalog row failed without an
		// RPC retry storm. Returning a nil gRPC error here is
		// intentional.
		return &agentv1.BackupTenantResult{ //nolint:nilerr // business failure encoded in result
			Success:    false,
			CatalogId:  req.CatalogId,
			FailedStep: failedStep,
			Message:    err.Error(),
		}, nil
	}
	return &agentv1.BackupTenantResult{
		Success:    true,
		SnapshotId: res.SnapshotID,
		Bytes:      res.Bytes,
		Sha256:     res.SHA256,
		CatalogId:  req.CatalogId,
		Message:    "ok",
	}, nil
}

// RestoreTenant rolls a tenant back to a named snapshot. The
// caller is expected to have flipped status=suspended before
// invoking; the agent does not enforce that today (panel has
// to push DesiredState first).
func (s *provisioningService) RestoreTenant(ctx context.Context, req *agentv1.RestoreTenantRequest) (*agentv1.RestoreTenantResult, error) {
	if s.backupRunner == nil {
		return nil, status.Error(codes.FailedPrecondition, "backup runner not configured")
	}
	if req == nil || req.TenantId == "" || req.SnapshotId == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id and snapshot_id required")
	}
	if err := backupcfg.ValidateFullSnapshotID(req.SnapshotId); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// Hold the tenant for the whole restore so no change (a resume, say)
	// lands between the suspended check and restic. Waiting honours the
	// caller's context, which the restore itself also runs on.
	unlock, err := s.store.TenantLocks().Lock(ctx, req.TenantId)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()
	if err := s.requireSuspendedTenant(req.TenantId); err != nil {
		return nil, err
	}
	spec, err := s.tenantSpecFromState(req.TenantId, req.Username, "", "")
	if err != nil {
		return nil, backupSpecError(err)
	}
	// The repository holds every tenant's snapshots; restore only one
	// tagged for this tenant, as the granular restore RPCs do.
	if s.restoreClient == nil {
		return nil, status.Error(codes.FailedPrecondition, "snapshot lookup not configured")
	}
	snapshotID, err := s.resolveSnapshotForTenant(ctx, req.TenantId, req.SnapshotId)
	if err != nil {
		return nil, err
	}
	failedStep, err := s.backupRunner.Restore(ctx, spec, snapshotID)
	if err != nil {
		// Same rationale as BackupTenant: surface the failed step
		// as a structured result so the panel UI shows the cause.
		return &agentv1.RestoreTenantResult{ //nolint:nilerr // business failure encoded in result
			Success:    false,
			FailedStep: failedStep,
			Message:    err.Error(),
		}, nil
	}
	return &agentv1.RestoreTenantResult{Success: true, Message: "ok"}, nil
}

func (s *provisioningService) requireSuspendedTenant(tenantID string) error {
	if s.store == nil {
		return status.Error(codes.FailedPrecondition, "agent state store unavailable")
	}
	ds, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return status.Errorf(codes.Internal, "load desired state: %v", err)
	}
	if ds == nil {
		return status.Errorf(codes.NotFound, "tenant %s not in desired state", tenantID)
	}
	for _, t := range ds.Tenants {
		if t.Id != tenantID {
			continue
		}
		if t.Status != "suspended" {
			return status.Errorf(codes.FailedPrecondition,
				"tenant %s must be suspended before restore; current status is %q", tenantID, t.Status)
		}
		// A restore also reloads the databases the account lists.
		if err := s.orch.CheckTenant(t); err != nil {
			return status.Error(codes.FailedPrecondition, err.Error())
		}
		return nil
	}
	return status.Errorf(codes.NotFound, "tenant %s not in desired state", tenantID)
}

// ForgetBackup drops a snapshot from the repo and prunes
// reclaimed space. Idempotent.
func (s *provisioningService) ForgetBackup(ctx context.Context, req *agentv1.ForgetBackupRequest) (*agentv1.ForgetBackupResult, error) {
	if s.backupRunner == nil {
		return nil, status.Error(codes.FailedPrecondition, "backup runner not configured")
	}
	if req == nil || req.SnapshotId == "" {
		return nil, status.Error(codes.InvalidArgument, "snapshot_id required")
	}
	if err := backupcfg.ValidateFullSnapshotID(req.SnapshotId); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	already, err := s.backupRunner.Forget(ctx, req.SnapshotId)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "forget: %v", err)
	}
	msg := "forgotten"
	if already {
		msg = "already forgotten"
	}
	return &agentv1.ForgetBackupResult{Success: true, AlreadyForgotten: already, Message: msg}, nil
}

// errBackupAccountMismatch marks a backup or restore request whose username
// is not the tenant's own account.
var errBackupAccountMismatch = errors.New("backup account mismatch")

// backupSpecError maps a tenantSpecFromState failure onto the wire: a request
// naming another tenant's account is the caller's error, anything else means
// the tenant is not known here.
func backupSpecError(err error) error {
	if errors.Is(err, errBackupAccountMismatch) {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	return status.Errorf(codes.NotFound, "%v", err)
}

// tenantSpecFromState looks the tenant up in the agent's
// DesiredState bbolt cache and packages it into a backup.TenantSpec
// the runner consumes, with each database's cached login. An error
// here surfaces as NOT_FOUND on the wire so the panel can
// distinguish "tenant missing" from infra failures, or as
// INVALID_ARGUMENT when the request names another account.
func (s *provisioningService) tenantSpecFromState(tenantID, username, retentionClass, catalogID string) (backup.TenantSpec, error) {
	if s.store == nil {
		return backup.TenantSpec{}, errors.New("agent state store unavailable")
	}
	ds, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return backup.TenantSpec{}, fmt.Errorf("load desired state: %w", err)
	}
	if ds == nil {
		return backup.TenantSpec{}, fmt.Errorf("tenant %s not in desired state", tenantID)
	}
	for _, t := range ds.Tenants {
		if t.Id != tenantID {
			continue
		}
		// The username picks the system account the tenant's database
		// clients run as and the home a restore replaces. It comes only
		// from desired state: a request may repeat it but never supply
		// one the agent has not stored and validated for this tenant.
		uname := t.Username
		if err := platform.ValidateUsername(uname); err != nil {
			return backup.TenantSpec{}, fmt.Errorf("%w: tenant %s has no usable account: %w", errBackupAccountMismatch, tenantID, err)
		}
		if username != "" && username != uname {
			return backup.TenantSpec{}, fmt.Errorf("%w: tenant %s is not account %q", errBackupAccountMismatch, tenantID, username)
		}
		dbs := make([]backup.DatabaseRef, 0, len(t.Databases))
		for _, d := range t.Databases {
			dbs = append(dbs, backup.DatabaseRef{Name: d.Name, Engine: d.Engine, Username: d.Username, Password: d.Password})
		}
		return backup.TenantSpec{
			ID:             t.Id,
			Username:       uname,
			HomeDir:        homeDirFor(uname),
			Databases:      dbs,
			RetentionClass: retentionClass,
			CatalogID:      catalogID,
		}, nil
	}
	return backup.TenantSpec{}, fmt.Errorf("tenant %s not in desired state", tenantID)
}

// homeDirFor returns the canonical home dir path for a posix
// username. Matches the panel's home_dir convention; the runner
// only needs the absolute path so it can hand it to restic.
func homeDirFor(username string) string {
	if username == "" {
		return ""
	}
	return "/home/" + username
}

// SetBackupConfig persists the panel-pushed backup credentials and
// repo location. The backupcfg.Store seals the blob with the agent
// KEK before bbolt write, so credentials at rest survive a host-
// level disk read without the agent process running.
//
// Phase 1: persistence + cache only. The backup runner that consumes
// the cache (BackupTenant / RestoreTenant / ForgetBackup) lands in
// Phase 2.
func (s *provisioningService) SetBackupConfig(_ context.Context, req *agentv1.SetBackupConfigRequest) (*agentv1.SetBackupConfigResult, error) {
	if s.backups == nil {
		return nil, status.Error(codes.FailedPrecondition, "backup store not configured")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	next := backupcfg.Settings{
		Enabled:        req.Enabled,
		S3Endpoint:     req.S3Endpoint,
		S3Bucket:       req.S3Bucket,
		S3Region:       req.S3Region,
		S3AccessKey:    req.S3AccessKey,
		S3SecretKey:    req.S3SecretKey,
		RepoURL:        req.RepoUrl,
		RepoPassphrase: req.RepoPassphrase,
	}
	carryBackupConfigFields(&next, s.backups.Get())
	if next.Enabled && (next.RepoURL == "" || next.RepoPassphrase == "") {
		return nil, status.Error(codes.InvalidArgument, "enabled config requires repo_url and repo_passphrase")
	}
	if err := s.backups.Set(next); err != nil {
		return nil, status.Errorf(codes.Internal, "persist backup settings: %v", err)
	}
	slog.Info("backup config updated",
		"enabled", next.Enabled,
		"s3_endpoint", next.S3Endpoint,
		"s3_bucket", next.S3Bucket,
		"repo_url_set", next.RepoURL != "",
		"credentials_set", next.S3AccessKey != "" && next.S3SecretKey != "")
	return &agentv1.SetBackupConfigResult{Success: true, Message: "ok"}, nil
}

func carryBackupConfigFields(next *backupcfg.Settings, prev backupcfg.Settings) {
	if next.S3Endpoint == "" {
		next.S3Endpoint = prev.S3Endpoint
	}
	if next.S3Bucket == "" {
		next.S3Bucket = prev.S3Bucket
	}
	if next.S3Region == "" {
		next.S3Region = prev.S3Region
	}
	if next.S3AccessKey == "" {
		next.S3AccessKey = prev.S3AccessKey
	}
	if next.S3SecretKey == "" {
		next.S3SecretKey = prev.S3SecretKey
	}
	if next.RepoURL == "" {
		next.RepoURL = prev.RepoURL
	}
	if next.RepoPassphrase == "" {
		next.RepoPassphrase = prev.RepoPassphrase
	}
}

// SetFleetConfig persists the panel-pushed fleet settings and
// returns success. The fleetcfg.Store handles the bbolt write under
// its own mutex so concurrent pushes are race-free.
func (s *provisioningService) SetFleetConfig(_ context.Context, req *agentv1.FleetConfigRequest) (*agentv1.FleetConfigResult, error) {
	if s.fleet == nil {
		return nil, status.Error(codes.FailedPrecondition, "fleet store not configured")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	next := fleetcfg.Settings{
		ACMEEmail:          req.AcmeEmail,
		AgentTargetVersion: req.AgentTargetVersion,
		AgentUpdateChannel: req.AgentUpdateChannel,
	}
	if err := s.fleet.Set(next); err != nil {
		return nil, status.Errorf(codes.Internal, "persist fleet settings: %v", err)
	}
	slog.Info("fleet config updated",
		"acme_email_set", req.AcmeEmail != "",
		"agent_target_version", req.AgentTargetVersion,
		"agent_update_channel", req.AgentUpdateChannel)
	return &agentv1.FleetConfigResult{Success: true, Message: "ok"}, nil
}

// runtimeNameRE is a runtime name the SetRuntimes RPC accepts: a single
// file-name segment that starts with a letter or digit, so it can name
// neither another directory nor a hidden file.
var runtimeNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// SetRuntimes reconciles the panel-managed runtime layer at
// /etc/phpanel/runtimes/operator/. The request is the authoritative
// list — defs in the request get written, files for runtimes no
// longer in the request get removed. After the disk reconcile the
// handler re-loads the layered registry and signals the runtime
// provisioner to swap definitions; existing supervisors keep
// running their resolved binary until the next Provision pass.
//
// Idempotent: repeat calls with the same payload are no-ops.
// Returns lists of files written / removed so the panel can
// surface "applied X, removed Y" in the audit log.
func (s *provisioningService) SetRuntimes(_ context.Context, req *agentv1.SetRuntimesRequest) (*agentv1.SetRuntimesResult, error) {
	if s.runtimes == nil {
		return nil, status.Error(codes.FailedPrecondition, "runtime reloader not configured")
	}
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "nil request")
	}
	dir := strings.TrimSpace(s.runtimes.OperatorDefsDir())
	if dir == "" {
		return nil, status.Error(codes.FailedPrecondition, "operator defs dir not configured")
	}
	// Each runtime name becomes <dir>/<name>.yaml, written as root, so
	// every name must be one plain file-name segment before anything is
	// written. Reject incomplete entries too: silently dropping one from
	// this authoritative list would remove its existing definition.
	for i, rd := range req.Runtimes {
		if !runtimeNameRE.MatchString(rd.GetName()) {
			return nil, status.Errorf(codes.InvalidArgument, "runtime entry %d name %q must match %s", i, rd.GetName(), runtimeNameRE.String())
		}
		if rd.GetVersion() == "" {
			return nil, status.Errorf(codes.InvalidArgument, "runtime entry %d (%q) requires a version", i, rd.GetName())
		}
		// The agent binds every pool socket and passes it to the runtime, so
		// a definition that binds the socket path itself could never start.
		if err := runtime.CheckListenContract(&runtime.VersionDef{
			ID:         rd.GetVersion(),
			Binary:     rd.GetBinary(),
			Args:       rd.GetArgs(),
			SocketType: rd.GetSocketType(),
			Env:        rd.GetEnv(),
		}); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "runtime entry %d (%q): %v", i, rd.GetName(), err)
		}
	}

	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- runtime defs are world-readable plain YAML
		return nil, status.Errorf(codes.Internal, "mkdir %s: %v", dir, err)
	}

	// Group request defs by name. Multiple versions of the same
	// runtime collapse into one YAML file (same shape as the on-disk
	// override layer): top-level `name` plus a `versions` list. The
	// agent's existing LoadDefinition reader expects that layout.
	type bucket struct {
		name     string
		versions []runtime.VersionDef
	}
	byName := map[string]*bucket{}
	for _, rd := range req.Runtimes {
		v := runtime.VersionDef{
			ID:             rd.GetVersion(),
			Binary:         rd.GetBinary(),
			Args:           append([]string(nil), rd.GetArgs()...),
			SocketType:     rd.GetSocketType(),
			SocketPath:     rd.GetSocketPath(),
			ConfigTemplate: rd.GetConfigTemplate(),
			NsjailProfile:  rd.GetNsjailProfile(),
		}
		if rd.GetHealthCheck() != nil {
			v.HealthCheck = runtime.HealthCheckDef{
				Type:    rd.GetHealthCheck().GetType(),
				Timeout: rd.GetHealthCheck().GetTimeout(),
				Path:    rd.GetHealthCheck().GetPath(),
			}
		}
		if pkgs := rd.GetPackages(); len(pkgs) > 0 {
			v.Packages = make(map[string][]string, len(pkgs))
			for distro, list := range pkgs {
				if list == nil {
					continue
				}
				v.Packages[distro] = append([]string(nil), list.GetPackages()...)
			}
		}
		if env := rd.GetEnv(); len(env) > 0 {
			v.Env = make(map[string]string, len(env))
			for k, val := range env {
				v.Env[k] = val
			}
		}
		b, ok := byName[rd.GetName()]
		if !ok {
			b = &bucket{name: rd.GetName()}
			byName[rd.GetName()] = b
		}
		b.versions = append(b.versions, v)
	}

	// Reconcile the operator dir: write each bucket as a YAML, then
	// delete any *.yaml in dir whose stem isn't in byName. The
	// builtin embedded layer + on-disk SSH overrides at the parent
	// /etc/phpanel/runtimes/ are left untouched.
	written := []string{}
	for name, b := range byName {
		def := runtime.Definition{Name: name, Versions: b.versions}
		body, err := yaml.Marshal(&def)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "marshal %s: %v", name, err)
		}
		path := filepath.Join(dir, name+".yaml")
		if err := writeIfChanged(path, body); err != nil {
			return nil, status.Errorf(codes.Internal, "write %s: %v", path, err)
		}
		written = append(written, path)
	}

	removed := []string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "read %s: %v", dir, err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		stem := strings.TrimSuffix(e.Name(), ".yaml")
		if _, keep := byName[stem]; keep {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, status.Errorf(codes.Internal, "remove %s: %v", path, err)
		}
		removed = append(removed, path)
	}

	defs, err := s.runtimes.LoadAll()
	if err != nil {
		// Disk write succeeded but reload failed — the new YAMLs
		// will be picked up on next agent restart anyway, so report
		// success with a warning rather than rolling back the
		// disk reconcile.
		slog.Warn("runtime registry reload failed; new defs will apply on next agent restart",
			"error", err)
	} else {
		s.runtimes.SetDefinitions(defs)
	}

	sort.Strings(written)
	sort.Strings(removed)
	slog.Info("runtimes updated",
		"written", written, "removed", removed, "registry_size", len(defs))
	return &agentv1.SetRuntimesResult{
		Success: true,
		Written: written,
		Removed: removed,
		Message: fmt.Sprintf("applied %d, removed %d", len(written), len(removed)),
	}, nil
}

// SetApps persists the full app catalog pushed by the panel to the on-disk
// app store. The call is all-or-nothing: if any manifest fails to parse or
// validate, no changes are written and the result carries success=false with
// a message identifying which manifest failed and why. On success, the store
// is reconciled so exactly the given set is present (stale entries removed).
func (s *provisioningService) SetApps(_ context.Context, req *agentv1.SetAppsRequest) (*agentv1.SetAppsResult, error) {
	if s.appStore == nil {
		return nil, status.Error(codes.FailedPrecondition, "app store not configured")
	}

	// Parse and validate every manifest first. Collect all failures so the
	// caller gets a complete picture rather than having to retry one-by-one.
	parsed := make([]apps.Manifest, 0, len(req.GetApps()))
	var failures []string
	for i, m := range req.GetApps() {
		slug := m.GetSlug()
		if slug == "" {
			slug = fmt.Sprintf("entry[%d]", i)
		}
		manifest, err := apps.ParseManifest([]byte(m.GetManifestJson()))
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", slug, err))
			continue
		}
		if err := manifest.Validate(); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", slug, err))
			continue
		}
		parsed = append(parsed, manifest)
	}

	if len(failures) > 0 {
		msg := fmt.Sprintf("manifest validation failed: %s", strings.Join(failures, "; "))
		slog.Info("SetApps rejected", "failures", len(failures), "message", msg)
		return &agentv1.SetAppsResult{Success: false, Message: msg}, nil
	}

	if err := s.appStore.Save(parsed); err != nil {
		return nil, status.Errorf(codes.Internal, "persist app catalog: %v", err)
	}

	slugs := make([]string, 0, len(parsed))
	for _, m := range parsed {
		slugs = append(slugs, m.Slug)
	}
	sort.Strings(slugs)
	slog.Info("app catalog updated", "count", len(slugs), "slugs", slugs)
	return &agentv1.SetAppsResult{Success: true, Written: slugs}, nil
}

// writeIfChanged writes data to path only when the existing content
// differs. Avoids spurious file timestamps that would invalidate
// rsync-style change detection in operator tooling.
func writeIfChanged(path string, data []byte) error {
	existing, err := os.ReadFile(path) // #nosec G304 -- agent-confined operator dir
	if err == nil && bytes.Equal(existing, data) {
		return nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil { // #nosec G306 -- runtime defs are world-readable YAML
		return err
	}
	return os.Rename(tmp, path)
}

// acquireOpLock returns a mutex for op_id and increments its ref count.
// The caller MUST balance this with releaseOpLock (usually via defer).
// Serialises concurrent ApplyChange callers that share an op_id so the
// cache check inside the critical section is authoritative.
func (s *provisioningService) acquireOpLock(opID string) *sync.Mutex {
	s.opLocksMu.Lock()
	defer s.opLocksMu.Unlock()
	e, ok := s.opLocks[opID]
	if !ok {
		e = &opLockEntry{}
		s.opLocks[opID] = e
	}
	e.refCount++
	return &e.mu
}

// releaseOpLock decrements op_id's ref count and deletes the entry
// when it reaches zero. Keeps the opLocks map bounded to the number
// of currently in-flight ApplyChange operations regardless of how
// many distinct op_ids the agent has ever seen.
func (s *provisioningService) releaseOpLock(opID string) {
	s.opLocksMu.Lock()
	defer s.opLocksMu.Unlock()
	e, ok := s.opLocks[opID]
	if !ok {
		return // defensive; mismatched release should never happen
	}
	e.refCount--
	if e.refCount == 0 {
		delete(s.opLocks, opID)
	}
}

// SyncState applies a full desired state pushed by the panel. It locks
// every tenant it can touch, re-reads current state under those locks, and
// persists only those tenants, so it serialises with ApplyChange and the
// drift reconciler tenant by tenant and never writes back a stale copy of a
// tenant it did not hold.
func (s *provisioningService) SyncState(ctx context.Context, desired *agentv1.DesiredState) (*agentv1.SyncResult, error) {
	for _, t := range desired.GetTenants() {
		if err := validateTenantStatus(t.GetStatus()); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "tenant %s: %v", t.GetId(), err)
		}
		if err := validateStaticRevisions(t); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "tenant %s: %v", t.GetId(), err)
		}
	}
	if err := validateDedicatedAddresses(desired); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	// The lock set is every tenant stored now plus every tenant in desired.
	// A tenant created by ApplyChange after this read is outside the set:
	// the sync is ordered before that CREATE, leaves the tenant out of its
	// diff and keeps its stored entry.
	snapshot, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Error(codes.Internal, "load desired state failed")
	}
	tenantIDs := tenantIDsOf(snapshot, desired)

	// Unlike executeApplyChange, SyncState is not detached from the inbound
	// RPC ctx, and waiting for the tenant locks honours it too: a canceled
	// SyncState is retried by the panel and converges on the next pass.
	unlock, holders, err := orchestrator.LockChanges(ctx, s.store, tenantIDs, desired.GetTenants()...)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()

	// An unreadable state is refused rather than treated as a first sync:
	// database admission needs every tenant's recorded names.
	stored, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, status.Error(codes.Internal, "load desired state failed")
	}
	if removalConflict(stored, desired, "") {
		return nil, status.Error(codes.FailedPrecondition, "account removal underway")
	}
	orchestrator.KeepStaticRevisions(stored, desired)
	// A tenant this node cannot serve stays locked and stays as it is: it
	// takes no part in admission, the diff or the save below.
	desired, refused := s.orch.SplitRefused(stored, desired)
	tenantIDs = slices.DeleteFunc(tenantIDs, refused.Has)
	// Capture former owners before admission cancels reused removals.
	before, err := orchestrator.WithPending(s.store, stored, desired, tenantIDs...)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "pending changes: %v", err)
	}
	// Admission compares against every stored tenant, including one created
	// since the snapshot, but admits only the tenants this sync holds.
	if err := s.orch.AdmitDatabases(ctx, s.store, stored, desired, tenantIDs...); err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "database ownership: %v", err)
	}
	plan, err := orchestrator.AdmitAddresses(s.store, stored, desired, tenantIDs...)
	if errors.Is(err, orchestrator.ErrAddressConflict) {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "reserve dedicated addresses: %v", err)
	}
	current := keepTenants(stored, tenantIDs)
	if err := orchestrator.MarkRemovals(s.store, current, desired); err != nil {
		return nil, status.Errorf(codes.Internal, "record account removal: %v", err)
	}

	if err := orchestrator.RetireSiteRemovals(s.store, holders, desired, tenantIDs...); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}

	// Certificates are issued by the reconciler, not inside the panel's call.
	result, err := s.orch.SyncAdmitted(provisioner.DeferCertificateIssuance(ctx), keepTenants(before, tenantIDs), desired, plan)
	if err != nil {
		return result, err
	}
	result.Timestamp = timestamppb.Now()

	// Only persist if sync fully succeeded. If persist fails after a
	// successful sync, return Internal so the panel retries — without
	// that, an agent restart between the failed persist and the
	// next sync would phantom-delete every just-provisioned resource
	// (live state correct; desired state stale; reconciler diff says
	// "delete extras"). The same transaction releases the database
	// admissions the synced tenants no longer hold.
	if result.Success {
		if err := orchestrator.FinishSync(s.store, before, desired, tenantIDs); err != nil {
			slog.Error("persist desired state failed", "error", err)
			return nil, status.Errorf(codes.Internal, "persist desired state: %v", err)
		}
	} else {
		slog.Warn("sync had failures, not persisting desired state", "results", len(result.Results))
	}
	// Reported after the save: a refusal would repeat on every sync, and the
	// node must not forget the tenants it did serve because of it.
	refused.Report(result)

	return result, nil
}

// keepTenants returns ds restricted to the tenants in ids, in stored order.
func keepTenants(ds *agentv1.DesiredState, ids []string) *agentv1.DesiredState {
	if ds == nil {
		return nil
	}
	keep := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		keep[id] = struct{}{}
	}
	out := &agentv1.DesiredState{NodeId: ds.NodeId, Hostname: ds.Hostname}
	for _, t := range ds.Tenants {
		if t == nil {
			continue
		}
		if _, ok := keep[t.Id]; ok {
			out.Tenants = append(out.Tenants, t)
		}
	}
	return out
}

// ApplyChange is the single-resource mutation entry point. When the
// request carries an operation_id and the service has been wired with an
// idempotency cache, concurrent duplicate calls are coalesced and
// subsequent retries of a completed operation return the cached
// response without re-executing the change. A request that reuses an
// operation_id for a different payload is rejected with InvalidArgument
// — it would otherwise return a response that does not describe the
// current request, which is a worse failure than a clean error.
//
// When either operation_id is empty OR no idempotency cache is
// configured, the method falls back to its original pass-through
// behaviour: every call executes.
func (s *provisioningService) ApplyChange(ctx context.Context, req *agentv1.ChangeRequest) (*agentv1.ChangeResult, error) {
	// Refused as a call error, before the operation id caches an answer. A
	// delete applies no setting.
	if !tenantDelete(req) {
		if err := validateStaticRevisions(req.GetTenant()); err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "tenant %s: %v", req.GetTenantId(), err)
		}
	}
	if req.OperationId == "" || s.idempotency == nil {
		return s.executeApplyChange(ctx, req, nil)
	}
	return s.applyChangeIdempotent(ctx, req)
}

// applyChangeIdempotent wraps executeApplyChange with per-op_id
// serialisation and the cache lookup. Correctness rests on holding a
// per-op_id mutex across the cache check, the execute, and the cache
// write — any one of those without the others would allow two
// concurrent callers with the same op_id but different payloads to
// both silently succeed, defeating the InvalidArgument guarantee.
func (s *provisioningService) applyChangeIdempotent(ctx context.Context, req *agentv1.ChangeRequest) (*agentv1.ChangeResult, error) {
	hash, err := hashRequest(req)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "hash request: %v", err)
	}

	mu := s.acquireOpLock(req.OperationId)
	defer s.releaseOpLock(req.OperationId)
	mu.Lock()
	defer mu.Unlock()

	// Inside the critical section the cache is authoritative. Every
	// concurrent caller for this op_id passes through here one at a
	// time, so the first to arrive executes and caches; subsequent
	// arrivals either return the cached response (hash match) or
	// reject as InvalidArgument (hash mismatch).
	var failedChange *agentv1.ChangeResult
	cached, cerr := s.idempotency.Get(req.OperationId)
	switch {
	case cerr != nil:
		// A cache read failure must not block the actual operation —
		// log and proceed as if it was a miss.
		slog.Warn("idempotency cache read failed", "op_id", req.OperationId, "error", cerr)
	case cached == nil:
		// Miss — fall through to execute below.
	case len(cached) < sha256.Size:
		slog.Warn("idempotency cache entry malformed, ignoring", "op_id", req.OperationId)
	case !bytes.Equal(cached[:sha256.Size], hash[:]):
		return nil, status.Errorf(codes.InvalidArgument,
			"operation_id %q was previously used for a different request", req.OperationId)
	default:
		var prev agentv1.ChangeResult
		if uerr := proto.Unmarshal(cached[sha256.Size:], &prev); uerr == nil {
			// Keep the request hash binding, but let an unfinished operation
			// continue the same incomplete teardown on retry.
			if prev.Success {
				return &prev, nil
			}
			failedChange = &prev
			break
		}
		slog.Warn("idempotency cache entry unmarshal failed, re-executing",
			"op_id", req.OperationId)
	}

	result, err := s.executeApplyChange(ctx, req, failedChange)
	if err != nil {
		// Do not cache RPC-level errors (Internal/Unavailable); the
		// panel can safely retry them.
		return nil, err
	}

	if cerr := s.cacheResult(req.OperationId, hash, result); cerr != nil {
		slog.Warn("idempotency cache write failed", "op_id", req.OperationId, "error", cerr)
	}
	return result, nil
}

// cacheResult serialises result as [requestHash || proto(result)] and
// stores it under op_id. Any error is returned so the caller can log
// (the in-flight RPC still returns the live result).
func (s *provisioningService) cacheResult(opID string, hash [sha256.Size]byte, result *agentv1.ChangeResult) error {
	respBytes, err := deterministicProto.Marshal(result)
	if err != nil {
		return fmt.Errorf("marshal result: %w", err)
	}
	payload := make([]byte, sha256.Size+len(respBytes))
	copy(payload[:sha256.Size], hash[:])
	copy(payload[sha256.Size:], respBytes)
	return s.idempotency.Put(opID, payload)
}

// hashRequest returns a stable sha256 over the ChangeRequest with its
// operation_id cleared. Clearing op_id ensures the hash compares the
// *rest* of the request: two retries share an op_id but must still
// carry identical payloads.
func hashRequest(req *agentv1.ChangeRequest) ([sha256.Size]byte, error) {
	clone := proto.Clone(req).(*agentv1.ChangeRequest)
	clone.OperationId = ""
	data, err := deterministicProto.Marshal(clone)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("marshal request: %w", err)
	}
	return sha256.Sum256(data), nil
}

// executeApplyChange is the original, non-idempotent path. It mutates
// the locally persisted desired state, runs the orchestrator on the
// diff, and persists the result. Business failures surface in the
// ChangeResult's Success field; persist failures escape as
// gRPC Internal errors so the panel retries (and the idempotency
// cache does NOT record success — see applyChangeIdempotent for the
// caching rule). Without that escape, a save failure after a
// successful provision would phantom-delete the resource on the next
// agent restart: provision succeeded on disk, but desired state on
// disk is the pre-change generation, so the reconciler treats the
// live resource as extra and deprovisions it.
func (s *provisioningService) executeApplyChange(ctx context.Context, req *agentv1.ChangeRequest, failedChange *agentv1.ChangeResult) (*agentv1.ChangeResult, error) {
	base := s.baseCtx
	if base == nil {
		base = context.Background()
	}

	// Hold the tenant from the read of desired state until the result is
	// persisted. SyncState, the drift reconciler and the database entry
	// points take the same lock, so none of them provisions this tenant
	// from a snapshot another is about to change.
	//
	// The wait ends on agent shutdown but NOT when the inbound RPC is
	// canceled. That is deliberate for the resync burst: the panel emits
	// distinct Tenant/Domain/Email/Subdomain/Forwarder CREATEs (different
	// op_ids, same tenant) back-to-back, and each is real work that must
	// apply even if its own short per-call deadline lapses while it queues
	// behind a slow cold-ACME predecessor. Bailing on cancel would drop those
	// CREATEs and livelock the burst behind retries. The queue depth is
	// bounded by the panel's finite per-tenant burst, and each holder runs
	// detached (see below), so the wait converges rather than piling up.
	//
	// A site this change adds can still wait for removal from the account that
	// had it. That account is held too, so the removal cannot run meanwhile.
	tenantID := changedTenantID(req)
	var incoming *agentv1.Tenant
	if req.Type != agentv1.ChangeType_DELETE {
		incoming = changedResource(req)
	}
	unlock, holders, err := orchestrator.LockChanges(base, s.store, []string{tenantID}, incoming)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "agent shutting down: %v", err)
	}
	defer unlock()

	current, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return &agentv1.ChangeResult{Success: false, Message: fmt.Sprintf("load state: %v", err)}, nil
	}
	if current == nil {
		current = &agentv1.DesiredState{}
	}

	// A successful retry under another operation ID may already have
	// removed this account. Never replay the old request against a restore.
	if failedChange != nil && !tenantDelete(req) {
		pending, err := orchestrator.PendingOperation(s.store, tenantID, req.OperationId)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "read pending operation: %v", err)
		}
		if !pending {
			return failedChange, nil
		}
		if slices.ContainsFunc(current.Tenants, func(t *agentv1.Tenant) bool { return t.Id == tenantID && t.Status == orchestrator.Removing }) {
			return failedChange, nil
		}
	} else if failedChange != nil {
		for _, a := range current.Tenants {
			if a.GetId() == tenantID && a.GetStatus() != orchestrator.Removing {
				return failedChange, nil
			}
		}
	}
	// A repeated delete of a resource whose removal failed completes it.
	if req.Type == agentv1.ChangeType_DELETE && !tenantDelete(req) {
		if err := orchestrator.RestorePending(s.store, current, tenantID, changedResource(req)); err != nil {
			if errors.Is(err, dbprov.ErrOwnership) {
				return &agentv1.ChangeResult{Message: err.Error()}, nil
			}
			return nil, status.Error(codes.Internal, err.Error())
		}
	}
	// Clone current state as the "before" for diffing.
	oldState := proto.Clone(current).(*agentv1.DesiredState)

	// Tenant CREATE adds a new top-level entry to DesiredState rather
	// than mutating an existing tenant, so it skips the "find tenant"
	// step and takes a dedicated append path. Tenant DELETE is the
	// mirror operation — drop the tenant from DesiredState, the
	// orchestrator's diff promotes it to ToDelete and runs
	// Deprovision on every provisioner. Every other change type
	// targets a tenant that must already exist.
	if tc, ok := req.Change.(*agentv1.ChangeRequest_Tenant); ok && req.Type == agentv1.ChangeType_CREATE {
		if err := applyTenantCreate(current, req, tc.Tenant); err != nil {
			return &agentv1.ChangeResult{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
		}
	} else if _, ok := req.Change.(*agentv1.ChangeRequest_Tenant); ok && req.Type == agentv1.ChangeType_DELETE {
		if err := applyTenantDelete(current, req.TenantId); err != nil {
			return &agentv1.ChangeResult{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
		}
	} else if tc, ok := req.Change.(*agentv1.ChangeRequest_Tenant); ok && req.Type == agentv1.ChangeType_UPDATE {
		// Tenant UPDATE on a tenant the agent doesn't know about —
		// upsert it. The panel can fall out of sync with the agent
		// when an earlier CREATE failed (e.g. a missing provisioner
		// at first-boot dropped the row from DesiredState while the
		// panel still considers the account placed). Treating UPDATE
		// as create-or-update lets a self-healing reconcile recover
		// without operator intervention; the alternative is the
		// historic behaviour of returning "tenant not found" forever
		// and stranding the account on the agent.
		var existing *agentv1.Tenant
		for _, t := range current.Tenants {
			if t.Id == req.TenantId {
				existing = t
				break
			}
		}
		if existing == nil {
			if err := applyTenantCreate(current, req, tc.Tenant); err != nil {
				return &agentv1.ChangeResult{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
			}
		} else if err := applyChange(existing, req); err != nil {
			return &agentv1.ChangeResult{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
		}
	} else {
		var tenant *agentv1.Tenant
		for _, t := range current.Tenants {
			if t.Id == req.TenantId {
				tenant = t
				break
			}
		}
		if tenant == nil {
			return &agentv1.ChangeResult{Success: false, Message: fmt.Sprintf("tenant not found: %s", req.TenantId)}, nil
		}
		if err := applyChange(tenant, req); err != nil {
			return &agentv1.ChangeResult{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
		}
	}

	if err := validateDedicatedAddresses(current); err != nil {
		return &agentv1.ChangeResult{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
	}
	deleting := tenantDelete(req)
	if !deleting && removalConflict(oldState, current, tenantID) {
		return &agentv1.ChangeResult{Message: "account removal underway"}, nil
	}
	// Refused before admission and before Sync, whose failures are saved.
	refused, withheld := s.checkChange(oldState, current, req)
	if withheld != nil {
		slog.Warn("change refused", "error", withheld, "op_id", req.OperationId)
	}
	if refused {
		return &agentv1.ChangeResult{Success: false, Message: withheld.Error()}, nil
	}

	// Sync the diff on a context detached from the inbound RPC. The
	// panel's per-call ApplyChange deadline (~10s, DefaultRetryPolicy
	// .PerCallTimeout) is far shorter than a cold ACME issuance (DNS-01
	// propagation + Let's Encrypt round-trips routinely take 12s+). If the
	// client's cancel propagated into provisioning, the cert would be
	// issued but the nginx reload that activates `listen 443` would be
	// skipped, and the orchestrator's later provisioners (db, mail) would
	// run on a dead ctx. Provisioning is idempotent and the desired state
	// is already mutated above, so completing the apply despite a client
	// disconnect is correct. The work stays synchronous under the tenant
	// lock taken above, and SyncState and the drift reconciler take that
	// lock before they read or provision the tenant, so a detached apply
	// cannot interleave with their Provision, Deprovision or Suspend of the
	// same tenant.
	//
	// The detached context's lifetime is the agent's own: baseCtx (canceled
	// on shutdown) bounded by provisionWorkTimeout, with the RPC ctx kept
	// only for its values (trace span, peer). So a panel cancel does not
	// abort provisioning, but a SIGTERM does — GracefulStop is never forced
	// to wait out provisionWorkTimeout on in-flight work.
	lifetime, cancel := context.WithTimeout(base, provisionWorkTimeout)
	defer cancel()
	// CA work is deferred to the reconciler: a certificate the change needs
	// must neither hold this tenant's apply nor fail it for a CA refusal.
	syncCtx := detachedSyncContext{Context: lifetime, values: provisioner.DeferCertificateIssuance(ctx)}
	before, err := orchestrator.WithPending(s.store, oldState, current, tenantID)
	if errors.Is(err, dbprov.ErrOwnership) {
		return &agentv1.ChangeResult{Message: err.Error()}, nil
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	// Admission shares the detached work lifetime: a queued RPC may already
	// have expired, but its authorized mutation must still converge.
	if err := s.orch.AdmitDatabases(syncCtx, s.store, oldState, current, tenantID); err != nil {
		return &agentv1.ChangeResult{Success: false, Message: fmt.Sprintf("database ownership: %v", err)}, nil
	}
	plan, err := orchestrator.AdmitAddresses(s.store, oldState, current, tenantID)
	if errors.Is(err, orchestrator.ErrAddressConflict) {
		return &agentv1.ChangeResult{Message: err.Error()}, nil
	}
	if err != nil {
		return nil, status.Errorf(codes.Internal, "reserve dedicated addresses: %v", err)
	}
	if err := s.orch.RestoreSharedSites(syncCtx, s.store, oldState, plan); err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	if deleting {
		if err := orchestrator.MarkRemovals(s.store, oldState, current); err != nil {
			return nil, status.Errorf(codes.Internal, "record account removal: %v", err)
		}
	}
	if err := orchestrator.RetireSiteRemovals(s.store, holders, current, tenantID); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	result, err := s.orch.SyncAdmitted(syncCtx, before, current, plan)
	if err != nil {
		return &agentv1.ChangeResult{Success: false, Message: fmt.Sprintf("sync: %v", err)}, nil
	}
	if !result.Success {
		var errMsgs []string
		for _, r := range result.Results {
			errMsgs = append(errMsgs, r.Errors...)
		}
		// Persist the applied desired state even on PARTIAL provisioner
		// failure. runProvisionersInOrder does not roll back the
		// provisioners that already succeeded (e.g. web may have flipped
		// the vhost to suspended/active) when a sibling (ssl/dns/mail)
		// fails, so the mutated status/config is now physically partly
		// applied. If we skip the save, the stored desired diverges from
		// intent: a later same-status push becomes a no-op transition
		// (Suspend/Resume never re-fires) and the periodic Reconcile
		// re-drives from a STALE status. Persisting keeps the store in
		// lockstep with intent; the panel still sees failure and retries,
		// and provisioners are idempotent so the retry is safe. What the
		// change still has to remove is recorded with it.
		if !deleting {
			if serr := orchestrator.FinishOperation(s.store, before, current, tenantID, false, req.OperationId); serr != nil {
				return nil, status.Errorf(codes.Internal, "persist incomplete change: %v", serr)
			}
		}
		message := fmt.Sprintf("provisioning failed: %v", errMsgs)
		if withheld != nil {
			message += "; " + withheld.Error()
		}
		return &agentv1.ChangeResult{Success: false, Message: message}, nil
	}

	// Persist updated state. Failure here is a serious problem: the
	// provisioner has already succeeded, so the agent's live state and
	// its persisted desired state diverge. Returning an Internal RPC
	// error tells the panel to retry, and bypasses the idempotency
	// cache (applyChangeIdempotent only caches non-error results).
	// Idempotent provisioners ensure the retry is safe.
	//
	// Only this tenant's entry is written back: other tenants in current
	// are a snapshot from before provisioning and may have changed since
	// under their own locks. The same transaction releases the database
	// admissions this tenant no longer holds; a partial failure above keeps
	// them, because a failed drop may have left the object on the server.
	if err := orchestrator.FinishChange(s.store, before, current, tenantID, true); err != nil {
		slog.Error("persist state after ApplyChange failed", "error", err, "op_id", req.OperationId)
		return nil, status.Errorf(codes.Internal, "persist state: %v", err)
	}

	// Answered after the save: the suspension did apply.
	if withheld != nil {
		return &agentv1.ChangeResult{Success: false, Message: withheld.Error()}, nil
	}
	return &agentv1.ChangeResult{Success: true, Message: "ok"}, nil
}

// changedResource returns req's resource as the only one of a tenant, or the
// tenant a Tenant change carries.
func changedResource(req *agentv1.ChangeRequest) *agentv1.Tenant {
	switch c := req.Change.(type) {
	case *agentv1.ChangeRequest_Tenant:
		return c.Tenant
	case *agentv1.ChangeRequest_Domain:
		return &agentv1.Tenant{Domains: []*agentv1.Domain{c.Domain}}
	case *agentv1.ChangeRequest_Subdomain:
		return &agentv1.Tenant{Subdomains: []*agentv1.Subdomain{c.Subdomain}}
	case *agentv1.ChangeRequest_Database:
		return &agentv1.Tenant{Databases: []*agentv1.Database{c.Database}}
	case *agentv1.ChangeRequest_DatabaseUser:
		return &agentv1.Tenant{DatabaseUsers: []*agentv1.DatabaseUser{c.DatabaseUser}}
	case *agentv1.ChangeRequest_CronJob:
		return &agentv1.Tenant{CronJobs: []*agentv1.CronJob{c.CronJob}}
	}
	return nil
}

// changedTenantID is the tenant a ChangeRequest mutates. A Tenant CREATE may
// leave the request-level id empty and name the tenant in its payload, which
// is the id applyTenantCreate stores it under.
func changedTenantID(req *agentv1.ChangeRequest) string {
	if req.TenantId != "" {
		return req.TenantId
	}
	if tc, ok := req.Change.(*agentv1.ChangeRequest_Tenant); ok && tc.Tenant != nil {
		return tc.Tenant.Id
	}
	return ""
}

// tenantIDsOf lists every tenant in either state, each once.
func tenantIDsOf(states ...*agentv1.DesiredState) []string {
	seen := map[string]struct{}{}
	var ids []string
	for _, st := range states {
		if st == nil {
			continue
		}
		for _, t := range st.Tenants {
			if t == nil {
				continue
			}
			if _, ok := seen[t.Id]; ok {
				continue
			}
			seen[t.Id] = struct{}{}
			ids = append(ids, t.Id)
		}
	}
	return ids
}

// applyChange dispatches a single ChangeRequest to the per-resource
// apply* function for the tenant currently in DesiredState. Each
// CREATE branch checks the resource's primary key against the
// tenant's existing slice and refuses duplicates: same-op-id retries
// are deduped earlier by the idempotency cache, so reaching here
// with a duplicate primary key on a fresh op-id means the panel
// generated a CREATE for a resource that already exists. Silently
// appending would leave a ghost entry — subsequent UPDATE/DELETE
// would only touch the first occurrence and the duplicate would
// outlive the original through every reconciler pass. Refusing here
// surfaces the bug to the panel, which can convert to UPDATE or fix
// its retry loop.
func applyChange(tenant *agentv1.Tenant, req *agentv1.ChangeRequest) error {
	switch c := req.Change.(type) {
	case *agentv1.ChangeRequest_Domain:
		return applyDomainChange(tenant, req.Type, c.Domain)
	case *agentv1.ChangeRequest_Database:
		return applyDatabaseChange(tenant, req.Type, c.Database)
	case *agentv1.ChangeRequest_DatabaseUser:
		return applyDatabaseUserChange(tenant, req.Type, c.DatabaseUser)
	case *agentv1.ChangeRequest_Email:
		return applyEmailChange(tenant, req.Type, c.Email)
	case *agentv1.ChangeRequest_Tenant:
		return applyTenantChange(tenant, req.Type, c.Tenant)
	case *agentv1.ChangeRequest_Subdomain:
		return applySubdomainChange(tenant, req.Type, c.Subdomain)
	case *agentv1.ChangeRequest_Forwarder:
		return applyForwarderChange(tenant, req.Type, c.Forwarder)
	case *agentv1.ChangeRequest_CronJob:
		return applyCronJobChange(tenant, req.Type, c.CronJob)
	default:
		return fmt.Errorf("unknown change type")
	}
}

func applyDomainChange(tenant *agentv1.Tenant, ct agentv1.ChangeType, domain *agentv1.Domain) error {
	switch ct {
	case agentv1.ChangeType_CREATE:
		// Idempotent on duplicate so a panel-driven resync (admin
		// "Push Config" → re-emit onAccountCreated/onDomainCreated)
		// folds into the existing tenant state instead of erroring
		// out. Real panel bugs that send the wrong CREATE still
		// surface — they manifest as the wrong fields landing on the
		// existing entry, which the orchestrator's diff catches and
		// re-applies on the next reconcile pass.
		for i, d := range tenant.Domains {
			if d.Name == domain.Name {
				tenant.Domains[i] = domain
				return nil
			}
		}
		tenant.Domains = append(tenant.Domains, domain)
	case agentv1.ChangeType_UPDATE:
		for i, d := range tenant.Domains {
			if d.Name == domain.Name {
				tenant.Domains[i] = domain
				return nil
			}
		}
		return fmt.Errorf("domain not found for update: %s", domain.Name)
	case agentv1.ChangeType_DELETE:
		for i, d := range tenant.Domains {
			if d.Name == domain.Name {
				tenant.Domains = append(tenant.Domains[:i], tenant.Domains[i+1:]...)
				// Forwarders claim their source domain in the node-wide alias
				// map. Remove those claims with the domain, even when separate
				// forwarder DELETE events have not arrived. Keeping them would
				// fail ownership validation and leave the old aliases serving.
				suffix := "@" + strings.ToLower(strings.TrimSpace(d.Name))
				forwarders := make([]*agentv1.EmailForwarder, 0, len(tenant.Forwarders))
				for _, fwd := range tenant.Forwarders {
					// Match the domain alone so invalid legacy local parts can
					// also be removed without passing the new address rules.
					if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(fwd.GetSource())), suffix) {
						forwarders = append(forwarders, fwd)
					}
				}
				tenant.Forwarders = forwarders
				return nil
			}
		}
		return fmt.Errorf("domain not found for delete: %s", domain.Name)
	}
	return nil
}

func applyDatabaseChange(tenant *agentv1.Tenant, ct agentv1.ChangeType, db *agentv1.Database) error {
	switch ct {
	case agentv1.ChangeType_CREATE:
		// Idempotent on duplicate; see comment in applyDomainChange.
		for i, d := range tenant.Databases {
			if d.Name == db.Name {
				tenant.Databases[i] = db
				return nil
			}
		}
		tenant.Databases = append(tenant.Databases, db)
	case agentv1.ChangeType_UPDATE:
		for i, d := range tenant.Databases {
			if d.Name == db.Name {
				tenant.Databases[i] = db
				return nil
			}
		}
		return fmt.Errorf("database not found for update: %s", db.Name)
	case agentv1.ChangeType_DELETE:
		for i, d := range tenant.Databases {
			if d.Name == db.Name {
				tenant.Databases = append(tenant.Databases[:i], tenant.Databases[i+1:]...)
				// The request names only the database; its grants go with it.
				for _, u := range tenant.DatabaseUsers {
					if dbprov.Family(u.Engine) == dbprov.Family(d.Engine) {
						u.Grants = slices.DeleteFunc(u.Grants, func(g *agentv1.DatabaseGrant) bool { return g.DatabaseName == d.Name })
					}
				}
				return nil
			}
		}
		return fmt.Errorf("database not found for delete: %s", db.Name)
	}
	return nil
}

func applyDatabaseUserChange(tenant *agentv1.Tenant, ct agentv1.ChangeType, user *agentv1.DatabaseUser) error {
	if user == nil {
		return fmt.Errorf("database user is required")
	}
	key := databaseUserProtoKey(user)
	switch ct {
	case agentv1.ChangeType_CREATE:
		for i, existing := range tenant.DatabaseUsers {
			if databaseUserProtoKey(existing) == key {
				tenant.DatabaseUsers[i] = user
				return nil
			}
		}
		tenant.DatabaseUsers = append(tenant.DatabaseUsers, user)
	case agentv1.ChangeType_UPDATE:
		for i, existing := range tenant.DatabaseUsers {
			if databaseUserProtoKey(existing) == key {
				if user.Password == "" {
					user = proto.Clone(user).(*agentv1.DatabaseUser)
					user.Password = existing.Password
				}
				tenant.DatabaseUsers[i] = user
				return nil
			}
		}
		return fmt.Errorf("database user not found for update: %s", user.Username)
	case agentv1.ChangeType_DELETE:
		for i, existing := range tenant.DatabaseUsers {
			if databaseUserProtoKey(existing) == key {
				tenant.DatabaseUsers = append(tenant.DatabaseUsers[:i], tenant.DatabaseUsers[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("database user not found for delete: %s", user.Username)
	}
	return nil
}

func databaseUserProtoKey(user *agentv1.DatabaseUser) string {
	return user.GetEngine() + ":" + user.GetUsername()
}

func applyEmailChange(tenant *agentv1.Tenant, ct agentv1.ChangeType, email *agentv1.EmailAccount) error {
	switch ct {
	case agentv1.ChangeType_CREATE:
		// Idempotent on duplicate; see comment in applyDomainChange.
		for i, e := range tenant.Emails {
			if e.Address == email.Address {
				tenant.Emails[i] = email
				return nil
			}
		}
		tenant.Emails = append(tenant.Emails, email)
	case agentv1.ChangeType_UPDATE:
		for i, e := range tenant.Emails {
			if e.Address == email.Address {
				tenant.Emails[i] = email
				return nil
			}
		}
		return fmt.Errorf("email not found for update: %s", email.Address)
	case agentv1.ChangeType_DELETE:
		for i, e := range tenant.Emails {
			if e.Address == email.Address {
				tenant.Emails = append(tenant.Emails[:i], tenant.Emails[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("email not found for delete: %s", email.Address)
	}
	return nil
}

func applySubdomainChange(tenant *agentv1.Tenant, ct agentv1.ChangeType, sub *agentv1.Subdomain) error {
	switch ct {
	case agentv1.ChangeType_CREATE:
		// Idempotent on duplicate; see comment in applyDomainChange.
		for i, s := range tenant.Subdomains {
			if s.Name == sub.Name {
				tenant.Subdomains[i] = sub
				return nil
			}
		}
		tenant.Subdomains = append(tenant.Subdomains, sub)
	case agentv1.ChangeType_UPDATE:
		for i, s := range tenant.Subdomains {
			if s.Name == sub.Name {
				tenant.Subdomains[i] = sub
				return nil
			}
		}
		return fmt.Errorf("subdomain not found for update: %s", sub.Name)
	case agentv1.ChangeType_DELETE:
		for i, s := range tenant.Subdomains {
			if s.Name == sub.Name {
				tenant.Subdomains = append(tenant.Subdomains[:i], tenant.Subdomains[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("subdomain not found for delete: %s", sub.Name)
	}
	return nil
}

// applyForwarderChange keys a forwarder by source and destination, like the
// panel: one source can forward to several addresses. Sources match without
// regard to case, as the alias map does; destinations match exactly, since
// a remote system may treat their local parts as case-sensitive. A DELETE
// that names only the source removes every destination of it.
func applyForwarderChange(tenant *agentv1.Tenant, ct agentv1.ChangeType, fwd *agentv1.EmailForwarder) error {
	if fwd == nil {
		return fmt.Errorf("forwarder payload missing")
	}
	if fwd.Source == "" {
		return fmt.Errorf("forwarder source required")
	}
	if ct != agentv1.ChangeType_DELETE && fwd.Destination == "" {
		return fmt.Errorf("forwarder destination required")
	}
	switch ct {
	case agentv1.ChangeType_CREATE:
		// Idempotent on duplicate; see comment in applyDomainChange.
		if containsForwarder(tenant.Forwarders, fwd.Source, fwd.Destination) {
			return nil
		}
		tenant.Forwarders = append(tenant.Forwarders, fwd)
	case agentv1.ChangeType_UPDATE:
		if containsForwarder(tenant.Forwarders, fwd.Source, fwd.Destination) {
			return nil
		}
		match := -1
		for i, f := range tenant.Forwarders {
			if strings.EqualFold(f.Source, fwd.Source) {
				if match != -1 {
					return fmt.Errorf("forwarder update is ambiguous for %s; delete the old pair and create the new pair", fwd.Source)
				}
				match = i
			}
		}
		if match == -1 {
			return fmt.Errorf("forwarder not found for update: %s", fwd.Source)
		}
		tenant.Forwarders[match] = fwd
	case agentv1.ChangeType_DELETE:
		kept := slices.DeleteFunc(slices.Clone(tenant.Forwarders), func(f *agentv1.EmailForwarder) bool {
			return strings.EqualFold(f.Source, fwd.Source) && (fwd.Destination == "" || f.Destination == fwd.Destination)
		})
		if len(kept) == len(tenant.Forwarders) {
			return fmt.Errorf("forwarder not found for delete: %s", fwd.Source)
		}
		tenant.Forwarders = kept
	default:
		return fmt.Errorf("unsupported forwarder change type: %s", ct)
	}
	return nil
}

func applyCronJobChange(tenant *agentv1.Tenant, ct agentv1.ChangeType, job *agentv1.CronJob) error {
	if job == nil {
		return fmt.Errorf("cron job payload missing")
	}
	if job.Id == "" {
		return fmt.Errorf("cron job id required")
	}
	switch ct {
	case agentv1.ChangeType_CREATE:
		// Idempotent on duplicate; see comment in applyDomainChange.
		for i, existing := range tenant.CronJobs {
			if existing.Id == job.Id {
				tenant.CronJobs[i] = job
				return nil
			}
		}
		tenant.CronJobs = append(tenant.CronJobs, job)
	case agentv1.ChangeType_UPDATE:
		for i, existing := range tenant.CronJobs {
			if existing.Id == job.Id {
				tenant.CronJobs[i] = job
				return nil
			}
		}
		return fmt.Errorf("cron job not found for update: %s", job.Id)
	case agentv1.ChangeType_DELETE:
		for i, existing := range tenant.CronJobs {
			if existing.Id == job.Id {
				tenant.CronJobs = append(tenant.CronJobs[:i], tenant.CronJobs[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("cron job not found for delete: %s", job.Id)
	}
	return nil
}

// applyTenantCreate appends a new tenant to the desired state, or
// folds the payload into an existing tenant when the panel re-emits
// onAccountCreated for resync. Rejects id mismatches between request
// and payload (defensive — a panel bug that addresses the wrong
// tenant is worse silent than loud).
//
// Idempotent on re-emit: when the tenant id already exists, top-level
// fields (Status, Runtime, Limits, Username) are overwritten with
// the freshly-emitted values, and any nested resources in the
// payload (domains, databases, emails, subdomains, forwarders) are
// merged in. Existing nested resources NOT in the payload are
// preserved — re-emit must not wipe state the panel didn't intend
// to touch. The "Push Config" admin path relies on this so an
// operator-triggered resync recovers orphaned sub-resources after a
// failed initial CREATE without losing concurrent state the agent
// has accumulated since.
func applyTenantCreate(state *agentv1.DesiredState, req *agentv1.ChangeRequest, t *agentv1.Tenant) error {
	if t == nil {
		return fmt.Errorf("tenant payload missing")
	}
	if t.Id == "" {
		return fmt.Errorf("tenant payload missing id")
	}
	if req.TenantId != "" && req.TenantId != t.Id {
		return fmt.Errorf("tenant id mismatch: request=%s payload=%s", req.TenantId, t.Id)
	}
	if err := validateTenantStatus(t.Status); err != nil {
		return err
	}
	for _, existing := range state.Tenants {
		if existing.Id != t.Id {
			continue
		}
		mergeTenantFromCreate(existing, t)
		return nil
	}
	state.Tenants = append(state.Tenants, t)
	return nil
}

// mergeTenantFromCreate folds a re-emitted Tenant CREATE payload into
// an existing tenant entry. Top-level scalar fields are overwritten
// (panel is the source of truth on plan / runtime / status) and
// nested resource slices are unioned by primary key — duplicates from
// the re-emit are dropped, novel rows are appended.
func mergeTenantFromCreate(dst, src *agentv1.Tenant) {
	if src.Username != "" {
		dst.Username = src.Username
	}
	if src.Status != "" {
		dst.Status = src.Status
		dst.TrafficPaused = src.Status == "suspended" && src.GetTrafficPaused()
	}
	if src.Runtime != nil {
		dst.Runtime = src.Runtime
	}
	if src.Limits != nil {
		dst.Limits = src.Limits
	}
	if src.SpamPolicy != nil {
		dst.SpamPolicy = src.SpamPolicy
	}
	if src.Branding != nil {
		dst.Branding = src.Branding
	}
	if src.Addresses != nil {
		dst.Addresses = src.Addresses
	}
	if src.StaticRevisions != nil {
		dst.StaticRevisions = src.StaticRevisions
	}

	for _, d := range src.Domains {
		// A resync can revoke or restore mail without carrying the
		// existing domain's full web and DNS settings.
		if i := slices.IndexFunc(dst.Domains, func(existing *agentv1.Domain) bool {
			return existing.Name == d.Name
		}); i >= 0 {
			dst.Domains[i].MailUnverified = d.MailUnverified
		} else {
			dst.Domains = append(dst.Domains, d)
		}
	}
	for _, db := range src.Databases {
		if !containsDatabase(dst.Databases, db.Name) {
			dst.Databases = append(dst.Databases, db)
		}
	}
	for _, user := range src.DatabaseUsers {
		if !containsDatabaseUser(dst.DatabaseUsers, user.Engine, user.Username) {
			dst.DatabaseUsers = append(dst.DatabaseUsers, user)
		}
	}
	for _, e := range src.Emails {
		if !containsEmail(dst.Emails, e.Address) {
			dst.Emails = append(dst.Emails, e)
		}
	}
	for _, sub := range src.Subdomains {
		if !containsSubdomain(dst.Subdomains, sub.Name) {
			dst.Subdomains = append(dst.Subdomains, sub)
		}
	}
	for _, fwd := range src.Forwarders {
		if !containsForwarder(dst.Forwarders, fwd.Source, fwd.Destination) {
			dst.Forwarders = append(dst.Forwarders, fwd)
		}
	}
	for _, job := range src.CronJobs {
		if !containsCronJob(dst.CronJobs, job.Id) {
			dst.CronJobs = append(dst.CronJobs, job)
		}
	}
}

func containsDatabase(xs []*agentv1.Database, name string) bool {
	for _, x := range xs {
		if x.Name == name {
			return true
		}
	}
	return false
}

func containsDatabaseUser(xs []*agentv1.DatabaseUser, engine, username string) bool {
	for _, x := range xs {
		if x.Engine == engine && x.Username == username {
			return true
		}
	}
	return false
}

func containsEmail(xs []*agentv1.EmailAccount, address string) bool {
	for _, x := range xs {
		if x.Address == address {
			return true
		}
	}
	return false
}

func containsSubdomain(xs []*agentv1.Subdomain, name string) bool {
	for _, x := range xs {
		if x.Name == name {
			return true
		}
	}
	return false
}

func containsForwarder(xs []*agentv1.EmailForwarder, source, destination string) bool {
	for _, x := range xs {
		if strings.EqualFold(x.Source, source) && x.Destination == destination {
			return true
		}
	}
	return false
}

func containsCronJob(xs []*agentv1.CronJob, id string) bool {
	for _, x := range xs {
		if x.Id == id {
			return true
		}
	}
	return false
}

func tenantDelete(req *agentv1.ChangeRequest) bool {
	_, ok := req.Change.(*agentv1.ChangeRequest_Tenant)
	return ok && req.Type == agentv1.ChangeType_DELETE
}

// A partially removed username cannot be assigned to another account:
// the next DELETE would tear down the new account as well.
func removalConflict(stored, desired *agentv1.DesiredState, only string) bool {
	ids, names := map[string]bool{}, map[string]bool{}
	for _, a := range stored.GetTenants() {
		if a.GetStatus() == orchestrator.Removing {
			ids[a.GetId()] = true
			names[a.GetUsername()] = true
		}
	}
	for _, a := range desired.GetTenants() {
		if (only == "" || only == a.GetId()) && (ids[a.GetId()] || names[a.GetUsername()]) {
			return true
		}
	}
	return false
}

// applyTenantDelete drops the tenant from DesiredState. The
// orchestrator's diff sees the absence and promotes the tenant to
// ToDelete, running Deprovision through every provisioner (drops
// php-fpm pool, nginx vhost, DBs, Maildir, /home). Idempotent on
// the second call: a tenant that was already removed succeeds
// silently so the panel can retry without seeing a stale-id error
// after a successful delete.
func applyTenantDelete(state *agentv1.DesiredState, tenantID string) error {
	if tenantID == "" {
		return fmt.Errorf("tenant_id required for DELETE")
	}
	for i, existing := range state.Tenants {
		if existing.Id == tenantID {
			state.Tenants = append(state.Tenants[:i], state.Tenants[i+1:]...)
			return nil
		}
	}
	// Already gone — treat as success rather than erroring. The panel's
	// retry loop after a partial RPC failure should converge instead
	// of looping on "not found".
	return nil
}

// validateDedicatedAddresses refuses a desired state with a malformed
// dedicated address or one held by two accounts: both accounts would mark
// their main domain default_server on it and fail nginx -t for the node.
func validateDedicatedAddresses(ds *agentv1.DesiredState) error {
	holder := map[netip.Addr]string{}
	for _, t := range ds.GetTenants() {
		a := t.GetAddresses()
		addrs, err := provisioner.ParseTenantAddresses(a.GetIps(), a.GetHeloName(), a.GetDefaultDomain())
		if err != nil {
			return fmt.Errorf("tenant %s: %w", t.GetId(), err)
		}
		for _, ip := range addrs.IPs {
			if other, taken := holder[ip]; taken && other != t.GetId() {
				return fmt.Errorf("dedicated address %s is held by tenants %s and %s", ip, other, t.GetId())
			}
			holder[ip] = t.GetId()
		}
	}
	return nil
}

// validateStaticRevisions refuses a setting that keeps more earlier versions
// of a site than the site code can.
func validateStaticRevisions(t *agentv1.Tenant) error {
	if keep := t.GetStaticRevisions().GetKeep(); keep > sitefs.MaxRevisions {
		return fmt.Errorf("static revisions keep %d, not from 0 to %d", keep, sitefs.MaxRevisions)
	}
	return nil
}

// validTenantStatuses is the closed set the orchestrator acts on. A status
// outside it would persist to bbolt and replay forever, and chainFor
// withdraws only a suspended tenant and applies every other one, so
// "deprovisioned" was provisioned as active. Deletion is a DELETE change,
// never a status. Validate at every entry point so a panel bug fails the
// call rather than corrupting state.
var validTenantStatuses = map[string]struct{}{
	"active":    {},
	"suspended": {},
}

// validateTenantStatus accepts the closed set; an empty status in a CREATE
// or sync means active and in an UPDATE leaves the stored one.
func validateTenantStatus(s string) error {
	if _, ok := validTenantStatuses[s]; ok || s == "" {
		return nil
	}
	return fmt.Errorf("invalid tenant status %q (allowed: active, suspended)", s)
}

func applyTenantChange(tenant *agentv1.Tenant, ct agentv1.ChangeType, update *agentv1.Tenant) error {
	switch ct {
	case agentv1.ChangeType_UPDATE:
		if update.Limits != nil {
			tenant.Limits = update.Limits
		}
		if update.Runtime != nil {
			tenant.Runtime = update.Runtime
		}
		if update.SpamPolicy != nil {
			tenant.SpamPolicy = update.SpamPolicy
		}
		if update.Branding != nil {
			// Whitelabel branding for the suspended-page renderer. The
			// panel re-emits it on every account UPDATE / status change
			// (service.AgentPushHooks); without this merge a status-only
			// suspend push would leave the stored tenant's branding stale
			// (nil), so Suspend() would render the generic page.
			tenant.Branding = update.Branding
		}
		if update.Addresses != nil {
			// An empty message releases the dedicated addresses.
			tenant.Addresses = update.Addresses
		}
		if update.StaticRevisions != nil {
			// Keep 0 turns the setting off, which is not the same as absent.
			tenant.StaticRevisions = update.StaticRevisions
		}
		if update.Status != "" {
			if err := validateTenantStatus(update.Status); err != nil {
				return err
			}
			tenant.Status = update.Status
			tenant.TrafficPaused = update.Status == "suspended" && update.GetTrafficPaused()
		}
		// Merge Domains by name — the panel re-emits the full
		// list on every Account UPDATE (see service.AgentPushHooks
		// .onAccountUpdated), so this is the path through which
		// SslEnabled / DocumentRoot / Aliases changes propagate
		// after the original Domain CREATE. Without this merge,
		// Domain UPDATE pushes were silently dropped — caught
		// 2026-05-01 when ACME stopped firing for already-existing
		// domains whose SslEnabled flipped on. Domains the panel
		// omits stay untouched (Domain DELETE is the explicit
		// removal path).
		if len(update.Domains) > 0 {
			byName := make(map[string]int, len(tenant.Domains))
			for i, d := range tenant.Domains {
				byName[d.Name] = i
			}
			for _, ud := range update.Domains {
				if i, ok := byName[ud.Name]; ok {
					tenant.Domains[i] = ud
				} else {
					tenant.Domains = append(tenant.Domains, ud)
				}
			}
		}
	default:
		return fmt.Errorf("tenant change only supports UPDATE, got %v", ct)
	}
	return nil
}
