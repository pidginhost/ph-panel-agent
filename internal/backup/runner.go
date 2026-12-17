package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/backupcfg"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// Runner orchestrates a single tenant snapshot lifecycle:
//   - InitRepo  → idempotent `restic init` against the configured repo
//   - Backup    → DB dump + restic backup + stage cleanup
//   - Restore   → restic restore + DB reload (caller suspends first)
//   - Forget    → restic forget --prune for retention sweeps
//
// Callers must push a SetBackupConfig before any other call;
// Runner reads the active config from backupcfg.Store on every
// invocation so a passphrase rotation lands on the next call
// without an explicit reload.
type Runner struct {
	cfg        *backupcfg.Store
	exec       platform.Executor
	restic     backupcfg.Restic
	stageRoot  string
	cgroupBase string
	progress   ProgressReporter
	// stageFree measures free space on the restore stage's filesystem.
	stageFree func(dir string) (uint64, error)
	// credential resolves the system account a tenant's database
	// clients run as, and runClient launches one. The dumps they write
	// and replay are tenant-authored input to clients that act on
	// meta-commands, so exec (which runs as the agent) only ever
	// carries fixed, agent-built DDL.
	credential func(username string) (*tenantcmd.Credential, error)
	runClient  func(ctx context.Context, spec tenantcmd.Spec, command string, args ...string) (stdout, stderr string, err error)
	// checkHome preflights live-home access; restoreHome writes the snapshot.
	// Both run as the tenant; see prepareHome and applyRestoredHome.
	checkHome   func(ctx context.Context, cred *tenantcmd.Credential, homeDir string) error
	restoreHome func(ctx context.Context, cred *tenantcmd.Credential, homeDir string, archive io.Reader) error
	// sourceView is the agent executable restic backup reads tenant homes
	// through (see SourceViewFlag); empty runs restic directly.
	// sourceViewErr refuses home backups where no view can be built.
	sourceView    string
	sourceViewErr error
}

// NewRunner builds a Runner. stageRoot defaults to
// /var/lib/phpanel/backup-stage when empty; tests pass t.TempDir().
func NewRunner(cfg *backupcfg.Store, exec platform.Executor, stageRootOverride string) *Runner {
	root := stageRootOverride
	if root == "" {
		root = DefaultStageRoot
	}
	sourceView, sourceViewErr := sourceViewExecutable()
	return &Runner{
		cfg:           cfg,
		exec:          exec,
		stageRoot:     root,
		credential:    tenantcmd.LookupAccount,
		runClient:     tenantcmd.Run,
		checkHome:     checkHomeAsTenant,
		restoreHome:   restoreHomeAsTenant,
		stageFree:     backupcfg.FreeBytes,
		sourceView:    sourceView,
		sourceViewErr: sourceViewErr,
	}
}

// WithTenantCgroupBase shares the agent's existing tenant isolation setting.
func (r *Runner) WithTenantCgroupBase(base string) *Runner {
	r.cgroupBase = base
	return r
}

// InitRepo runs restic init. If the repo already exists, returns
// alreadyInitialised=true and success=true (idempotent retry path).
func (r *Runner) InitRepo(ctx context.Context) (alreadyInitialised bool, err error) {
	if r.cfg == nil || !r.cfg.IsConfigured() {
		return false, errors.New("backup: not configured")
	}
	// `restic cat config` exits 0 when the repo header exists,
	// non-zero otherwise. Cheaper than parsing init's output.
	if out, perr := r.runRestic(ctx, "cat", "config"); perr == nil && strings.Contains(out, "\"version\"") {
		return true, nil
	}
	if _, err := r.runRestic(ctx, "init"); err != nil {
		return false, err
	}
	return false, nil
}

// Backup runs one tenant snapshot end-to-end. On any error the
// stage dir is cleaned up so a failed run doesn't leak DB dumps.
// The returned step name (when err != nil) is "dump",
// "restic_backup", "stage_cleanup", or "manifest".
func (r *Runner) Backup(ctx context.Context, t TenantSpec) (*Result, string, error) {
	if r.cfg == nil || !r.cfg.IsConfigured() {
		return nil, "", errors.New("backup: not configured")
	}
	home := ""
	if t.HomeDir != "" {
		home = filepath.Clean(t.HomeDir)
		if err := validateTenantHomeDir(home); err != nil {
			return nil, "", err
		}
		if r.sourceViewErr != nil {
			return nil, "", r.sourceViewErr
		}
	}
	startedAt := time.Now().UTC()

	r.emitTenantProgress(t, "backup", "stage", ProgressStatusStarted, "Preparing backup stage")
	stageDir, err := r.prepareStage(t.Username)
	if err != nil {
		r.emitTenantProgress(t, "backup", "stage", ProgressStatusFailed, err.Error())
		return nil, "stage", err
	}
	r.emitTenantProgress(t, "backup", "stage", ProgressStatusCompleted, "Backup stage ready")
	defer func() { _ = r.cleanupStage(t.Username) }()

	for _, db := range t.Databases {
		r.emitDatabaseProgress(t, "backup", "dump", ProgressStatusStarted, db, "Database dump started")
		if _, err := r.dumpDatabase(ctx, t.Username, db, stageDir); err != nil {
			r.emitDatabaseProgress(t, "backup", "dump", ProgressStatusFailed, db, err.Error())
			return nil, "dump", err
		}
		r.emitDatabaseProgress(t, "backup", "dump", ProgressStatusCompleted, db, "Database dump completed")
	}

	r.emitTenantProgress(t, "backup", "manifest", ProgressStatusStarted, "Writing backup manifest")
	manifestSHA, err := writeManifest(stageDir)
	if err != nil {
		r.emitTenantProgress(t, "backup", "manifest", ProgressStatusFailed, err.Error())
		return nil, "manifest", err
	}
	r.emitTenantProgress(t, "backup", "manifest", ProgressStatusCompleted, "Backup manifest written")

	args := []string{
		"backup",
		"--json",
		"--tag", "tenant=" + t.ID,
		"--tag", "retention=" + t.RetentionClass,
	}
	if home != "" {
		args = append(args, home)
	}
	args = append(args, stageDir)

	r.emitTenantProgress(t, "backup", "restic_backup", ProgressStatusStarted, "Restic backup started")
	stdout, err := r.runResticReading(ctx, home, args...)
	if err != nil {
		r.emitTenantProgress(t, "backup", "restic_backup", ProgressStatusFailed, err.Error())
		return nil, "restic_backup", err
	}
	summary, err := parseBackupSummary(stdout)
	if err != nil {
		r.emitTenantProgress(t, "backup", "restic_backup", ProgressStatusFailed, err.Error())
		return nil, "restic_backup", err
	}
	summary.SnapshotID, err = r.fullBackupSnapshotID(ctx, t.ID, summary.SnapshotID)
	if err != nil {
		r.emitTenantProgress(t, "backup", "restic_backup", ProgressStatusFailed, err.Error())
		return nil, "restic_backup", err
	}
	r.emitProgress(ProgressEvent{
		Operation:  "backup",
		Step:       "restic_backup",
		Status:     ProgressStatusCompleted,
		TenantID:   t.ID,
		Username:   t.Username,
		CatalogID:  t.CatalogID,
		SnapshotID: summary.SnapshotID,
		Message:    "Restic backup completed",
		Bytes:      summary.TotalBytes,
	})

	return &Result{
		SnapshotID: summary.SnapshotID,
		Bytes:      summary.TotalBytes,
		SHA256:     manifestSHA,
		StartedAt:  startedAt,
		FinishedAt: time.Now().UTC(),
	}, "", nil
}

// Restore rolls a tenant back to a snapshot. The caller MUST
// have flipped tenant status to suspended before this call;
// the runner does not enforce that itself (the panel pushes
// status via DesiredState first, then invokes RestoreTenant).
//
// Step values on err: "restic_restore", "manifest_read",
// "db_reload", or "home_apply".
func (r *Runner) Restore(ctx context.Context, t TenantSpec, snapshotID string) (string, error) {
	if r.cfg == nil || !r.cfg.IsConfigured() {
		return "", errors.New("backup: not configured")
	}
	if snapshotID == "" {
		return "", errors.New("backup: snapshot_id required")
	}

	r.emitProgress(ProgressEvent{
		Operation:  "restore",
		Step:       "stage",
		Status:     ProgressStatusStarted,
		TenantID:   t.ID,
		Username:   t.Username,
		SnapshotID: snapshotID,
		Message:    "Preparing restore stage",
	})
	restoreRoot, err := r.prepareRestoreRoot(t.Username)
	if err != nil {
		r.emitProgress(ProgressEvent{
			Operation:  "restore",
			Step:       "stage",
			Status:     ProgressStatusFailed,
			TenantID:   t.ID,
			Username:   t.Username,
			SnapshotID: snapshotID,
			Message:    err.Error(),
		})
		return "stage", err
	}
	r.emitProgress(ProgressEvent{
		Operation:  "restore",
		Step:       "stage",
		Status:     ProgressStatusCompleted,
		TenantID:   t.ID,
		Username:   t.Username,
		SnapshotID: snapshotID,
		Message:    "Restore stage ready",
	})
	defer func() { _ = r.cleanupRestoreRoot(t.Username) }()

	// Restore into an isolated target first. Only after the restored
	// database dumps pass manifest validation do we mutate live
	// databases or the tenant home directory.
	r.emitProgress(ProgressEvent{
		Operation:  "restore",
		Step:       "restic_restore",
		Status:     ProgressStatusStarted,
		TenantID:   t.ID,
		Username:   t.Username,
		SnapshotID: snapshotID,
		Message:    "Restic restore started",
	})
	if err := r.restoreSnapshot(ctx, snapshotID, restoreRoot); err != nil {
		r.emitProgress(ProgressEvent{
			Operation:  "restore",
			Step:       "restic_restore",
			Status:     ProgressStatusFailed,
			TenantID:   t.ID,
			Username:   t.Username,
			SnapshotID: snapshotID,
			Message:    err.Error(),
		})
		return "restic_restore", err
	}
	r.emitProgress(ProgressEvent{
		Operation:  "restore",
		Step:       "restic_restore",
		Status:     ProgressStatusCompleted,
		TenantID:   t.ID,
		Username:   t.Username,
		SnapshotID: snapshotID,
		Message:    "Restic restore completed",
	})

	restoredStageDir := r.restoredStageDir(restoreRoot, t.Username)
	r.emitProgress(ProgressEvent{
		Operation:  "restore",
		Step:       "manifest_read",
		Status:     ProgressStatusStarted,
		TenantID:   t.ID,
		Username:   t.Username,
		SnapshotID: snapshotID,
		Message:    "Validating restore manifest",
	})
	if err := verifyRestoreManifest(restoredStageDir, t.Databases); err != nil {
		r.emitProgress(ProgressEvent{
			Operation:  "restore",
			Step:       "manifest_read",
			Status:     ProgressStatusFailed,
			TenantID:   t.ID,
			Username:   t.Username,
			SnapshotID: snapshotID,
			Message:    err.Error(),
		})
		return "manifest_read", err
	}
	r.emitProgress(ProgressEvent{
		Operation:  "restore",
		Step:       "manifest_read",
		Status:     ProgressStatusCompleted,
		TenantID:   t.ID,
		Username:   t.Username,
		SnapshotID: snapshotID,
		Message:    "Restore manifest validated",
	})

	// Nothing live changes until the home and every database are
	// checked: reloading drops each database first, the tenant's own
	// login can be refused where a root client never was, and the home
	// is written by the tenant's own worker.
	var home *homeRestore
	if t.HomeDir != "" {
		checked, err := r.prepareHome(ctx, t, restoreRoot)
		if err != nil {
			r.emitProgress(ProgressEvent{
				Operation:  "restore",
				Step:       "home_apply",
				Status:     ProgressStatusFailed,
				TenantID:   t.ID,
				Username:   t.Username,
				SnapshotID: snapshotID,
				Message:    err.Error(),
			})
			return "home_apply", err
		}
		home = &checked
	}
	reloads := make([]databaseReload, 0, len(t.Databases))
	for _, db := range t.Databases {
		dumpPath := filepath.Join(restoredStageDir, dumpFilename(db.Engine, db.Name))
		reload, err := r.prepareReload(ctx, t.Username, db, dumpPath)
		if err != nil {
			r.emitDatabaseProgress(t, "restore", "db_reload", ProgressStatusFailed, db, err.Error())
			return "db_reload", err
		}
		reloads = append(reloads, reload)
		if reload.cleanup != nil {
			defer reload.cleanup()
		}
	}
	for _, reload := range reloads {
		db := reload.client.db
		r.emitDatabaseProgress(t, "restore", "db_reload", ProgressStatusStarted, db, "Database reload started")
		if err := r.reloadDatabase(ctx, reload); err != nil {
			r.emitDatabaseProgress(t, "restore", "db_reload", ProgressStatusFailed, db, err.Error())
			return "db_reload", err
		}
		r.emitDatabaseProgress(t, "restore", "db_reload", ProgressStatusCompleted, db, "Database reload completed")
	}
	if home != nil {
		r.emitProgress(ProgressEvent{
			Operation:  "restore",
			Step:       "home_apply",
			Status:     ProgressStatusStarted,
			TenantID:   t.ID,
			Username:   t.Username,
			SnapshotID: snapshotID,
			Message:    "Applying restored home directory",
		})
		if err := r.applyRestoredHome(ctx, *home); err != nil {
			r.emitProgress(ProgressEvent{
				Operation:  "restore",
				Step:       "home_apply",
				Status:     ProgressStatusFailed,
				TenantID:   t.ID,
				Username:   t.Username,
				SnapshotID: snapshotID,
				Message:    err.Error(),
			})
			return "home_apply", err
		}
		r.emitProgress(ProgressEvent{
			Operation:  "restore",
			Step:       "home_apply",
			Status:     ProgressStatusCompleted,
			TenantID:   t.ID,
			Username:   t.Username,
			SnapshotID: snapshotID,
			Message:    "Restored home directory applied",
		})
	}
	return "", nil
}

// Forget runs `restic forget --prune <snapshot>`. Returns
// alreadyForgotten=true when restic reports the snapshot is
// not in the repo (idempotent retry path).
func (r *Runner) Forget(ctx context.Context, snapshotID string) (alreadyForgotten bool, err error) {
	if r.cfg == nil || !r.cfg.IsConfigured() {
		return false, errors.New("backup: not configured")
	}
	if snapshotID == "" {
		return false, errors.New("backup: snapshot_id required")
	}
	r.emitProgress(ProgressEvent{
		Operation:  "backup_forget",
		Step:       "restic_forget",
		Status:     ProgressStatusStarted,
		SnapshotID: snapshotID,
		Message:    "Restic forget started",
	})
	// "--" keeps a snapshot id that starts with "-" from being read as an
	// option: "--keep-last=1" would sweep every tenant's snapshots.
	out, err := r.runRestic(ctx, "forget", "--prune", "--", snapshotID)
	if err != nil {
		// restic prints "snapshot xxxx not found" to stderr; the
		// runRestic helper folds stderr into the error so we
		// detect both forms here.
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "not found") || strings.Contains(msg, "no matching id") {
			r.emitProgress(ProgressEvent{
				Operation:  "backup_forget",
				Step:       "restic_forget",
				Status:     ProgressStatusCompleted,
				SnapshotID: snapshotID,
				Message:    "Snapshot already forgotten",
			})
			return true, nil
		}
		r.emitProgress(ProgressEvent{
			Operation:  "backup_forget",
			Step:       "restic_forget",
			Status:     ProgressStatusFailed,
			SnapshotID: snapshotID,
			Message:    err.Error(),
		})
		return false, err
	}
	if strings.Contains(strings.ToLower(out), "not found") {
		r.emitProgress(ProgressEvent{
			Operation:  "backup_forget",
			Step:       "restic_forget",
			Status:     ProgressStatusCompleted,
			SnapshotID: snapshotID,
			Message:    "Snapshot already forgotten",
		})
		return true, nil
	}
	r.emitProgress(ProgressEvent{
		Operation:  "backup_forget",
		Step:       "restic_forget",
		Status:     ProgressStatusCompleted,
		SnapshotID: snapshotID,
		Message:    "Restic forget completed",
	})
	return false, nil
}

// IsConfigured surfaces the underlying backupcfg readiness so
// callers can short-circuit before any RPC work.
func (r *Runner) IsConfigured() bool {
	return r != nil && r.cfg != nil && r.cfg.IsConfigured()
}

// restoreSnapshot holds space admission until restic has materialized the
// snapshot, so another restore cannot claim the same free space.
func (r *Runner) restoreSnapshot(ctx context.Context, snapshotID, target string) error {
	return backupcfg.WithRestoreStage(ctx, func() error {
		if err := r.checkRestoreFits(ctx, snapshotID, target); err != nil {
			return err
		}
		// "--" keeps a snapshot id that starts with "-" from being read as
		// an option.
		_, err := r.runRestic(ctx, "restore", "--target", target, "--sparse", "--", snapshotID)
		return err
	})
}

// checkRestoreFits refuses snapshotID unless restoring all of it into
// target leaves backupcfg.StageHeadroomBytes free. restic's restore-size is
// the logical size, so a sparse file counts in full: an upper bound on what
// a --sparse restore writes.
func (r *Runner) checkRestoreFits(ctx context.Context, snapshotID, target string) error {
	out, err := r.runRestic(ctx, "stats", "--json", "--mode", "restore-size", "--", snapshotID)
	if err != nil {
		return err
	}
	var stats struct {
		TotalSize *uint64 `json:"total_size"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &stats); err != nil || stats.TotalSize == nil {
		return fmt.Errorf("restic stats: no restore size for snapshot %s", snapshotID)
	}
	return backupcfg.CheckStageSpace(target, *stats.TotalSize, r.stageFree)
}
