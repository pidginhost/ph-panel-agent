package backup

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/pidginhost/phpanel-server-agent/internal/files"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// homeRestore is one checked home apply: the live home, the restored copy of
// it in the agent's root-only restore tree, and the account the tenant's file
// worker runs as.
type homeRestore struct {
	homeDir  string
	restored string
	cred     *tenantcmd.Credential
}

// prepareHome checks the home apply before anything live changes: the home
// path is one the agent manages, the snapshot holds a copy of it, and the
// tenant's system account resolves and can access the live directory.
func (r *Runner) prepareHome(ctx context.Context, t TenantSpec, restoreRoot string) (homeRestore, error) {
	if err := validateTenantHomeDir(t.HomeDir); err != nil {
		return homeRestore{}, err
	}
	restored := restoredAbsolutePath(restoreRoot, t.HomeDir)
	info, err := os.Lstat(restored)
	if err != nil {
		return homeRestore{}, fmt.Errorf("restored home %s: %w", restored, err)
	}
	if !info.IsDir() {
		return homeRestore{}, fmt.Errorf("restored home %s is not a directory", restored)
	}
	cred, err := r.credential(t.Username)
	if err != nil {
		return homeRestore{}, fmt.Errorf("home %s: %w", t.HomeDir, err)
	}
	if err := r.checkHome(ctx, cred, t.HomeDir); err != nil {
		return homeRestore{}, fmt.Errorf("check live home %s: %w", t.HomeDir, err)
	}
	return homeRestore{homeDir: filepath.Clean(t.HomeDir), restored: restored, cred: cred}, nil
}

// applyRestoredHome replaces the live home's contents with the restored
// copy. The tenant owns every entry in its home and can swap any of them for
// a symlink at any moment, so root never writes there: root reads its own
// restore tree and streams it as tar to the file worker, which writes the
// home as the tenant.
func (r *Runner) applyRestoredHome(ctx context.Context, h homeRestore) error {
	err := files.StreamTree(ctx, h.restored, func(archive io.Reader) error {
		return r.restoreHome(ctx, h.cred, h.homeDir, archive)
	})
	if err != nil {
		return fmt.Errorf("apply home %s: %w", h.homeDir, err)
	}
	return nil
}

// restoreHomeAsTenant hands the archive to the file worker, which re-executes
// the agent under the tenant's uid and gid; a root agent without them is
// refused by the worker rather than run as root.
func restoreHomeAsTenant(ctx context.Context, cred *tenantcmd.Credential, homeDir string, archive io.Reader) error {
	worker, err := files.NewWorkerClient()
	if err != nil {
		return err
	}
	tenant := &files.TenantInfo{HomeDir: homeDir}
	if cred != nil {
		tenant.UID, tenant.GID = cred.UID, cred.GID
	}
	return worker.RestoreHome(ctx, tenant, archive)
}

func checkHomeAsTenant(ctx context.Context, cred *tenantcmd.Credential, homeDir string) error {
	worker, err := files.NewWorkerClient()
	if err != nil {
		return err
	}
	tenant := &files.TenantInfo{HomeDir: homeDir}
	if cred != nil {
		tenant.UID, tenant.GID = cred.UID, cred.GID
	}
	return worker.CheckRestoreHome(ctx, tenant)
}
