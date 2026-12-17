package backup

import (
	"errors"
	"fmt"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

// SourceViewFlag starts the agent binary as the backup source view:
//
//	phpanel-agent --backup-source-view <home> -- backup <restic args>
//
// A tenant can swap any directory in its home for a symlink while restic
// walks it as root, and restic guards only the last component of the paths
// it opens. The view re-mounts the home read-only and without symlink
// traversal in a private mount namespace, then runs restic there, so a
// swapped directory fails the open instead of leading out of the home.
const SourceViewFlag = "--backup-source-view"

// Only the account directory itself has a trusted parent. Do not clean
// away traversal or accept a directory inside a tenant-controlled tree.
func sourceAccount(home string) (string, error) {
	name, ok := strings.CutPrefix(home, "/home/")
	if !ok || platform.ValidateUsername(name) != nil {
		return "", fmt.Errorf("unsafe tenant home dir %q", home)
	}
	return name, nil
}

func (r *Runner) backupHome(t TenantSpec) (string, error) {
	if t.HomeDir == "" {
		return "", nil
	}
	home := strings.TrimRight(t.HomeDir, "/")
	name, err := sourceAccount(home)
	if err != nil {
		return "", err
	}
	if name != t.Username {
		return "", fmt.Errorf("unsafe tenant home dir %q for account %q", home, t.Username)
	}
	if r.sourceViewErr != nil {
		return "", r.sourceViewErr
	}
	return home, nil
}

// parseSourceViewArgs splits the view's arguments into the tenant home and
// the restic arguments. The home must be the clean path restic is given, as
// the mount covers exactly that path, and the view runs only restic backup.
func parseSourceViewArgs(args []string) (string, []string, error) {
	if len(args) < 3 || args[1] != "--" {
		return "", nil, errors.New("usage: " + SourceViewFlag + " <home> -- backup <restic args>")
	}
	home, resticArgs := args[0], args[2:]
	if _, err := sourceAccount(home); err != nil {
		return "", nil, err
	}
	if resticArgs[0] != "backup" {
		return "", nil, fmt.Errorf("backup source view runs only restic backup, not %q", resticArgs[0])
	}
	return home, resticArgs, nil
}
