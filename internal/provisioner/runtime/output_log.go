package runtime

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// RuntimeOutput names the account whose runtime log takes the output of a
// launched process.
type RuntimeOutput struct {
	HomeDir string
	Owner   tenantcmd.Credential
}

// open returns the tenant's runtime log for appending. The process writes to
// it directly, so output is bounded by the tenant's quota and never reaches
// the agent's journal. A log the tenant made unusable drops the output: it is
// no reason to keep the site down.
func (o *RuntimeOutput) open() (*os.File, error) {
	f, err := openRuntimeLog(o.HomeDir, o.Owner)
	if err == nil {
		return f, nil
	}
	slog.Warn("runtime output is dropped", "home", o.HomeDir, "error", err)
	return os.OpenFile(os.DevNull, os.O_WRONLY, 0)
}

func openRuntimeLog(homeDir string, owner tenantcmd.Credential) (_ *os.File, err error) {
	home, err := tenantfs.OpenRoot(homeDir)
	if err != nil {
		return nil, fmt.Errorf("open home for runtime log: %w", err)
	}
	defer func() { err = errors.Join(err, home.Close()) }()
	logs, err := home.OpenDir("logs")
	if err != nil {
		return nil, fmt.Errorf("open runtime log directory: %w", err)
	}
	defer func() { err = errors.Join(err, logs.Close()) }()

	name := filepath.Base(provisioner.RuntimeLogPath(homeDir))
	root := os.Geteuid() == 0
	f, _, created, err := logs.OpenOrCreate(name, 0o640)
	if err != nil {
		return nil, fmt.Errorf("create runtime log: %w", err)
	}
	if created && root {
		err = f.Chown(owner.UID, owner.GID)
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("prepare runtime log: %w", err)
	}
	f, info, err := logs.OpenAppend(name)
	if err != nil {
		return nil, fmt.Errorf("open runtime log: %w", err)
	}
	if root && int(info.UID) != owner.UID {
		return nil, errors.Join(errors.New("runtime log belongs to another account"), f.Close())
	}
	return f, nil
}
