package backup

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/backup/restore"
	"github.com/pidginhost/phpanel-server-agent/internal/backupcfg"
)

// Older restic releases report only a short id after backup. Publishing it
// would leave the panel with an id that restore and forget refuse.
func (r *Runner) fullBackupSnapshotID(ctx context.Context, tenantID, id string) (string, error) {
	if backupcfg.ValidateFullSnapshotID(id) == nil {
		return id, nil
	}
	if len(id) != 8 || strings.Trim(id, "0123456789abcdef") != "" {
		return "", errors.New("restic backup returned an invalid snapshot id")
	}
	snapshots, err := restore.NewCLIClient(r.cfg, r.exec).ListSnapshots(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("resolve backup snapshot: %w", err)
	}
	var fullID string
	for _, snapshot := range snapshots {
		if err := backupcfg.ValidateFullSnapshotID(snapshot.FullID); err != nil {
			return "", fmt.Errorf("resolve backup snapshot: invalid full id: %w", err)
		}
		if !strings.HasPrefix(snapshot.FullID, id) {
			continue
		}
		if fullID != "" && fullID != snapshot.FullID {
			return "", errors.New("resolve backup snapshot: ambiguous snapshot id")
		}
		fullID = snapshot.FullID
	}
	if fullID == "" {
		return "", errors.New("resolve backup snapshot: snapshot not found for tenant")
	}
	return fullID, nil
}
