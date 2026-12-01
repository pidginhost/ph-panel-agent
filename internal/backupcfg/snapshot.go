package backupcfg

import (
	"errors"
	"strings"
)

// ValidateFullSnapshotID prevents prefixes and options from selecting other snapshots.
func ValidateFullSnapshotID(id string) error {
	if len(id) != 64 || strings.Trim(id, "0123456789abcdef") != "" {
		return errors.New("snapshot_id must be a full snapshot id (64 lowercase hex digits)")
	}
	return nil
}
