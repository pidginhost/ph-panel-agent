package backup_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/backup"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

const backupSnapshotID = "abc123454d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8"

func TestBackupReturnsFullSnapshotID(t *testing.T) {
	type snapshot struct {
		ID   string   `json:"id"`
		Tags []string `json:"tags"`
	}
	owned := snapshot{ID: backupSnapshotID, Tags: []string{"tenant=tenant-1"}}
	collision := snapshot{ID: backupSnapshotID[:8] + strings.Repeat("f", 56), Tags: owned.Tags}
	for _, tc := range []struct {
		name      string
		summaryID string
		snapshots []snapshot
		lookupErr error
		wantErr   string
		lookup    bool
	}{
		{name: "full", summaryID: backupSnapshotID},
		{name: "legacy short", summaryID: backupSnapshotID[:8], snapshots: []snapshot{owned}, lookup: true},
		{name: "foreign collision", summaryID: backupSnapshotID[:8], snapshots: []snapshot{
			{ID: collision.ID, Tags: []string{"tenant=tenant-2"}}, owned,
		}, lookup: true},
		{name: "ambiguous", summaryID: backupSnapshotID[:8], snapshots: []snapshot{owned, collision}, lookup: true, wantErr: "ambiguous"},
		{name: "missing", summaryID: backupSnapshotID[:8], lookup: true, wantErr: "not found"},
		{name: "different prefix", summaryID: backupSnapshotID[:8], snapshots: []snapshot{
			{ID: strings.Repeat("f", 64), Tags: owned.Tags},
		}, lookup: true, wantErr: "not found"},
		{name: "multiple tenant tags", summaryID: backupSnapshotID[:8], snapshots: []snapshot{
			{ID: backupSnapshotID, Tags: []string{"tenant=tenant-1", "tenant=tenant-2"}},
		}, lookup: true, wantErr: "not found"},
		{name: "invalid full id", summaryID: backupSnapshotID[:8], snapshots: []snapshot{
			{ID: backupSnapshotID[:8], Tags: owned.Tags},
		}, lookup: true, wantErr: "invalid"},
		{name: "lookup failure", summaryID: backupSnapshotID[:8], lookup: true, lookupErr: assert.AnError, wantErr: "resolve backup snapshot"},
		{name: "lookup canceled", summaryID: backupSnapshotID[:8], lookup: true, lookupErr: context.Canceled, wantErr: "resolve backup snapshot"},
		{name: "empty summary id", wantErr: "invalid"},
		{name: "option summary id", summaryID: "--latest", wantErr: "invalid"},
		{name: "uppercase summary id", summaryID: strings.ToUpper(backupSnapshotID), wantErr: "invalid"},
		{name: "partial summary id", summaryID: backupSnapshotID[:16], wantErr: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, exec, stage := fixture(t)
			var lookups int
			exec.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "version":
					return platform.CmdResult{Stdout: "restic 0.14.0 compiled with go1.19 on linux/amd64"}, nil
				case "backup":
					body, err := json.Marshal(map[string]any{
						"message_type": "summary", "snapshot_id": tc.summaryID, "total_bytes_processed": 42,
					})
					require.NoError(t, err)
					return platform.CmdResult{Stdout: string(body)}, nil
				case "snapshots":
					lookups++
					assert.Equal(t, []string{"snapshots", "--json", "--tag", "tenant=tenant-1"}, args)
					body, err := json.Marshal(tc.snapshots)
					require.NoError(t, err)
					return platform.CmdResult{Stdout: string(body)}, tc.lookupErr
				default:
					t.Errorf("unexpected restic command: %v", args)
					return platform.CmdResult{}, assert.AnError
				}
			})
			var events []backup.ProgressEvent
			runner := backup.NewRunner(cfg, exec, stage).WithProgressReporter(func(event backup.ProgressEvent) {
				events = append(events, event)
			})
			result, step, err := runner.Backup(t.Context(), backup.TenantSpec{ID: "tenant-1", Username: "alice"})
			require.NotEmpty(t, events)
			last := events[len(events)-1]
			assert.Equal(t, "restic_backup", last.Step)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				assert.Nil(t, result)
				assert.Equal(t, "restic_backup", step)
				assert.Equal(t, backup.ProgressStatusFailed, last.Status)
				if tc.lookupErr != nil {
					assert.ErrorIs(t, err, tc.lookupErr)
				}
			} else {
				require.NoError(t, err)
				require.NotNil(t, result)
				assert.Equal(t, backupSnapshotID, result.SnapshotID)
				assert.Equal(t, int64(42), result.Bytes)
				assert.Equal(t, backupSnapshotID, last.SnapshotID)
				assert.Equal(t, backup.ProgressStatusCompleted, last.Status)
			}
			if tc.lookup {
				assert.Equal(t, 1, lookups)
			} else {
				assert.Zero(t, lookups)
			}
			_, statErr := os.Stat(filepath.Join(stage, "alice"))
			assert.True(t, errors.Is(statErr, os.ErrNotExist), "backup stage must be cleaned up")
		})
	}
}
