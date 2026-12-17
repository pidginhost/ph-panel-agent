package backup_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

func TestBackupSourcePreflight(t *testing.T) {
	for _, tc := range []struct {
		name, home string
		viewErr    error
	}{
		{"unavailable", "/home/alice", errors.New("source view unavailable")},
		{"different account", "/home/bob", nil},
		{"nested", "/home/alice/dir", nil},
		{"traversal", "/home/bob/../alice", nil},
		{"outside prefix", "/srv/../home/alice", nil},
		{"invalid root", "/home", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, mock, _, stage := newRecordingRunner(t)
			r.WithSourceViewForTest("/usr/bin/phpanel-agent", tc.viewErr)
			var events []backup.ProgressEvent
			r.WithProgressReporter(func(e backup.ProgressEvent) { events = append(events, e) })

			result, step, err := r.Backup(t.Context(), backup.TenantSpec{
				ID: "tenant-1", Username: "alice", HomeDir: tc.home,
			})
			if tc.viewErr != nil {
				require.ErrorIs(t, err, tc.viewErr)
			} else {
				require.ErrorContains(t, err, "unsafe tenant home dir")
			}
			assert.Nil(t, result)
			assert.Equal(t, "restic_backup", step)
			assert.Empty(t, mock.History())
			assert.NoDirExists(t, stage)
			require.Len(t, events, 1)
			assert.Equal(t, step, events[0].Step)
			assert.Equal(t, backup.ProgressStatusFailed, events[0].Status)
		})
	}
}

func TestBackupSourceFailureNeverRetriesDirectly(t *testing.T) {
	const agent = "/usr/bin/phpanel-agent"
	for _, code := range []int{1, 3} {
		r, mock, _, stage := newRecordingRunner(t)
		r.WithSourceViewForTest(agent, nil)
		mock.Register(agent, platform.CmdResult{
			ExitCode: code,
			Stdout:   `{"message_type":"summary","snapshot_id":"` + backupSnapshotID + `"}`,
		}, nil)
		mock.RegisterFunc("restic", resticBackupOK)
		result, step, err := r.Backup(t.Context(), backup.TenantSpec{
			ID: "tenant-1", Username: "alice", HomeDir: "/home/alice",
		})
		require.Error(t, err)
		assert.Nil(t, result)
		assert.Equal(t, "restic_backup", step)
		assert.NoDirExists(t, filepath.Join(stage, "alice"))
		calls := mock.History()
		require.Len(t, calls, 2)
		assert.Equal(t, []string{"version"}, calls[0].Args)
		assert.Equal(t, agent, calls[1].Command)
	}
}
