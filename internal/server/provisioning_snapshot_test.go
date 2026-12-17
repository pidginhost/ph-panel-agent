package server

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/backup/restore"
	"github.com/pidginhost/ph-panel-agent/internal/backupcfg"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
)

type snapshotBackupRunner struct {
	*capturingBackupRunner
	producer *backup.Runner
}

func (r *snapshotBackupRunner) Backup(ctx context.Context, spec backup.TenantSpec) (*backup.Result, string, error) {
	return r.producer.Backup(ctx, spec)
}

func TestBackupSnapshotIDsSupportWholeTenantOperations(t *testing.T) {
	for _, tc := range []struct {
		name      string
		summaryID string
		wantError bool
	}{
		{name: "full", summaryID: testSnapshotID},
		{name: "legacy short", summaryID: testSnapshotID[:8]},
		{name: "missing", wantError: true},
		{name: "uppercase", summaryID: strings.ToUpper(testSnapshotID), wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testBackupStore(t)
			require.NoError(t, cfg.Set(backupcfg.Settings{
				Enabled: true, RepoURL: t.TempDir(), RepoPassphrase: "test-only",
			}))
			exec := platform.NewMockExecutor()
			exec.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "version":
					return platform.CmdResult{Stdout: "restic 0.14.0 compiled with go1.19 on linux/amd64"}, nil
				case "backup":
					assert.NotZero(t, os.Geteuid(), "root must use the source view")
					return snapshotSummary(t, tc.summaryID), nil
				}
				assert.Equal(t, []string{"snapshots", "--json", "--tag", "tenant=tenant-1"}, args)
				body, err := json.Marshal([]map[string]any{{
					"id": testSnapshotID, "short_id": testSnapshotID[:8], "tags": []string{"tenant=tenant-1"},
				}})
				require.NoError(t, err)
				return platform.CmdResult{Stdout: string(body)}, nil
			})
			if os.Geteuid() == 0 && runtime.GOOS == "linux" {
				self, err := os.Executable()
				require.NoError(t, err)
				exec.RegisterFunc(self, func(args []string) (platform.CmdResult, error) {
					require.GreaterOrEqual(t, len(args), 4)
					require.Equal(t, []string{backup.SourceViewFlag, "/home/alice", "--", "backup"}, args[:4])
					return snapshotSummary(t, tc.summaryID), nil
				})
			}
			runner := &snapshotBackupRunner{capturingBackupRunner: &capturingBackupRunner{}, producer: backup.NewRunner(cfg, exec, t.TempDir())}
			svc, _ := newRestoreFixture(t, []*agentv1.Tenant{{Id: "tenant-1", Username: "alice", Status: "suspended"}})
			svc.withBackupRunner(runner).
				withRestoreClient(restore.NewCLIClient(cfg, exec), nil, nil)
			result, err := svc.BackupTenant(t.Context(), &agentv1.BackupTenantRequest{TenantId: "tenant-1"})
			require.NoError(t, err)
			if os.Geteuid() == 0 && runtime.GOOS != "linux" {
				assert.False(t, result.Success)
				assert.Equal(t, "restic_backup", result.FailedStep)
				assert.Contains(t, result.Message, "needs Linux mount namespaces")
				assert.Empty(t, exec.History())
				return
			}
			if tc.wantError {
				assert.False(t, result.Success)
				assert.Equal(t, "restic_backup", result.FailedStep)
				assert.Empty(t, result.SnapshotId)
				assert.Empty(t, runner.restores)
				assert.Empty(t, runner.forgets)
				return
			}
			require.True(t, result.Success, "%s", result.Message)
			id := result.SnapshotId
			assert.Equal(t, testSnapshotID, id)
			restored, err := svc.RestoreTenant(t.Context(), &agentv1.RestoreTenantRequest{TenantId: "tenant-1", SnapshotId: id})
			require.NoError(t, err)
			assert.True(t, restored.Success)
			forgotten, err := svc.ForgetBackup(t.Context(), &agentv1.ForgetBackupRequest{SnapshotId: id})
			require.NoError(t, err)
			assert.True(t, forgotten.Success)
			assert.Equal(t, []string{testSnapshotID}, runner.restoreSnapshots)
			assert.Equal(t, []string{testSnapshotID}, runner.forgets)
		})
	}
}

func snapshotSummary(t *testing.T, id string) platform.CmdResult {
	t.Helper()
	body, err := json.Marshal(map[string]string{"message_type": "summary", "snapshot_id": id})
	require.NoError(t, err)
	return platform.CmdResult{Stdout: string(body)}
}
