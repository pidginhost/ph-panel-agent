package backup_test

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/backup"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// TestBackupAndRestoreAgreeOnAliasedEngines: desired state may name an engine
// by its alias ("mysql", "postgres"). The dump and the restore must name the
// dump file the same way, or every restore of such a database fails its
// manifest check.
func TestBackupAndRestoreAgreeOnAliasedEngines(t *testing.T) {
	for _, tc := range []struct {
		engine, body string
		loader       string
	}{
		{"mysql", "-- mysql alias dump\n", "mariadb"},
		{"MySQL", "-- mysql alias dump\n", "mariadb"},
		{"postgres", "PGDMP postgres alias archive", "pg_restore"},
	} {
		t.Run(tc.engine, func(t *testing.T) {
			r, mock, clients, stage := newRecordingRunner(t)
			clients.respond = func(call clientCall, spec tenantcmd.Spec) (string, string, error) {
				if spec.Stdout != nil {
					_, err := io.WriteString(spec.Stdout, tc.body)
					return "", "", err
				}
				return "", "", nil
			}
			snapshot := map[string][]byte{}
			mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "backup":
					entries, err := os.ReadDir(filepath.Join(stage, "alice"))
					require.NoError(t, err)
					for _, e := range entries {
						body, err := os.ReadFile(filepath.Join(stage, "alice", e.Name())) // #nosec G304 -- test stage path
						require.NoError(t, err)
						snapshot[e.Name()] = body
					}
					return resticBackupOK(args)
				case "restore":
					restored := restoredStagePath(resticTarget(t, args), stage, "alice")
					require.NoError(t, os.MkdirAll(restored, 0o700))
					for name, body := range snapshot {
						require.NoError(t, os.WriteFile(filepath.Join(restored, name), body, 0o600))
					}
				}
				return platform.CmdResult{}, nil
			}))
			mock.Register("mariadb", platform.CmdResult{}, nil)
			mock.Register("sudo", platform.CmdResult{}, nil)
			spec := backup.TenantSpec{
				ID:        "tenant-1",
				Username:  "alice",
				Databases: []backup.DatabaseRef{{Name: "alice_db", Engine: tc.engine, Username: "alice_db", Password: "p"}},
			}

			_, step, err := r.Backup(context.Background(), spec)
			require.NoError(t, err, "step=%s", step)
			step, err = r.Restore(context.Background(), spec, "snap-1")
			require.NoError(t, err, "step=%s", step)

			var loaded []byte
			for _, call := range clients.snapshot() {
				if call.Command == tc.loader && len(call.Stdin) > 0 {
					loaded = call.Stdin
				}
			}
			assert.Equal(t, tc.body, string(loaded), "the restore replays the dump the backup wrote")
		})
	}
}
