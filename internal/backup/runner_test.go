package backup_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/backup/restore"
	"github.com/pidginhost/ph-panel-agent/internal/backupcfg"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

// fixture builds a fully-wired backupcfg.Store + MockExecutor pair
// and pushes a representative SetBackupConfig payload so the runner
// passes IsConfigured() checks. Returns the cfg store, mock exec,
// and a stage root under t.TempDir().
func fixture(t *testing.T) (*backupcfg.Store, *platform.MockExecutor, string) {
	t.Helper()
	dir := t.TempDir()

	keyFile := filepath.Join(dir, "agent-key.pem")
	keyData := make([]byte, 64)
	_, err := rand.Read(keyData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, keyData, 0o600))

	machineIDFile := filepath.Join(dir, "machine-id")
	require.NoError(t, os.WriteFile(machineIDFile, []byte("test-machine-id\n"), 0o644))

	store, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key"), LegacyAgentKey: keyFile, LegacyMachineID: machineIDFile})
	require.NoError(t, err)
	cfg, err := backupcfg.Open(store, enc)
	require.NoError(t, err)

	require.NoError(t, cfg.Set(backupcfg.Settings{
		Enabled:        true,
		S3Endpoint:     "https://s3.test",
		S3Bucket:       "phpanel-test",
		S3Region:       "us-east-1",
		S3AccessKey:    "AKIAEXAMPLE",
		S3SecretKey:    "secret",
		RepoURL:        "s3:s3.test/phpanel-test/node-x",
		RepoPassphrase: "deadbeef-passphrase",
	}))

	return cfg, platform.NewMockExecutor(), filepath.Join(dir, "stage")
}

func TestInitRepo_DetectsAlreadyInitialised(t *testing.T) {
	cfg, mock, stage := fixture(t)
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "cat" {
			return platform.CmdResult{Stdout: `{"version":2,"id":"abc"}`}, nil
		}
		return platform.CmdResult{}, nil
	}))
	r := backup.NewRunner(cfg, mock, stage)
	already, err := r.InitRepo(context.Background())
	require.NoError(t, err)
	assert.True(t, already)
}

func TestInitRepo_RunsInitWhenAbsent(t *testing.T) {
	cfg, mock, stage := fixture(t)
	called := map[string]bool{}
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "cat" {
			// Empty repo: simulate restic's "config doesn't exist" path
			// by returning a non-zero exit code.
			return platform.CmdResult{Stderr: "Fatal: unable to open config", ExitCode: 1}, nil
		}
		if len(args) > 0 && args[0] == "init" {
			called["init"] = true
			return platform.CmdResult{Stdout: "created repository"}, nil
		}
		return platform.CmdResult{}, nil
	}))
	r := backup.NewRunner(cfg, mock, stage)
	already, err := r.InitRepo(context.Background())
	require.NoError(t, err)
	assert.False(t, already)
	assert.True(t, called["init"], "restic init must run when cat config fails")
}

func TestBackup_DumpsThenSnapshots(t *testing.T) {
	r, mock, clients, stage := newRecordingRunner(t)
	// Restic reads the home directly, as for a non-root agent.
	r.WithSourceViewForTest("", nil)

	// The tenant's mariadb-dump writes a small body (contents do not matter,
	// just that the runner moves on to restic afterward).
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "backup" {
			return platform.CmdResult{
				Stdout: `{"message_type":"summary","snapshot_id":"abc12345","total_bytes_processed":2048}` + "\n",
			}, nil
		}
		if len(args) > 0 && args[0] == "snapshots" {
			return platform.CmdResult{Stdout: `[{"id":"` + backupSnapshotID + `","tags":["tenant=tenant-1"]}]`}, nil
		}
		return platform.CmdResult{}, nil
	}))

	var progress []backup.ProgressEvent
	r.WithProgressReporter(func(evt backup.ProgressEvent) {
		progress = append(progress, evt)
	})
	res, step, err := r.Backup(context.Background(), backup.TenantSpec{
		ID:             "tenant-1",
		Username:       "alice",
		HomeDir:        "/home/alice",
		Databases:      []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "tenant-secret"}},
		RetentionClass: "daily",
		CatalogID:      "catalog-uuid",
	})
	require.NoError(t, err, "step=%s", step)
	require.Len(t, clients.snapshot(), 1)
	assert.Equal(t, "mariadb-dump", clients.snapshot()[0].Command)
	assert.Equal(t, backupSnapshotID, res.SnapshotID)
	assert.Equal(t, int64(2048), res.Bytes)
	assert.NotEmpty(t, res.SHA256, "manifest sha256 must be populated")
	assert.Equal(t, []string{
		"backup:stage:started",
		"backup:stage:completed",
		"backup:dump:started",
		"backup:dump:completed",
		"backup:manifest:started",
		"backup:manifest:completed",
		"backup:restic_backup:started",
		"backup:restic_backup:completed",
	}, progressKeys(progress))
	assert.Equal(t, "alice_wp", progress[2].DatabaseName)
	assert.Equal(t, "catalog-uuid", progress[7].CatalogID)
	assert.Equal(t, backupSnapshotID, progress[7].SnapshotID)
	assert.Equal(t, int64(2048), progress[7].Bytes)

	// Stage dir must be cleaned up after the run.
	_, err = os.Stat(filepath.Join(stage, "alice"))
	assert.True(t, os.IsNotExist(err), "stage dir must be wiped post-snapshot")
}

func TestBackup_DumpsPostgreSQLWithAgentWritableRedirection(t *testing.T) {
	r, mock, clients, stage := newRecordingRunner(t)
	expectedDump := filepath.Join(stage, "alice", "db-postgresql-alice_pg.sql")

	// pg_dump runs as the tenant, which cannot open anything in the
	// agent-owned 0700 stage: the agent creates the file and the client
	// writes through the descriptor it is handed.
	clients.respond = func(call clientCall, spec tenantcmd.Spec) (string, string, error) {
		require.Equal(t, "pg_dump", call.Command)
		assert.True(t, call.has("--format=custom"), "pg_dump must write the custom format: %v", call.Args)
		assert.True(t, call.has("--dbname=alice_pg"), "pg_dump args: %v", call.Args)
		for _, arg := range call.Args {
			assert.NotContains(t, arg, "--file=", "the dropped client must not open the stage path itself")
		}
		require.Equal(t, expectedDump, call.StdoutPath)
		_, err := io.WriteString(spec.Stdout, "PGDMP test payload\n")
		return "", "", err
	}
	var staged []byte
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "backup" {
			body, err := os.ReadFile(expectedDump) // #nosec G304 -- test stage path
			require.NoError(t, err)
			staged = body
			return platform.CmdResult{
				Stdout: `{"message_type":"summary","snapshot_id":"` + backupSnapshotID + `","total_bytes_processed":4096}` + "\n",
			}, nil
		}
		return platform.CmdResult{}, nil
	}))

	res, step, err := r.Backup(context.Background(), backup.TenantSpec{
		ID:             "tenant-1",
		Username:       "alice",
		Databases:      []backup.DatabaseRef{{Name: "alice_pg", Engine: "postgresql", Username: "alice_pg", Password: "tenant-secret"}},
		RetentionClass: "daily",
	})
	require.NoError(t, err, "step=%s", step)
	assert.Equal(t, backupSnapshotID, res.SnapshotID)
	assert.Equal(t, "PGDMP test payload\n", string(staged), "restic snapshots what the tenant's pg_dump wrote")
	assert.Empty(t, filterPrefix(rootCommands(mock), "sh "), "pg_dump no longer runs through a root shell")
	assert.Empty(t, filterPrefix(rootCommands(mock), "sudo "), "pg_dump no longer runs as the postgres superuser")
}

func TestRestore_EmitsProgressEvents(t *testing.T) {
	r, mock, _, stage := newRecordingRunner(t)
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "restore" {
			target := resticTarget(t, args)
			writeRestoredDump(t, target, stage, "alice", "mariadb", "alice_wp", []byte("-- mysql dump\n"))
			return platform.CmdResult{}, nil
		}
		return platform.CmdResult{}, nil
	}))
	mock.Register("mariadb", platform.CmdResult{}, nil)

	var progress []backup.ProgressEvent
	r.WithProgressReporter(func(evt backup.ProgressEvent) {
		progress = append(progress, evt)
	})
	step, err := r.Restore(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "tenant-secret"}},
	}, "snap-1")
	require.NoError(t, err, "step=%s", step)
	assert.Equal(t, []string{
		"restore:stage:started",
		"restore:stage:completed",
		"restore:restic_restore:started",
		"restore:restic_restore:completed",
		"restore:manifest_read:started",
		"restore:manifest_read:completed",
		"restore:db_reload:started",
		"restore:db_reload:completed",
	}, progressKeys(progress))
	assert.Equal(t, "snap-1", progress[0].SnapshotID)
	assert.Equal(t, "alice_wp", progress[6].DatabaseName)
}

func TestRestore_ReloadsPostgreSQLWithAgentReadableRedirection(t *testing.T) {
	r, mock, clients, stage := newRecordingRunner(t)
	restored := []byte("PGDMP restored\n")
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "restore" {
			target := resticTarget(t, args)
			writeRestoredDump(t, target, stage, "alice", "postgresql", "alice_pg", restored)
		}
		return platform.CmdResult{}, nil
	}))
	mock.RegisterFunc("sudo", func(args []string) (platform.CmdResult, error) {
		require.Contains(t, strings.Join(args, " "), "psql")
		return platform.CmdResult{}, nil
	})

	step, err := r.Restore(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		Databases: []backup.DatabaseRef{{Name: "alice_pg", Engine: "postgresql", Username: "alice_pg", Password: "tenant-secret"}},
	}, "snap-1")
	require.NoError(t, err, "step=%s", step)

	// The agent opens the restored archive in its root-only restore root and
	// hands pg_restore the descriptor: the tenant's client reads the archive
	// without being able to name a path there.
	var loads []clientCall
	for _, call := range clients.snapshot() {
		if call.Command == "pg_restore" {
			loads = append(loads, call)
		}
	}
	require.Len(t, loads, 3, "pg_restore lists and validates the archive before restoring it")
	assert.True(t, loads[1].has("--file=-"))
	for _, call := range loads {
		assert.Equal(t, restored, call.Stdin)
		assert.Equal(t, tenantAccount, call.Credential)
		for _, arg := range call.Args {
			assert.NotContains(t, arg, stage, "the dropped client cannot open the restored path itself")
		}
	}
	assert.Empty(t, filterPrefix(rootCommands(mock), "sh "), "no root shell redirects the archive")
}

func TestRestore_ManifestMismatchStopsBeforeDatabaseReload(t *testing.T) {
	r, mock, clients, stage := newRecordingRunner(t)
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "restore" {
			target := resticTarget(t, args)
			restoredStage := restoredStagePath(target, stage, "alice")
			require.NoError(t, os.MkdirAll(restoredStage, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(restoredStage, "db-mariadb-alice_wp.sql"), []byte("-- changed\n"), 0o600))
			body := `[{"filename":"db-mariadb-alice_wp.sql","size_bytes":1,"sha256":"deadbeef"}]`
			require.NoError(t, os.WriteFile(filepath.Join(restoredStage, "manifest.json"), []byte(body), 0o600))
		}
		return platform.CmdResult{}, nil
	}))
	mysqlCalled := false
	mock.RegisterFunc("mariadb", func(_ []string) (platform.CmdResult, error) {
		mysqlCalled = true
		return platform.CmdResult{}, nil
	})

	var progress []backup.ProgressEvent
	r.WithProgressReporter(func(evt backup.ProgressEvent) {
		progress = append(progress, evt)
	})
	step, err := r.Restore(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "tenant-secret"}},
	}, "snap-1")
	require.Error(t, err)
	assert.Equal(t, "manifest_read", step)
	assert.False(t, mysqlCalled, "database reload must not start until restored dumps pass manifest validation")
	assert.Empty(t, clients.snapshot(), "no client may read a dump that failed manifest validation")
	assert.Contains(t, progressKeys(progress), "restore:manifest_read:failed")
	_, statErr := os.Stat(filepath.Join(stage, ".restore-alice"))
	assert.True(t, os.IsNotExist(statErr), "restore staging root must be cleaned after validation failure")
}

func TestRestore_AppliesHomeAfterDatabaseReload(t *testing.T) {
	r, mock, clients, stage := newRecordingRunner(t)
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "restore" {
			target := resticTarget(t, args)
			writeRestoredDump(t, target, stage, "alice", "mariadb", "alice_wp", []byte("-- mysql dump\n"))
			restoredHome := filepath.Join(target, "home", "alice")
			require.NoError(t, os.MkdirAll(restoredHome, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(restoredHome, "index.html"), []byte("restored\n"), 0o600))
		}
		return platform.CmdResult{}, nil
	}))

	var order []string
	r.WithHomeCheckerForTest(func(_ context.Context, _ *tenantcmd.Credential, _ string) error {
		order = append(order, "home_check")
		return nil
	})
	mock.RegisterFunc("mariadb", func(_ []string) (platform.CmdResult, error) {
		order = append(order, "db_drop_create")
		return platform.CmdResult{}, nil
	})
	clients.respond = func(call clientCall, _ tenantcmd.Spec) (string, string, error) {
		if call.has("--binary-mode") {
			order = append(order, "db_reload")
		}
		return "", "", nil
	}
	r.WithHomeRestorerForTest(func(_ context.Context, _ *tenantcmd.Credential, _ string, archive io.Reader) error {
		order = append(order, "home_apply")
		_, err := io.Copy(io.Discard, archive)
		return err
	})

	var progress []backup.ProgressEvent
	r.WithProgressReporter(func(evt backup.ProgressEvent) {
		progress = append(progress, evt)
	})
	step, err := r.Restore(context.Background(), backup.TenantSpec{
		ID:        "tenant-1",
		Username:  "alice",
		HomeDir:   "/home/alice",
		Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "tenant-secret"}},
	}, "snap-1")
	require.NoError(t, err, "step=%s", step)
	assert.Equal(t, []string{"home_check", "db_drop_create", "db_reload", "home_apply"}, order)
	assert.Contains(t, progressKeys(progress), "restore:home_apply:completed")
}

func TestRestore_StopsWhenMariaDBRecreateFails(t *testing.T) {
	tests := []struct {
		name       string
		result     platform.CmdResult
		runErr     error
		wantErrMsg string
	}{
		{
			name:       "non-zero exit",
			result:     platform.CmdResult{ExitCode: 2, Stderr: "private statement\nERROR 1045 (28000): access denied"},
			wantErrMsg: "exit 2: ERROR 1045 (28000)",
		},
		{
			name:       "executor failure",
			runErr:     errors.New("client unavailable"),
			wantErrMsg: "client unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, mock, clients, stage := newRecordingRunner(t)
			mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
				if len(args) > 0 && args[0] == "restore" {
					target := resticTarget(t, args)
					writeRestoredDump(t, target, stage, "alice", "mariadb", "alice_wp", []byte("-- mariadb dump\n"))
				}
				return platform.CmdResult{}, nil
			}))
			mock.Register("mariadb", tt.result, tt.runErr)

			var progress []backup.ProgressEvent
			r.WithProgressReporter(func(evt backup.ProgressEvent) {
				progress = append(progress, evt)
			})
			step, err := r.Restore(context.Background(), backup.TenantSpec{
				ID:        "tenant-1",
				Username:  "alice",
				Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "tenant-secret"}},
			}, "snap-1")

			require.Error(t, err)
			assert.Equal(t, "db_reload", step)
			assert.NotContains(t, err.Error(), "private statement")
			assert.NotContains(t, err.Error(), "access denied")
			assert.Contains(t, err.Error(), tt.wantErrMsg)
			for _, call := range clients.snapshot() {
				assert.False(t, call.has("--binary-mode"), "dump import must not run after database recreation fails")
			}
			assert.Contains(t, progressKeys(progress), "restore:db_reload:failed")
		})
	}
}

func TestBackup_DumpFailureSurfacesAsStep(t *testing.T) {
	r, _, clients, _ := newRecordingRunner(t)
	clients.respond = func(call clientCall, _ tenantcmd.Spec) (string, string, error) {
		require.Equal(t, "mariadb-dump", call.Command)
		return "", "Access denied", errors.New("exit status 1")
	}
	var progress []backup.ProgressEvent
	r.WithProgressReporter(func(evt backup.ProgressEvent) {
		progress = append(progress, evt)
	})
	_, step, err := r.Backup(context.Background(), backup.TenantSpec{
		ID:        "tenant-2",
		Username:  "alice",
		Databases: []backup.DatabaseRef{{Name: "bob_db", Engine: "mariadb", Username: "bob_db", Password: "tenant-secret"}},
	})
	require.Error(t, err)
	assert.Equal(t, "dump", step)
	assert.Contains(t, err.Error(), "exit status 1")
	assert.NotContains(t, err.Error(), "Access denied", "client diagnostics can quote tenant data")
	assert.Contains(t, progressKeys(progress), "backup:dump:failed")
}

func TestForget_ReturnsAlreadyForgottenWhenSnapshotMissing(t *testing.T) {
	cfg, mock, stage := fixture(t)
	mock.RegisterFunc("restic", withRestoreSize(func(_ []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stderr: "no matching ID found", ExitCode: 1}, nil
	}))
	r := backup.NewRunner(cfg, mock, stage)
	already, err := r.Forget(context.Background(), "snap-deadbeef")
	require.NoError(t, err)
	assert.True(t, already)
}

func TestForget_RejectsEmptySnapshot(t *testing.T) {
	cfg, mock, stage := fixture(t)
	r := backup.NewRunner(cfg, mock, stage)
	_, err := r.Forget(context.Background(), "")
	require.Error(t, err)
}

func TestRunner_RejectsCallsWhenNotConfigured(t *testing.T) {
	cfg, mock, stage := fixture(t)
	require.NoError(t, cfg.Set(backupcfg.Settings{Enabled: false}))
	r := backup.NewRunner(cfg, mock, stage)
	_, err := r.InitRepo(context.Background())
	require.Error(t, err)
	_, _, err = r.Backup(context.Background(), backup.TenantSpec{ID: "x", Username: "y"})
	require.Error(t, err)
	_, err = r.Restore(context.Background(), backup.TenantSpec{ID: "x", Username: "y"}, "snap")
	require.Error(t, err)
	_, err = r.Forget(context.Background(), "snap")
	require.Error(t, err)
}

func progressKeys(events []backup.ProgressEvent) []string {
	out := make([]string, len(events))
	for i, event := range events {
		out[i] = event.Operation + ":" + event.Step + ":" + event.Status
	}
	return out
}

func resticTarget(t *testing.T, args []string) string {
	t.Helper()
	for i, arg := range args {
		if arg == "--target" && i+1 < len(args) {
			return args[i+1]
		}
	}
	t.Fatalf("restic restore args missing --target: %v", args)
	return ""
}

func restoredStagePath(target, stageRoot, username string) string {
	return filepath.Join(target, strings.TrimPrefix(filepath.Join(stageRoot, username), string(os.PathSeparator)))
}

func writeRestoredDump(t *testing.T, target, stageRoot, username, engine, dbName string, body []byte) {
	t.Helper()
	restoredStage := restoredStagePath(target, stageRoot, username)
	require.NoError(t, os.MkdirAll(restoredStage, 0o700))
	filename := "db-" + engine + "-" + dbName + ".sql"
	require.NoError(t, os.WriteFile(filepath.Join(restoredStage, filename), body, 0o600))
	writeTestManifest(t, restoredStage, filename)
}

func writeTestManifest(t *testing.T, dir string, filenames ...string) {
	t.Helper()
	type entry struct {
		Filename  string `json:"filename"`
		SizeBytes int64  `json:"size_bytes"`
		SHA256    string `json:"sha256"`
	}
	rows := make([]entry, 0, len(filenames))
	for _, filename := range filenames {
		path := filepath.Join(dir, filename)
		body, err := os.ReadFile(path) // #nosec G304 -- test helper controls path
		require.NoError(t, err)
		sum := sha256.Sum256(body)
		rows = append(rows, entry{
			Filename:  filename,
			SizeBytes: int64(len(body)),
			SHA256:    hex.EncodeToString(sum[:]),
		})
	}
	manifest, err := json.MarshalIndent(rows, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o600))
}

func TestResticCallsWaitForTheRepositoryLock(t *testing.T) {
	cfg, mock, stage := fixture(t)
	var calls [][]string
	probes := 0
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) == 1 && args[0] == "version" {
			probes++
			return platform.CmdResult{Stdout: "restic 0.16.4 compiled with go1.22.2 on linux/amd64\n"}, nil
		}
		calls = append(calls, args)
		return platform.CmdResult{}, nil
	}))
	r := backup.NewRunner(cfg, mock, stage)

	_, err := r.Forget(context.Background(), "snap-1")
	require.NoError(t, err)
	_, err = r.InitRepo(context.Background())
	require.NoError(t, err)

	assert.Equal(t, 1, probes, "the restic version is probed once per runner")
	require.NotEmpty(t, calls)
	for _, args := range calls {
		require.GreaterOrEqual(t, len(args), 3)
		assert.Equal(t, []string{"--retry-lock", backupcfg.ResticRetryLock}, args[1:3], "%s must wait for a prune's lock", args[0])
	}
}

// Ubuntu 22.04 and Debian 12 ship restic without --retry-lock; passing it
// there would fail every backup with an unknown flag.
func TestResticCallsOmitRetryLockOnOlderRestic(t *testing.T) {
	cfg, mock, stage := fixture(t)
	var calls [][]string
	mock.RegisterFunc("restic", withRestoreSize(func(args []string) (platform.CmdResult, error) {
		if len(args) == 1 && args[0] == "version" {
			return platform.CmdResult{Stdout: "restic 0.14.0 compiled with go1.19.8 on linux/amd64\n"}, nil
		}
		calls = append(calls, args)
		return platform.CmdResult{}, nil
	}))
	r := backup.NewRunner(cfg, mock, stage)

	_, err := r.Forget(context.Background(), "snap-1")
	require.NoError(t, err)
	// "--" ends the options, so an id that starts with "-" cannot become a
	// restic flag such as a repository-wide --keep-last.
	require.Equal(t, [][]string{{"forget", "--prune", "--", "snap-1"}}, calls)

	calls = nil
	mock.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
		if args[0] == "version" {
			return platform.CmdResult{Stdout: "restic 0.14.0 compiled with go1.19.8 on linux/amd64\n"}, nil
		}
		calls = append(calls, args)
		if args[0] == "stats" {
			return platform.CmdResult{Stdout: `{"total_size":1}`}, nil
		}
		return platform.CmdResult{}, nil
	})
	_, err = r.Restore(context.Background(), backup.TenantSpec{ID: "t1", Username: "alice", HomeDir: t.TempDir()}, "snap-1")
	require.Error(t, err, "the empty restore target holds no manifest")
	for _, args := range calls {
		if args[0] == "stats" || args[0] == "restore" {
			assert.Equal(t, []string{"--", "snap-1"}, args[len(args)-2:], "%s", args[0])
		}
	}
	require.Len(t, calls, 2, "the restore-size probe and the restore: %v", calls)
}

// withRestoreSize answers the restore-size probe Restore runs before
// restic restore, for mocks that script only the other subcommands.
func withRestoreSize(fn platform.FuncHandler) platform.FuncHandler {
	return func(args []string) (platform.CmdResult, error) {
		if len(args) > 0 && args[0] == "stats" {
			return platform.CmdResult{Stdout: `{"total_size":1024,"total_file_count":1,"snapshots_count":1}` + "\n"}, nil
		}
		return fn(args)
	}
}

// A tenant controls what its snapshot holds, including a huge sparse file.
// The restore lands on the node's own filesystem, so it must refuse before
// restic writes anything when the snapshot would not leave the reserve
// free, and keep sparse files sparse when it does run.
func TestRestoreRefusesASnapshotTheStageCannotHold(t *testing.T) {
	for _, tc := range []struct {
		name      string
		size      uint64
		free      uint64
		wantError bool
	}{
		{name: "fits", size: 10 << 20, free: 2 << 30},
		{name: "exactly the reserve", size: 1 << 30, free: 2 << 30},
		{name: "eats into the reserve", size: (1 << 30) + 1, free: 2 << 30, wantError: true},
		{name: "huge sparse file", size: 1 << 40, free: 100 << 30, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, mock, _, _ := newRecordingRunner(t)
			var restoreArgs []string
			mock.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
				switch args[0] {
				case "stats":
					assert.Equal(t, []string{"stats", "--json", "--mode", "restore-size", "--", "snap-1"}, args)
					return platform.CmdResult{Stdout: fmt.Sprintf(`{"total_size":%d,"total_file_count":3}`, tc.size)}, nil
				case "restore":
					restoreArgs = args
					return platform.CmdResult{ExitCode: 1, Stderr: "stop after restore"}, nil
				}
				return platform.CmdResult{}, nil
			})
			r.WithStageFreeBytesForTest(func(string) (uint64, error) { return tc.free, nil })

			step, err := r.Restore(context.Background(), backup.TenantSpec{ID: "tenant-1", Username: "alice"}, "snap-1")
			require.Error(t, err)
			assert.Equal(t, "restic_restore", step)
			if tc.wantError {
				assert.Nil(t, restoreArgs, "restic restore must not run")
				assert.Contains(t, err.Error(), "free")
				return
			}
			require.NotNil(t, restoreArgs)
			assert.Contains(t, restoreArgs, "--sparse")
		})
	}
}

func TestRestoreRefusesAnUnreadableRestoreSize(t *testing.T) {
	r, mock, _, _ := newRecordingRunner(t)
	mock.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
		if args[0] == "restore" {
			t.Fatal("restic restore must not run without a known size")
		}
		return platform.CmdResult{Stdout: "not json"}, nil
	})
	r.WithStageFreeBytesForTest(func(string) (uint64, error) { return 1 << 40, nil })
	step, err := r.Restore(context.Background(), backup.TenantSpec{ID: "tenant-1", Username: "alice"}, "snap-1")
	require.Error(t, err)
	assert.Equal(t, "restic_restore", step)
}

func TestWholeAndGranularRestoresShareSpaceAdmission(t *testing.T) {
	r, mock, _, _ := newRecordingRunner(t)
	started, release := make(chan struct{}), make(chan struct{})
	mock.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
		switch args[0] {
		case "stats":
			return platform.CmdResult{Stdout: `{"total_size":10}`}, nil
		case "restore":
			close(started)
			<-release
			return platform.CmdResult{ExitCode: 1}, nil
		}
		return platform.CmdResult{}, nil
	})
	r.WithStageFreeBytesForTest(func(string) (uint64, error) { return 2 << 30, nil })
	result := make(chan error, 1)
	go func() {
		_, err := r.Restore(t.Context(), backup.TenantSpec{ID: "tenant-1", Username: "alice"}, "snap-1")
		result <- err
	}()
	<-started
	cfg, granularExec, target := fixture(t)
	granularExec.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
		assert.NotEqual(t, "restore", args[0], "granular restore must wait for the whole restore")
		return platform.CmdResult{Stdout: `{"struct_type":"node","type":"file","path":"/a","size":10}`}, nil
	})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := restore.NewCLIClient(cfg, granularExec).Restore(ctx, restore.RestoreSpec{
		SnapshotID: "snap-2", Paths: []string{"/a"}, Target: target,
	})
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	close(release)
	require.Error(t, <-result)
}

// A root agent's restic reads the tenant home only through the agent's
// read-only, no-symlink view of it; everything else about the call stays.
func TestBackup_ReadsHomeThroughSourceView(t *testing.T) {
	const agent = "/usr/bin/phpanel-agent"
	r, mock, _, stage := newRecordingRunner(t)
	r.WithSourceViewForTest(agent, nil)
	var viewArgs []string
	mock.RegisterFunc(agent, func(args []string) (platform.CmdResult, error) {
		viewArgs = args
		return resticBackupOK(args[3:])
	})

	res, step, err := r.Backup(context.Background(), backup.TenantSpec{
		ID: "tenant-1", Username: "alice", HomeDir: "/home/alice/", RetentionClass: "daily",
	})
	require.NoError(t, err, "step=%s", step)
	assert.Equal(t, backupSnapshotID, res.SnapshotID)
	require.GreaterOrEqual(t, len(viewArgs), 4)
	assert.Equal(t, []string{backup.SourceViewFlag, "/home/alice", "--", "backup"}, viewArgs[:4])
	assert.Equal(t, []string{"/home/alice", filepath.Join(stage, "alice")}, viewArgs[len(viewArgs)-2:],
		"restic must name the home by the same path the view is mounted on")
	for _, call := range mock.History() {
		if call.Command == agent {
			assert.True(t, slices.Contains(call.Env, "RESTIC_PASSWORD=deadbeef-passphrase"), "the view hands restic its environment")
			continue
		}
		require.NotEmpty(t, call.Args)
		assert.NotEqual(t, "backup", call.Args[0], "restic backup must not read the home directly")
	}
}

// A backup without a home holds only the stage, which the agent owns, so it
// needs no view.
func TestBackup_WithoutHomeRunsResticDirectly(t *testing.T) {
	r, mock, _, _ := newRecordingRunner(t)
	r.WithSourceViewForTest("", errors.New("no source view on this system"))
	mock.RegisterFunc("restic", resticBackupOK)

	_, step, err := r.Backup(context.Background(), backup.TenantSpec{ID: "tenant-1", Username: "alice", RetentionClass: "daily"})
	require.NoError(t, err, "step=%s", step)
}

// A root agent that cannot build the view refuses to read the home at all.
func TestBackup_RefusesHomeWithoutSourceView(t *testing.T) {
	r, mock, _, _ := newRecordingRunner(t)
	r.WithSourceViewForTest("", errors.New("no source view on this system"))
	mock.RegisterFunc("restic", resticBackupOK)

	_, _, err := r.Backup(context.Background(), backup.TenantSpec{ID: "tenant-1", Username: "alice", HomeDir: "/home/alice", RetentionClass: "daily"})
	require.ErrorContains(t, err, "no source view on this system")
	assert.Empty(t, mock.History(), "nothing may run once the view is unavailable")
}

func TestBackup_RejectsUnsafeHomeDir(t *testing.T) {
	for _, home := range []string{"home/alice", "/", "/home", "/home/", "/etc/alice", "/home/../etc", "/srv/home/alice"} {
		t.Run(home, func(t *testing.T) {
			r, mock, clients, _ := newRecordingRunner(t)
			r.WithSourceViewForTest("/usr/bin/phpanel-agent", nil)
			_, _, err := r.Backup(context.Background(), backup.TenantSpec{
				ID: "tenant-1", Username: "alice", HomeDir: home, RetentionClass: "daily",
				Databases: []backup.DatabaseRef{{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "tenant-secret"}},
			})
			require.ErrorContains(t, err, "unsafe tenant home dir")
			assert.Empty(t, mock.History(), "restic must not run")
			assert.Empty(t, clients.snapshot(), "nothing may be dumped for a backup that cannot run")
		})
	}
}
