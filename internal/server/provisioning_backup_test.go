package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/backup"
	"github.com/pidginhost/phpanel-server-agent/internal/backup/restore"
	"github.com/pidginhost/phpanel-server-agent/internal/backupcfg"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type recordingBackupExec struct {
	commands []platform.CmdRecord
}

func (e *recordingBackupExec) Run(ctx context.Context, command string, args ...string) (platform.CmdResult, error) {
	return e.RunEnv(ctx, nil, command, args...)
}

func (e *recordingBackupExec) RunEnv(_ context.Context, env []string, command string, args ...string) (platform.CmdResult, error) {
	e.commands = append(e.commands, platform.CmdRecord{
		Command: command,
		Args:    append([]string(nil), args...),
		Env:     append([]string(nil), env...),
	})
	return platform.CmdResult{Stdout: "{}\n", ExitCode: 0}, nil
}

type blockingBackupRunner struct {
	backupStarted     chan struct{}
	allowBackupReturn chan struct{}
	restoreEntered    chan struct{}
}

func (r *blockingBackupRunner) InitRepo(context.Context) (bool, error) {
	return false, nil
}

func (r *blockingBackupRunner) Backup(ctx context.Context, _ backup.TenantSpec) (*backup.Result, string, error) {
	close(r.backupStarted)
	select {
	case <-r.allowBackupReturn:
		return &backup.Result{SnapshotID: "snap-1", Bytes: 1, SHA256: "sha"}, "", nil
	case <-ctx.Done():
		return nil, "test_wait", ctx.Err()
	}
}

func (r *blockingBackupRunner) Restore(context.Context, backup.TenantSpec, string) (string, error) {
	close(r.restoreEntered)
	return "", nil
}

func (r *blockingBackupRunner) Forget(context.Context, string) (bool, error) {
	return false, nil
}

func testBackupStore(t *testing.T) *backupcfg.Store {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent-key.pem")
	machineIDPath := filepath.Join(dir, "machine-id")
	require.NoError(t, os.WriteFile(keyPath, []byte("test-agent-key-material-for-backup-config"), 0o600))
	require.NoError(t, os.WriteFile(machineIDPath, []byte("test-machine-id\n"), 0o644))

	store, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key"), LegacyAgentKey: keyPath, LegacyMachineID: machineIDPath})
	require.NoError(t, err)
	bs, err := backupcfg.Open(store, enc)
	require.NoError(t, err)
	return bs
}

func TestSetBackupConfigCarriesStoredFields(t *testing.T) {
	bs := testBackupStore(t)
	svc := newProvisioningService(nil, nil, nil).withBackupStore(bs)
	ctx := context.Background()

	_, err := svc.SetBackupConfig(ctx, &agentv1.SetBackupConfigRequest{
		Enabled:        true,
		S3Endpoint:     "https://s3.wasabisys.com",
		S3Bucket:       "phpanel-backups",
		S3Region:       "us-east-1",
		S3AccessKey:    "access-key",
		S3SecretKey:    "secret-key",
		RepoUrl:        "s3:s3.wasabisys.com/phpanel-backups/node-1",
		RepoPassphrase: "repo-passphrase",
	})
	require.NoError(t, err)

	_, err = svc.SetBackupConfig(ctx, &agentv1.SetBackupConfigRequest{Enabled: false})
	require.NoError(t, err)
	disabled := bs.Get()
	assert.False(t, disabled.Enabled)
	assert.Equal(t, "https://s3.wasabisys.com", disabled.S3Endpoint)
	assert.Equal(t, "phpanel-backups", disabled.S3Bucket)
	assert.Equal(t, "access-key", disabled.S3AccessKey)
	assert.Equal(t, "secret-key", disabled.S3SecretKey)
	assert.Equal(t, "s3:s3.wasabisys.com/phpanel-backups/node-1", disabled.RepoURL)
	assert.Equal(t, "repo-passphrase", disabled.RepoPassphrase)

	_, err = svc.SetBackupConfig(ctx, &agentv1.SetBackupConfigRequest{Enabled: true})
	require.NoError(t, err)
	enabled := bs.Get()
	assert.True(t, enabled.Enabled)
	assert.Equal(t, disabled.S3Endpoint, enabled.S3Endpoint)
	assert.Equal(t, disabled.S3Bucket, enabled.S3Bucket)
	assert.Equal(t, disabled.S3AccessKey, enabled.S3AccessKey)
	assert.Equal(t, disabled.S3SecretKey, enabled.S3SecretKey)
	assert.Equal(t, disabled.RepoURL, enabled.RepoURL)
	assert.Equal(t, disabled.RepoPassphrase, enabled.RepoPassphrase)
}

func TestSetBackupConfigRejectsFreshEnabledWithoutRepo(t *testing.T) {
	bs := testBackupStore(t)
	svc := newProvisioningService(nil, nil, nil).withBackupStore(bs)

	_, err := svc.SetBackupConfig(context.Background(), &agentv1.SetBackupConfigRequest{Enabled: true})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestRestoreTenantRejectsActiveTenantBeforeRestic(t *testing.T) {
	bs := testBackupStore(t)
	require.NoError(t, bs.Set(backupcfg.Settings{
		Enabled:        true,
		RepoURL:        "s3:https://s3.test/phpanel/node-1",
		RepoPassphrase: "passphrase",
	}))

	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "tenant-1",
			Username: "alice",
			Status:   "active",
		}},
	}))

	exec := &recordingBackupExec{}
	runner := backup.NewRunner(bs, exec, t.TempDir())
	svc := newProvisioningService(nil, store, nil).withBackupRunner(runner)

	res, err := svc.RestoreTenant(context.Background(), &agentv1.RestoreTenantRequest{
		TenantId:   "tenant-1",
		Username:   "alice",
		SnapshotId: testSnapshotID,
	})
	require.Error(t, err)
	assert.Nil(t, res)
	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.Contains(t, err.Error(), "suspended")
	assert.Empty(t, exec.commands, "restore precondition must be enforced before restic runs")
}

func TestBackupAndRestoreForSameTenantAreSerialized(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "tenant-1",
			Username: "alice",
			Status:   "suspended",
		}},
	}))

	runner := &blockingBackupRunner{
		backupStarted:     make(chan struct{}),
		allowBackupReturn: make(chan struct{}),
		restoreEntered:    make(chan struct{}),
	}
	svc := newProvisioningService(nil, store, nil).withBackupRunner(runner).withRestoreClient(tenantSnapshots(), nil, nil)

	backupDone := make(chan error, 1)
	go func() {
		res, err := svc.BackupTenant(context.Background(), &agentv1.BackupTenantRequest{
			TenantId:       "tenant-1",
			Username:       "alice",
			RetentionClass: "daily",
			CatalogId:      "catalog-1",
		})
		if err != nil {
			backupDone <- err
			return
		}
		if !res.GetSuccess() {
			backupDone <- assert.AnError
			return
		}
		backupDone <- nil
	}()

	select {
	case <-runner.backupStarted:
	case <-time.After(time.Second):
		t.Fatal("backup runner was not entered")
	}

	restoreDone := make(chan error, 1)
	go func() {
		_, err := svc.RestoreTenant(context.Background(), &agentv1.RestoreTenantRequest{
			TenantId:   "tenant-1",
			Username:   "alice",
			SnapshotId: testSnapshotID,
		})
		restoreDone <- err
	}()

	select {
	case <-runner.restoreEntered:
		close(runner.allowBackupReturn)
		require.NoError(t, <-backupDone)
		t.Fatal("restore runner entered before same-tenant backup completed")
	case <-time.After(50 * time.Millisecond):
	}

	close(runner.allowBackupReturn)
	require.NoError(t, <-backupDone)

	select {
	case <-runner.restoreEntered:
	case <-time.After(time.Second):
		t.Fatal("restore runner did not start after backup completed")
	}
	require.NoError(t, <-restoreDone)
}

// capturingBackupRunner records the spec a handler hands the runner.
type capturingBackupRunner struct {
	backups          []backup.TenantSpec
	restores         []backup.TenantSpec
	restoreSnapshots []string
	forgets          []string
}

func (r *capturingBackupRunner) InitRepo(context.Context) (bool, error) { return false, nil }

func (r *capturingBackupRunner) Backup(_ context.Context, spec backup.TenantSpec) (*backup.Result, string, error) {
	r.backups = append(r.backups, spec)
	return &backup.Result{SnapshotID: "snap-1"}, "", nil
}

func (r *capturingBackupRunner) Restore(_ context.Context, spec backup.TenantSpec, snapshotID string) (string, error) {
	r.restores = append(r.restores, spec)
	r.restoreSnapshots = append(r.restoreSnapshots, snapshotID)
	return "", nil
}

func (r *capturingBackupRunner) Forget(_ context.Context, snapshotID string) (bool, error) {
	r.forgets = append(r.forgets, snapshotID)
	return false, nil
}

func backupTestState(t *testing.T) *state.Store {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "tenant-1",
			Username: "alice",
			Status:   "suspended",
			Databases: []*agentv1.Database{
				{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "wp-secret"},
				{Name: "alice_pg", Engine: "postgresql", Username: "alice_pg", Password: "pg-secret"},
			},
		}},
	}))
	return store
}

// TestBackupSpecCarriesEachDatabaseLogin: the runner's clients run as the
// tenant with each database's own login, never with server-side root auth, so
// the handler must hand over the cached credentials from desired state.
func TestBackupSpecCarriesEachDatabaseLogin(t *testing.T) {
	for _, tc := range []struct {
		name      string
		requested string
	}{
		{name: "omitted username"},
		{name: "matching username", requested: "alice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &capturingBackupRunner{}
			svc := newProvisioningService(nil, backupTestState(t), nil).withBackupRunner(runner).withRestoreClient(tenantSnapshots(), nil, nil)

			res, err := svc.BackupTenant(context.Background(), &agentv1.BackupTenantRequest{TenantId: "tenant-1", Username: tc.requested})
			require.NoError(t, err)
			assert.True(t, res.GetSuccess())
			restored, err := svc.RestoreTenant(context.Background(), &agentv1.RestoreTenantRequest{TenantId: "tenant-1", Username: tc.requested, SnapshotId: testSnapshotID})
			require.NoError(t, err)
			assert.True(t, restored.GetSuccess())

			want := backup.TenantSpec{
				ID:       "tenant-1",
				Username: "alice",
				HomeDir:  "/home/alice",
				Databases: []backup.DatabaseRef{
					{Name: "alice_wp", Engine: "mariadb", Username: "alice_wp", Password: "wp-secret"},
					{Name: "alice_pg", Engine: "postgresql", Username: "alice_pg", Password: "pg-secret"},
				},
			}
			assert.Equal(t, []backup.TenantSpec{want}, runner.backups)
			assert.Equal(t, []backup.TenantSpec{want}, runner.restores)
		})
	}
}

// TestBackupRefusesAnotherTenantsAccount: the username picks the system
// account the database clients run as and the home a restore replaces, so a
// request cannot point a tenant's snapshot at a different account.
func TestBackupRefusesAnotherTenantsAccount(t *testing.T) {
	runner := &capturingBackupRunner{}
	svc := newProvisioningService(nil, backupTestState(t), nil).withBackupRunner(runner)

	_, err := svc.BackupTenant(context.Background(), &agentv1.BackupTenantRequest{TenantId: "tenant-1", Username: "bob"})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = svc.RestoreTenant(context.Background(), &agentv1.RestoreTenantRequest{TenantId: "tenant-1", Username: "bob", SnapshotId: testSnapshotID})
	require.Error(t, err)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Empty(t, runner.backups)
	assert.Empty(t, runner.restores)
}

// TestBackupNeverTakesTheAccountFromTheRequest: the account picks the home a
// restore replaces. A tenant stored without one, or with a name the agent
// would refuse for a tenant, must not fall back to whatever the request
// names, which could be another tenant's account.
func TestBackupNeverTakesTheAccountFromTheRequest(t *testing.T) {
	for _, stored := range []string{"", "root", "../bob", platform.ClusterImportAccount, strings.Repeat("a", 33)} {
		t.Run(stored, func(t *testing.T) {
			store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
				Tenants: []*agentv1.Tenant{{Id: "tenant-1", Username: stored, Status: "suspended"}},
			}))
			runner := &capturingBackupRunner{}
			svc := newProvisioningService(nil, store, nil).withBackupRunner(runner)

			for _, requested := range []string{"", "bob", stored} {
				_, err = svc.BackupTenant(context.Background(), &agentv1.BackupTenantRequest{TenantId: "tenant-1", Username: requested})
				require.Error(t, err, "backup naming %q", requested)
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
				_, err = svc.RestoreTenant(context.Background(), &agentv1.RestoreTenantRequest{TenantId: "tenant-1", Username: requested, SnapshotId: testSnapshotID})
				require.Error(t, err, "restore naming %q", requested)
				assert.Equal(t, codes.InvalidArgument, status.Code(err))
			}
			assert.Empty(t, runner.backups)
			assert.Empty(t, runner.restores)
		})
	}
}

// testSnapshotID is a full restic snapshot id, the only form RestoreTenant
// and ForgetBackup accept.
const testSnapshotID = "4f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8"

// tenantSnapshots lists testSnapshotID as tenant-1's own snapshot.
func tenantSnapshots() *fakeRestoreClient {
	return &fakeRestoreClient{listResp: []restore.Snapshot{{ID: testSnapshotID[:8], FullID: testSnapshotID, Tags: []string{"tenant=tenant-1"}}}}
}

// TestSnapshotRPCsRequireFullTenantSnapshotIDs covers the snapshot ids
// RestoreTenant and ForgetBackup hand to restic. A short prefix can match
// another tenant's snapshot, and an id that starts with "-" is parsed as a
// restic option: "--keep-last=1" turns forget --prune into a repository-wide
// retention sweep. RestoreTenant must also refuse a snapshot that is not
// tagged for the tenant.
func TestSnapshotRPCsRequireFullTenantSnapshotIDs(t *testing.T) {
	for _, id := range []string{"snap-1", testSnapshotID[:8], "--keep-last=1", "-" + testSnapshotID[1:], strings.ToUpper(testSnapshotID)} {
		runner := &capturingBackupRunner{}
		svc := newProvisioningService(nil, backupTestState(t), nil).withBackupRunner(runner).
			withRestoreClient(tenantSnapshots(), nil, nil)
		_, err := svc.RestoreTenant(context.Background(), &agentv1.RestoreTenantRequest{TenantId: "tenant-1", SnapshotId: id})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "restore %q", id)
		_, err = svc.ForgetBackup(context.Background(), &agentv1.ForgetBackupRequest{SnapshotId: id})
		assert.Equal(t, codes.InvalidArgument, status.Code(err), "forget %q", id)
		assert.Empty(t, runner.restores)
		assert.Empty(t, runner.forgets)
	}

	foreign := &fakeRestoreClient{listResp: []restore.Snapshot{{ID: testSnapshotID[:8], FullID: testSnapshotID, Tags: []string{"tenant=tenant-2"}}}}
	runner := &capturingBackupRunner{}
	svc := newProvisioningService(nil, backupTestState(t), nil).withBackupRunner(runner).withRestoreClient(foreign, nil, nil)
	_, err := svc.RestoreTenant(context.Background(), &agentv1.RestoreTenantRequest{TenantId: "tenant-1", SnapshotId: testSnapshotID})
	assert.Equal(t, codes.NotFound, status.Code(err), "another tenant's snapshot")
	assert.Empty(t, runner.restores)

	svc = newProvisioningService(nil, backupTestState(t), nil).withBackupRunner(runner).withRestoreClient(tenantSnapshots(), nil, nil)
	res, err := svc.RestoreTenant(context.Background(), &agentv1.RestoreTenantRequest{TenantId: "tenant-1", SnapshotId: testSnapshotID})
	require.NoError(t, err)
	assert.True(t, res.GetSuccess())
	assert.Equal(t, []string{testSnapshotID}, runner.restoreSnapshots)
}
