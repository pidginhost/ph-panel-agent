package backup_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/backup"
	"github.com/pidginhost/phpanel-server-agent/internal/backupcfg"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestResticS3E2E_InitBackupRestoreForget(t *testing.T) {
	if os.Getenv("PHPANEL_BACKUP_S3_E2E") != "1" {
		t.Skip("set PHPANEL_BACKUP_S3_E2E=1 with a disposable S3-compatible restic repo to run")
	}

	repoURL := requireBackupE2EEnv(t, "PHPANEL_BACKUP_S3_REPO")
	passphrase := requireBackupE2EEnv(t, "PHPANEL_BACKUP_S3_RESTIC_PASSWORD")
	accessKey := requireBackupE2EEnv(t, "PHPANEL_BACKUP_S3_ACCESS_KEY")
	secretKey := requireBackupE2EEnv(t, "PHPANEL_BACKUP_S3_SECRET_KEY")

	cfg, _, stage := fixture(t)
	require.NoError(t, cfg.Set(backupcfg.Settings{
		Enabled:        true,
		S3Endpoint:     os.Getenv("PHPANEL_BACKUP_S3_ENDPOINT"),
		S3Bucket:       os.Getenv("PHPANEL_BACKUP_S3_BUCKET"),
		S3Region:       os.Getenv("PHPANEL_BACKUP_S3_REGION"),
		S3AccessKey:    accessKey,
		S3SecretKey:    secretKey,
		RepoURL:        repoURL,
		RepoPassphrase: passphrase,
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	r := backup.NewRunner(cfg, platform.NewRealExecutor(), stage)
	_, err := r.InitRepo(ctx)
	require.NoError(t, err)

	suffix := time.Now().UTC().Format("20060102T150405.000000000")
	tenant := backup.TenantSpec{
		ID:             "tenant-s3-e2e-" + suffix,
		Username:       "s3e2e-" + suffix,
		RetentionClass: "daily",
		CatalogID:      "catalog-s3-e2e-" + suffix,
	}
	res, step, err := r.Backup(ctx, tenant)
	require.NoError(t, err, "step=%s", step)
	require.NotNil(t, res)
	require.NotEmpty(t, res.SnapshotID)

	step, err = r.Restore(ctx, tenant, res.SnapshotID)
	require.NoError(t, err, "step=%s", step)

	_, err = r.Forget(ctx, res.SnapshotID)
	require.NoError(t, err)
}

func requireBackupE2EEnv(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required when PHPANEL_BACKUP_S3_E2E=1", name)
	}
	return value
}
