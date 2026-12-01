package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/runtime"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
)

// A pre-drop direct PHP master created its error log as root. The next
// tenant-owned master must be able to create a fresh log without losing the
// old log or granting the tenant access to a root-owned inode.
func TestDirectPHPProvisionArchivesRootOwnedLog(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to reproduce an upgrade from a root-run PHP master")
	}
	for _, sandboxed := range []bool{false, true} {
		name := "direct"
		if sandboxed {
			name = "jailed"
		}
		t.Run(name, func(t *testing.T) {
			dir := shortTempDir(t)
			require.NoError(t, os.Chmod(dir, 0o755))
			tenant := multiPHPTenant(t, dir)
			require.NoError(t, os.Chown(tenant.HomeDir, tenant.UID, tenant.GID))
			logDir := filepath.Join(tenant.HomeDir, "logs")
			require.NoError(t, os.Mkdir(logDir, 0o700))
			require.NoError(t, os.Chown(logDir, tenant.UID, tenant.GID))
			logPath := provisioner.PHPFPMLogPath(tenant.HomeDir)
			require.NoError(t, os.WriteFile(logPath, []byte("legacy log\n"), 0o600))
			original, err := os.Stat(logPath)
			require.NoError(t, err)
			// Even a second hard link must retain the root inode's owner,
			// permissions and contents: migration must not chown it in place.
			outside := filepath.Join(dir, "root-only")
			require.NoError(t, os.Link(logPath, outside))
			launcher := runtime.NewFakeLauncher()
			launcher.SetSandboxed(sandboxed)
			p := runtime.NewProvisioner(multiPHPDefs(), sharedSocketDir(t, dir), filepath.Join(dir, "runtime"),
				filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })

			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			archives, err := filepath.Glob(filepath.Join(logDir, ".php-fpm.log.root-*"))
			require.NoError(t, err)
			if sandboxed {
				assert.Empty(t, archives, "jail launches do not need the direct-launch migration")
				assert.FileExists(t, logPath)
				return
			}
			require.Len(t, archives, 1)
			archived, err := os.Stat(archives[0])
			require.NoError(t, err)
			assert.True(t, os.SameFile(original, archived), "archive the old log without copying or truncating it")
			assert.Equal(t, uint32(0), archived.Sys().(*syscall.Stat_t).Uid)
			assert.Equal(t, os.FileMode(0o600), archived.Mode().Perm())

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			proc, err := runtime.NewDirectLauncher().Start(ctx, runtime.LaunchRequest{
				Command: []string{"/bin/sh", "-c", "printf 'fresh log\\n' >> logs/php-fpm.log"},
				Dir:     tenant.HomeDir,
				Tenant:  &tenantcmd.Credential{UID: tenant.UID, GID: tenant.GID},
			})
			require.NoError(t, err)
			require.NoError(t, proc.Wait(), "the tenant must be able to open the next log")
			fresh, err := os.Stat(logPath)
			require.NoError(t, err)
			assert.Equal(t, tenant.UID, int(fresh.Sys().(*syscall.Stat_t).Uid))
			assert.False(t, os.SameFile(original, fresh))
			body, err := os.ReadFile(outside)
			require.NoError(t, err)
			assert.Equal(t, "legacy log\n", string(body))

			_, err = p.Provision(context.Background(), tenant)
			require.NoError(t, err)
			assert.Equal(t, 1, launcher.Launches(), "migration must converge without another restart")
			current, err := os.Stat(logPath)
			require.NoError(t, err)
			assert.True(t, os.SameFile(fresh, current))
		})
	}
}

func TestDirectPHPLogMigrationDoesNotOpenTenantEntries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires a root agent to exercise the direct-launch log migration")
	}
	for _, kind := range []string{"tenant file", "symlink", "fifo", "directory", "logs symlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := shortTempDir(t)
			tenant := multiPHPTenant(t, dir)
			logDir := filepath.Join(tenant.HomeDir, "logs")
			outside := filepath.Join(dir, "outside")
			require.NoError(t, os.Mkdir(outside, 0o700))
			secret := filepath.Join(outside, "php-fpm.log")
			require.NoError(t, os.WriteFile(secret, []byte("root only"), 0o600))
			originalSecret, err := os.Stat(secret)
			require.NoError(t, err)
			if kind == "logs symlink" {
				require.NoError(t, os.Symlink(outside, logDir))
			} else {
				require.NoError(t, os.Mkdir(logDir, 0o700))
			}
			logPath := provisioner.PHPFPMLogPath(tenant.HomeDir)
			switch kind {
			case "tenant file":
				require.NoError(t, os.WriteFile(logPath, []byte("tenant log"), 0o600))
				require.NoError(t, os.Chown(logPath, tenant.UID, tenant.GID))
			case "symlink":
				require.NoError(t, os.Symlink(secret, logPath))
			case "fifo":
				require.NoError(t, unix.Mkfifo(logPath, 0o600))
			case "directory":
				require.NoError(t, os.Mkdir(logPath, 0o700))
			}
			original, err := os.Lstat(logPath)
			require.NoError(t, err)
			launcher := runtime.NewFakeLauncher()
			p := runtime.NewProvisioner(multiPHPDefs(), sharedSocketDir(t, dir), filepath.Join(dir, "runtime"),
				filepath.Join(dir, "cgroup"), "", nil, launcher, nil)
			t.Cleanup(func() { _, err := p.Deprovision(context.Background(), tenant); require.NoError(t, err) })

			_, err = p.Provision(context.Background(), tenant)
			if kind == "logs symlink" {
				require.ErrorContains(t, err, "log")
				assert.Zero(t, launcher.Launches())
			} else {
				require.NoError(t, err)
			}
			current, err := os.Lstat(logPath)
			require.NoError(t, err)
			assert.True(t, os.SameFile(original, current))
			assert.Equal(t, original.Mode(), current.Mode())
			currentSecret, err := os.Stat(secret)
			require.NoError(t, err)
			assert.True(t, os.SameFile(originalSecret, currentSecret))
			body, err := os.ReadFile(secret)
			require.NoError(t, err)
			assert.Equal(t, "root only", string(body))
			archives, err := filepath.Glob(filepath.Join(logDir, ".php-fpm.log.root-*"))
			require.NoError(t, err)
			assert.Empty(t, archives)
		})
	}
}
