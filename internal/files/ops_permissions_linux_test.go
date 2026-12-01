package files

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestWorkerChmodWithoutReadPermission(t *testing.T) {
	env := newWorkerTestEnv(t)
	tenant, err := env.service.resolver.Resolve(env.tenantID)
	require.NoError(t, err)
	for _, kind := range []string{"file", "directory", "fifo", "home", "empty home path"} {
		t.Run(kind, func(t *testing.T) {
			rel := kind
			target := filepath.Join(env.home, rel)
			switch kind {
			case "file":
				require.NoError(t, os.WriteFile(target, []byte("kept"), 0o600))
			case "directory":
				require.NoError(t, os.Mkdir(target, 0o700))
			case "fifo":
				require.NoError(t, unix.Mkfifo(target, 0o600))
			case "home":
				rel, target = ".", env.home
			case "empty home path":
				rel, target = "", env.home
			}
			if os.Geteuid() == 0 {
				require.NoError(t, os.Chown(target, tenant.UID, tenant.GID))
			}
			require.NoError(t, os.Chmod(target, 0))
			t.Cleanup(func() { require.NoError(t, os.Chmod(target, 0o700)) })
			require.NoError(t, env.worker.Chmod(t.Context(), tenant, rel, 0o700))
			info, err := os.Stat(target)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
		})
	}
}

func TestWorkerOperationsThroughSearchableDirectories(t *testing.T) {
	env := newWorkerTestEnv(t)
	tenant, err := env.service.resolver.Resolve(env.tenantID)
	require.NoError(t, err)
	for _, op := range []string{"stat", "mkdir", "move", "delete", "delete empty", "browse", "chmod"} {
		t.Run(op, func(t *testing.T) {
			dir := filepath.Join(env.home, op)
			require.NoError(t, os.MkdirAll(filepath.Join(dir, "child"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(dir, "child", "data"), []byte("data"), 0o600))
			for _, name := range []string{dir, filepath.Join(dir, "child"), filepath.Join(dir, "child", "data")} {
				if os.Geteuid() == 0 {
					require.NoError(t, os.Chown(name, tenant.UID, tenant.GID))
				}
			}
			require.NoError(t, os.Chmod(dir, 0o300))
			t.Cleanup(func() { require.NoError(t, os.Chmod(dir, 0o700)) })
			switch op {
			case "stat":
				entry, err := env.worker.Stat(t.Context(), tenant, op+"/child/data")
				require.NoError(t, err)
				assert.Equal(t, int64(4), entry.Size)
			case "mkdir":
				require.NoError(t, env.worker.Mkdir(t.Context(), tenant, op+"/new", 0o100))
				require.NoError(t, env.worker.Mkdir(t.Context(), tenant, op+"/new", 0o100))
				t.Cleanup(func() { require.NoError(t, os.Chmod(filepath.Join(dir, "new"), 0o700)) })
			case "move":
				require.NoError(t, env.worker.Move(t.Context(), tenant, op+"/child/data", op+"/moved"))
			case "delete":
				require.NoError(t, env.worker.Delete(t.Context(), tenant, op+"/child/data"))
			case "delete empty":
				require.NoError(t, os.Remove(filepath.Join(dir, "child", "data")))
				require.NoError(t, os.Chmod(filepath.Join(dir, "child"), 0))
				t.Cleanup(func() {
					err := os.Chmod(filepath.Join(dir, "child"), 0o700)
					if !os.IsNotExist(err) {
						require.NoError(t, err)
					}
				})
				require.NoError(t, env.worker.Delete(t.Context(), tenant, op+"/child"))
			case "browse":
				entries, err := env.worker.Browse(t.Context(), tenant, op+"/child")
				require.NoError(t, err)
				require.Len(t, entries, 1)
				assert.Equal(t, "data", entries[0].Name)
			case "chmod":
				require.NoError(t, env.worker.Chmod(t.Context(), tenant, op+"/child/data", 0o400))
			}
		})
	}
}
