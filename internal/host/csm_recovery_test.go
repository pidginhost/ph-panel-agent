package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
)

func TestCSMFailedRehashNeverStartsService(t *testing.T) {
	for _, capable := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "missing baseline"}[capable], func(t *testing.T) {
			var calls []string
			run := func(_ context.Context, argv, _ []string) ([]byte, error) {
				calls = append(calls, strings.Join(argv, " "))
				if argv[0] == csmBinaryPath {
					switch argv[1] {
					case "capabilities":
						if capable {
							return []byte(csmFragmentRehashCapability), nil
						}
					case "rehash":
						if len(argv) > 2 {
							return nil, exitStatus(5)
						}
						return []byte("cannot save baseline"), exitStatus(1)
					}
				}
				return nil, nil
			}
			err := reconcileCSMService(context.Background(), csmChanges{runtimeConfig: true}, csmSecrets{}, run)
			require.ErrorContains(t, err, "rehash")
			for _, call := range calls {
				assert.NotContains(t, call, "systemctl")
			}
		})
	}
}

func TestCSMFailedUpdateRemainsPending(t *testing.T) {
	for _, fail := range []string{"validate", "rehash", "restart"} {
		t.Run(fail, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "10-phpanel-runtime.yaml")
			var calls []string
			run := func(_ context.Context, argv, _ []string) ([]byte, error) {
				calls = append(calls, strings.Join(argv, " "))
				if argv[1] == "capabilities" {
					return []byte(csmFragmentRehashCapability), nil
				}
				if argv[1] == fail {
					return nil, exitStatus(4)
				}
				return nil, nil
			}
			for attempt := range 2 {
				changed, err := writeTestCSMRuntimeConfigTo(&config.Config{}, csmSecrets{WebUIAdminToken: "fixture"}, "node", nil, nil, path)
				require.NoError(t, err)
				require.True(t, changed, "attempt %d must retain unfinished work", attempt)
				err = reconcileCSMService(context.Background(), csmChanges{runtimeConfig: changed}, csmSecrets{}, run)
				require.Error(t, err)
				if fail != "restart" {
					assert.NotContains(t, strings.Join(calls, "\n"), "systemctl")
				}
			}
			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
		})
	}
}

func TestCSMManagedWriteRecovery(t *testing.T) {
	for _, tc := range []struct {
		name              string
		interrupt, tamper bool
	}{
		{name: "successful update"},
		{name: "interrupted before publication", interrupt: true},
		{name: "pending content changed", tamper: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "managed.yaml")
			body := []byte("desired config")
			if tc.interrupt {
				require.NoError(t, os.WriteFile(path+".pending", []byte("pending\n"), 0600))
			}
			changed, err := writeCSMManagedFile(path, body, 0600)
			require.NoError(t, err)
			require.True(t, changed)
			if tc.tamper {
				require.NoError(t, os.WriteFile(path, []byte("unexpected content"), 0600))
			}
			changed, err = writeCSMManagedFile(path, body, 0600)
			require.NoError(t, err)
			assert.True(t, changed)
			assert.Equal(t, string(body), readFileString(t, path))
			require.NoError(t, completeCSMWrites(path))
			changed, err = writeCSMManagedFile(path, body, 0600)
			require.NoError(t, err)
			assert.False(t, changed, "completed work is a no-op")
		})
	}
}

func TestCSMManagedWriteRequiresPendingRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed.yaml")
	require.NoError(t, os.WriteFile(path, []byte("previous"), 0600))
	require.NoError(t, os.Mkdir(path+".pending", 0700))
	_, err := writeCSMManagedFile(path, []byte("next"), 0600)
	require.Error(t, err)
	assert.Equal(t, "previous", readFileString(t, path))
}
