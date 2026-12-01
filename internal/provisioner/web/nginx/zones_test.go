package nginx_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func TestEnsureServerNamesHashRechecksUnchangedConfig(t *testing.T) {
	for _, tc := range []struct {
		name          string
		acceptedFirst bool
		result        platform.CmdResult
		execErr       error
		wantErr       error
		wantText      string
		firstChecks   int
	}{
		{
			name: "retained rejection", result: platform.CmdResult{ExitCode: 1},
			wantErr: platform.ErrServiceConfigRejected, firstChecks: 2,
		},
		{
			name: "validator unavailable", execErr: os.ErrNotExist,
			wantErr: os.ErrNotExist, firstChecks: 1,
		},
		{
			name: "validator interrupted", result: platform.CmdResult{ExitCode: -1},
			wantText: "interrupted", firstChecks: 1,
		},
		{
			name: "validation canceled", execErr: context.Canceled,
			wantErr: context.Canceled, firstChecks: 1,
		},
		{
			name: "previously accepted config", acceptedFirst: true,
			result:  platform.CmdResult{ExitCode: 1},
			wantErr: platform.ErrServiceConfigRejected, firstChecks: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			confDir := t.TempDir()
			path := filepath.Join(confDir, nginx.ServerNamesHashFile)
			executor := platform.NewMockExecutor()
			checks := 0
			accept := tc.acceptedFirst
			executor.RegisterFunc("nginx", func(args []string) (platform.CmdResult, error) {
				assert.Equal(t, []string{"-t"}, args)
				checks++
				if accept {
					return platform.CmdResult{}, nil
				}
				return tc.result, tc.execErr
			})
			plat := platform.NewDebianProvider("debian", "13", executor)
			err := nginx.EnsureServerNamesHash(t.Context(), plat, confDir)
			if tc.acceptedFirst {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
			require.Equal(t, tc.firstChecks, checks)
			before, err := os.Stat(path)
			require.NoError(t, err)

			accept = false
			err = nginx.EnsureServerNamesHash(t.Context(), plat, confDir)
			require.Error(t, err)
			if tc.wantErr != nil {
				assert.ErrorIs(t, err, tc.wantErr)
			} else {
				assert.ErrorContains(t, err, tc.wantText)
			}
			assert.NotErrorIs(t, err, nginx.ErrConfigReverted)
			assert.Equal(t, tc.firstChecks+1, checks)

			accept = true
			require.NoError(t, nginx.EnsureServerNamesHash(t.Context(), plat, confDir))
			assert.Equal(t, tc.firstChecks+2, checks)
			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after), "validation must not republish unchanged config")
			assert.Equal(t, before.ModTime(), after.ModTime())
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, nginx.ServerNamesHashConfig, string(data))
		})
	}
}
