package nginx_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/web/nginx"
)

func TestConfigChangeRevertsOnlyRejectedConfig(t *testing.T) {
	for _, provider := range []struct {
		name string
		new  func(platform.Executor) platform.Platform
	}{
		{"debian", func(e platform.Executor) platform.Platform { return platform.NewDebianProvider("debian", "13", e) }},
		{"rhel", func(e platform.Executor) platform.Platform { return platform.NewRHELProvider("almalinux", "10", e) }},
	} {
		t.Run(provider.name, func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				firstExit  int
				firstErr   error
				secondExit int
				secondErr  error
				cancelAt   int
				want       string
				checks     int
				reverted   bool
			}{
				{name: "accepted", want: "new", checks: 1},
				{name: "rejected", firstExit: 1, want: "old", checks: 2, reverted: true},
				{name: "both rejected", firstExit: 1, secondExit: 1, want: "new", checks: 2},
				{name: "cannot start", firstErr: os.ErrNotExist, want: "new", checks: 1},
				{name: "interrupted", firstExit: -1, want: "new", checks: 1},
				{name: "cancelled check", firstExit: -1, cancelAt: 1, want: "new", checks: 1},
				{name: "unavailable recheck", firstExit: 1, secondErr: os.ErrNotExist, want: "old", checks: 2, reverted: true},
				{name: "interrupted recheck", firstExit: 1, secondExit: -1, want: "old", checks: 2, reverted: true},
				{name: "cancelled recheck", firstExit: 1, secondExit: -1, cancelAt: 2, want: "old", checks: 2, reverted: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					path := filepath.Join(t.TempDir(), "site.conf")
					require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
					change := nginx.NewConfigChange()
					changed, err := change.Write(path, []byte("new"), 0o644)
					require.NoError(t, err)
					require.True(t, changed)
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					checks := 0
					exec := platform.NewMockExecutor()
					exec.RegisterFunc("nginx", func([]string) (platform.CmdResult, error) {
						checks++
						if checks == tc.cancelAt {
							cancel()
						}
						if checks == 1 {
							return platform.CmdResult{ExitCode: tc.firstExit}, tc.firstErr
						}
						return platform.CmdResult{ExitCode: tc.secondExit}, tc.secondErr
					})

					err = change.Validate(ctx, provider.new(exec))
					if tc.name == "accepted" {
						require.NoError(t, err)
					} else {
						require.Error(t, err)
					}
					assert.Equal(t, tc.reverted, errors.Is(err, nginx.ErrConfigReverted))
					if tc.cancelAt != 0 {
						assert.ErrorIs(t, err, context.Canceled)
					}
					if tc.secondErr != nil {
						assert.ErrorIs(t, err, tc.secondErr)
					}
					assert.Equal(t, tc.checks, checks)
					content, readErr := os.ReadFile(path)
					require.NoError(t, readErr)
					assert.Equal(t, tc.want, string(content))
				})
			}
		})
	}
}
