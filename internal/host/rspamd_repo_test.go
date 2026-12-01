package host

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/config"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
)

func TestEnsureRspamdRepoDownloadsRHELStableRepo(t *testing.T) {
	var calls []string
	restoreCmd := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	})
	defer restoreCmd()
	restorePath := stubRspamdYumRepoPath(t, t.TempDir()+"/rspamd.repo")
	defer restorePath()

	plat := platform.NewRHELProvider("almalinux", "10.1", platform.NewMockExecutor())
	err := ensureRspamdRepo(context.Background(), plat)
	require.NoError(t, err)

	assert.Equal(t, []string{
		"curl -fsSL -o " + rspamdYumRepoPath + " https://rspamd.com/rpm-stable/centos-10/rspamd.repo",
		"rpm --import https://rspamd.com/rpm/rspamd.asc",
	}, calls)
}

func TestEnsureRspamdRepoSkipsNonRHEL(t *testing.T) {
	var calls []string
	restoreCmd := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return nil, nil
	})
	defer restoreCmd()

	plat := platform.NewDebianProvider("ubuntu", "24.04", platform.NewMockExecutor())
	err := ensureRspamdRepo(context.Background(), plat)
	require.NoError(t, err)

	assert.Empty(t, calls)
}

func TestEnsureRedisRunningUsesDistroService(t *testing.T) {
	tests := []struct {
		name       string
		platformID string
		wantUnit   string
	}{
		{name: "debian", platformID: "debian", wantUnit: "redis-server"},
		{name: "rhel", platformID: "rhel", wantUnit: "valkey"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			restoreCmd := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(append([]string{name}, args...), " "))
				return nil, nil
			})
			defer restoreCmd()

			err := ensureRedisRunning(context.Background(), tt.platformID)
			require.NoError(t, err)
			assert.Equal(t, []string{"systemctl enable --now " + tt.wantUnit}, calls)
		})
	}
}

func TestStartRspamdServices(t *testing.T) {
	redisErr := errors.New("redis failed")
	rspamdErr := errors.New("rspamd failed")
	tests := []struct {
		name        string
		signingOnly bool
		failUnit    string
		wantErr     error
		wantCalls   []string
	}{
		{
			name:        "signing without spam filtering needs no Redis",
			signingOnly: true,
			wantCalls: []string{
				"systemctl enable --now rspamd",
				"systemctl reload-or-restart rspamd",
			},
		},
		{
			name: "starts Redis before rspamd",
			wantCalls: []string{
				"systemctl enable --now valkey",
				"systemctl enable --now rspamd",
				"systemctl reload-or-restart rspamd",
			},
		},
		{
			name:      "stops after Redis failure",
			failUnit:  "valkey",
			wantErr:   redisErr,
			wantCalls: []string{"systemctl enable --now valkey"},
		},
		{
			name:     "reports rspamd failure",
			failUnit: "rspamd",
			wantErr:  rspamdErr,
			wantCalls: []string{
				"systemctl enable --now valkey",
				"systemctl enable --now rspamd",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls []string
			restoreCmd := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
				calls = append(calls, strings.Join(append([]string{name}, args...), " "))
				if len(args) > 0 && args[len(args)-1] == tt.failUnit {
					return []byte(tt.failUnit + " unavailable"), tt.wantErr
				}
				return nil, nil
			})
			defer restoreCmd()

			err := startRspamdServices(context.Background(), "rhel", !tt.signingOnly)

			if tt.wantErr == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}
			assert.Equal(t, tt.wantCalls, calls)
		})
	}
}

func TestRspamdBootstrapRetriesUnappliedConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		spam string
		fail string
	}{
		{name: "signer start", fail: "enable --now rspamd"},
		{name: "signer reload", fail: "reload-or-restart rspamd"},
		{name: "Redis start", spam: "rspamd", fail: "enable --now valkey"},
		{name: "spam reload", spam: "rspamd", fail: "reload-or-restart rspamd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local := filepath.Join(t.TempDir(), "local.d")
			override := filepath.Join(t.TempDir(), "override.d")
			cfg := config.MailProvisionerConfig{SMTP: "postfix", Spam: tc.spam}
			failure := errors.New("service unavailable")
			fail := true
			var calls []string
			restore := stubHostCommandOutput(t, func(_ context.Context, name string, args ...string) ([]byte, error) {
				command := strings.Join(args, " ")
				calls = append(calls, name+" "+command)
				if fail && command == tc.fail {
					return nil, failure
				}
				return nil, nil
			})
			defer restore()

			changed, err := writeRspamdConfig(local, override, cfg, true)
			require.NoError(t, err)
			require.True(t, changed)
			err = startRspamdServices(context.Background(), "rhel", spamFilteringEnabled(cfg))
			require.ErrorIs(t, err, failure)

			// A new bootstrap finds the files already written, but the running
			// daemon can still hold the policy from before the failed attempt.
			changed, err = writeRspamdConfig(local, override, cfg, true)
			require.NoError(t, err)
			require.False(t, changed)
			fail = false
			calls = nil
			require.NoError(t, startRspamdServices(context.Background(), "rhel", spamFilteringEnabled(cfg)))
			assert.Contains(t, calls, "systemctl reload-or-restart rspamd")
		})
	}
}

func TestBootstrapCSMReportsRedisFailureAndContinuesSetup(t *testing.T) {
	redisErr := errors.New("redis failed")
	csmErr := errors.New("csm failed")
	restoreCmd := stubHostCommandOutput(t, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte("redis unavailable"), redisErr
	})
	defer restoreCmd()
	setupCalled := false

	err := bootstrapCSM(context.Background(), "debian", func() error {
		setupCalled = true
		return csmErr
	})

	require.ErrorIs(t, err, redisErr)
	require.ErrorIs(t, err, csmErr)
	assert.True(t, setupCalled, "CSM setup must still converge when Redis startup fails")
}

func TestBootstrapCSMStopsSetupAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	restoreCmd := stubHostCommandOutput(t, func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		return nil, ctx.Err()
	})
	defer restoreCmd()
	setupCalled := false

	err := bootstrapCSM(ctx, "debian", func() error {
		setupCalled = true
		return nil
	})

	require.ErrorIs(t, err, context.Canceled)
	assert.False(t, setupCalled, "CSM setup must stop promptly after cancellation")
}

func stubRspamdYumRepoPath(t *testing.T, path string) func() {
	t.Helper()
	old := rspamdYumRepoPath
	rspamdYumRepoPath = path
	return func() {
		rspamdYumRepoPath = old
	}
}
