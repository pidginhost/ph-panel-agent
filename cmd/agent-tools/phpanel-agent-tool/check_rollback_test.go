package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func TestCheckRollback(t *testing.T) {
	// The test binary carries no version, which never passes the floor.
	self, err := os.Executable()
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		seed     func(t *testing.T, statePath string)
		hold     bool
		wantCode int
	}{
		{"enrolled node", seedEnrolled, false, exitValidationErr},
		{"never-enrolled node", func(t *testing.T, p string) {
			store, err := state.Open(p)
			require.NoError(t, err)
			require.NoError(t, store.Close())
		}, false, exitOK},
		{"no state database", func(*testing.T, string) {}, false, exitOK},
		{"state database in use", seedEnrolled, true, exitValidationErr},
		{"corrupt enrollment", func(t *testing.T, p string) {
			store, err := state.Open(p)
			require.NoError(t, err)
			require.NoError(t, store.Set("dns_cluster", "enrolled", []byte("x")))
			require.NoError(t, store.Close())
		}, false, exitValidationErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newResetFixture(t)
			tc.seed(t, f.statePath)
			if tc.hold {
				store, err := state.Open(f.statePath)
				require.NoError(t, err)
				defer store.Close()
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{"check-rollback", "--config", f.configPath, "--binary", self}, &stdout, &stderr)
			assert.Equal(t, tc.wantCode, code, stderr.String())
			if tc.wantCode != exitOK {
				assert.Contains(t, stderr.String(), "downgrade below 1.2.0 is refused while this node is in the DNS cluster; withdraw it in the panel and wait until it reports STANDALONE")
			}
		})
	}
}

// A key 1.2.0 refuses but 1.1.0 read makes the new agent fail to start;
// the rollback that unit exists for must still run on a never-enrolled node.
func TestCheckRollbackIgnoresConfigTheFailedAgentRefused(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	f := newResetFixture(t)
	cfg, err := os.ReadFile(f.configPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.configPath, append(cfg, []byte("dns_cluster:\n  enabled: true\n")...), 0o600))
	store, err := state.Open(f.statePath)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	var stdout, stderr bytes.Buffer
	code := run([]string{"check-rollback", "--config", f.configPath, "--binary", self}, &stdout, &stderr)
	assert.Equal(t, exitOK, code, stderr.String())

	seedEnrolled(t, f.statePath)
	stderr.Reset()
	code = run([]string{"check-rollback", "--config", f.configPath, "--binary", self}, &stdout, &stderr)
	assert.Equal(t, exitValidationErr, code, "the same config on an enrolled node still refuses")
}

func TestCheckRollbackRefusesUnreadableBinary(t *testing.T) {
	f := newResetFixture(t)
	seedEnrolled(t, f.statePath)
	var stdout, stderr bytes.Buffer
	code := run([]string{"check-rollback", "--config", f.configPath, "--binary", f.configPath}, &stdout, &stderr)
	assert.Equal(t, exitValidationErr, code)
}

func seedEnrolled(t *testing.T, statePath string) {
	t.Helper()
	store, err := state.Open(statePath)
	require.NoError(t, err)
	require.NoError(t, store.Set("dns_cluster", "enrolled", []byte("1")))
	require.NoError(t, store.Close())
}

func TestCheckRollbackProfile(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	for _, tc := range []struct {
		name, file, env, stored string
		want                    int
	}{
		{"static", "profile: static\n", "", "", exitValidationErr},
		{"unknown", "profile: statc\n", "", "", exitValidationErr},
		{"uppercase", "PROFILE: future\n", "", "", exitValidationErr},
		{"blank", "profile: '  '\n", "", "", exitOK},
		{"stored", "", "", "static", exitValidationErr},
		{"env", "", "static", "", exitValidationErr},
		{"blank env", "profile: static\n", " ", "", exitValidationErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PHPANEL_PROFILE", tc.env)
			f := newResetFixture(t)
			cfg, err := os.ReadFile(f.configPath)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(f.configPath, append(cfg, []byte(tc.file)...), 0600))
			store, err := state.Open(f.statePath)
			require.NoError(t, err)
			require.NoError(t, store.SetNodeProfile(tc.stored))
			require.NoError(t, store.Close())
			var out bytes.Buffer
			code := runCheckRollback([]string{"--config", f.configPath, "--binary", self}, &out)
			assert.Equal(t, tc.want, code, out.String())
			if tc.want != exitOK {
				assert.Contains(t, out.String(), "profile")
			}
		})
	}
}
