package backupcfg_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/backupcfg"
	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// fixture builds a state.Store + Encryptor pair on a temp dir so
// each test gets a fresh on-disk backing without rolling its own
// scaffold.
func fixture(t *testing.T) (*state.Store, *state.Encryptor) {
	t.Helper()
	dir := t.TempDir()

	keyFile := filepath.Join(dir, "agent-key.pem")
	keyData := make([]byte, 64)
	_, err := rand.Read(keyData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, keyData, 0o600))

	machineIDFile := filepath.Join(dir, "machine-id")
	require.NoError(t, os.WriteFile(machineIDFile, []byte("test-machine-id-1234\n"), 0o644))

	store, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key"), LegacyAgentKey: keyFile, LegacyMachineID: machineIDFile})
	require.NoError(t, err)
	return store, enc
}

func TestOpen_RejectsNilDeps(t *testing.T) {
	_, err := backupcfg.Open(nil, nil)
	assert.Error(t, err)

	store, enc := fixture(t)
	_, err = backupcfg.Open(nil, enc)
	assert.Error(t, err)
	_, err = backupcfg.Open(store, nil)
	assert.Error(t, err)
}

func TestStore_DefaultsToZeroOnFreshStore(t *testing.T) {
	store, enc := fixture(t)
	bs, err := backupcfg.Open(store, enc)
	require.NoError(t, err)
	assert.Equal(t, backupcfg.Settings{}, bs.Get())
	assert.False(t, bs.IsConfigured())
}

func TestStore_SetPersistsSealedAcrossReopen(t *testing.T) {
	store, enc := fixture(t)
	bs, err := backupcfg.Open(store, enc)
	require.NoError(t, err)

	want := backupcfg.Settings{
		Enabled:        true,
		S3Endpoint:     "https://s3.wasabisys.com",
		S3Bucket:       "phpanel-backups",
		S3Region:       "us-east-1",
		S3AccessKey:    "AKIAIOSFODNN7EXAMPLE",
		S3SecretKey:    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		RepoURL:        "s3:s3.wasabisys.com/phpanel-backups/node-1",
		RepoPassphrase: "deadbeef-passphrase-32-chars-xx",
	}
	require.NoError(t, bs.Set(want))

	assert.Equal(t, want, bs.Get())
	assert.True(t, bs.IsConfigured())

	// Re-open the same bbolt + encryptor and verify the sealed blob
	// rehydrates to the original plaintext.
	bs2, err := backupcfg.Open(store, enc)
	require.NoError(t, err)
	assert.Equal(t, want, bs2.Get())
}

func TestStore_DisabledIsNotConfigured(t *testing.T) {
	store, enc := fixture(t)
	bs, err := backupcfg.Open(store, enc)
	require.NoError(t, err)
	require.NoError(t, bs.Set(backupcfg.Settings{
		Enabled:        false,
		RepoURL:        "s3:foo/bar",
		RepoPassphrase: "p",
	}))
	assert.False(t, bs.IsConfigured())
}

func TestStore_NilReceiverIsSafe(t *testing.T) {
	var bs *backupcfg.Store
	assert.Equal(t, backupcfg.Settings{}, bs.Get())
	assert.False(t, bs.IsConfigured())
}

func TestDiscardRemovesTheSealedSettings(t *testing.T) {
	store, enc := fixture(t)
	bs, err := backupcfg.Open(store, enc)
	require.NoError(t, err)
	require.NoError(t, bs.Set(backupcfg.Settings{Enabled: true, S3Bucket: "backups", S3SecretKey: "secret", RepoPassphrase: "pass"}))

	require.NoError(t, store.Transact(backupcfg.Discard))

	reopened, err := backupcfg.Open(store, enc)
	require.NoError(t, err)
	assert.Equal(t, backupcfg.Settings{}, reopened.Get())
}

// resticWithVersion is a restic mock that answers the version probe with
// version and records every other call.
func resticWithVersion(version string, calls *[][]string) *platform.MockExecutor {
	mock := platform.NewMockExecutor()
	mock.RegisterFunc("restic", func(args []string) (platform.CmdResult, error) {
		if len(args) == 1 && args[0] == "version" {
			return platform.CmdResult{Stdout: "restic " + version + " compiled with go1.24.4 on linux/amd64\n"}, nil
		}
		*calls = append(*calls, args)
		return platform.CmdResult{}, nil
	})
	return mock
}

func versionProbes(mock *platform.MockExecutor) int {
	probes := 0
	for _, c := range mock.History() {
		if c.Command == "restic" && len(c.Args) == 1 && c.Args[0] == "version" {
			probes++
		}
	}
	return probes
}

// A restic command started while another one, such as a retention prune,
// holds the repository lock must wait for it instead of failing at once,
// but only for a bounded time, and only on a restic that has the flag.
func TestResticArgsWaitForTheRepositoryLock(t *testing.T) {
	var calls [][]string
	mock := resticWithVersion("0.16.4", &calls)
	var restic backupcfg.Restic

	assert.Equal(t, []string{"forget", "--retry-lock", backupcfg.ResticRetryLock, "snap-1", "--prune"},
		restic.Args(context.Background(), mock, "forget", "snap-1", "--prune"))
	assert.Equal(t, []string{"snapshots", "--retry-lock", backupcfg.ResticRetryLock},
		restic.Args(context.Background(), mock, "snapshots"))
	assert.Equal(t, 1, versionProbes(mock), "the installed version is probed once")

	wait, err := time.ParseDuration(backupcfg.ResticRetryLock)
	require.NoError(t, err)
	assert.Positive(t, wait)
	assert.LessOrEqual(t, wait, 10*time.Minute, "a lock wait must not hold the tenant lock for long")
}

func TestResticArgsOmitRetryLockForOlderRestic(t *testing.T) {
	for _, version := range []string{"0.12.1", "0.14.0", "0.15.2"} {
		t.Run(version, func(t *testing.T) {
			var calls [][]string
			mock := resticWithVersion(version, &calls)
			var restic backupcfg.Restic
			assert.Equal(t, []string{"forget", "snap-1"}, restic.Args(context.Background(), mock, "forget", "snap-1"))
			assert.Equal(t, []string{"snapshots"}, restic.Args(context.Background(), mock, "snapshots"))
			assert.Equal(t, 1, versionProbes(mock))
		})
	}
}

func TestResticArgsProbeAgainAfterRunFailure(t *testing.T) {
	mock := platform.NewMockExecutor()
	mock.Register("restic", platform.CmdResult{}, errors.New("executable file not found"))
	var restic backupcfg.Restic
	assert.Equal(t, []string{"snapshots"}, restic.Args(context.Background(), mock, "snapshots"))

	// restic installed afterwards, for example by host bootstrap.
	mock.RegisterFunc("restic", func([]string) (platform.CmdResult, error) {
		return platform.CmdResult{Stdout: "restic 0.18.0 compiled with go1.24.4 on linux/amd64\n"}, nil
	})
	assert.Equal(t, []string{"snapshots", "--retry-lock", backupcfg.ResticRetryLock},
		restic.Args(context.Background(), mock, "snapshots"))
	assert.Equal(t, 2, versionProbes(mock), "a failed probe is not cached")
}

func TestResticArgsProbeAgainAfterNonzeroExit(t *testing.T) {
	for _, code := range []int{-1, 1, 127} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			mock := platform.NewMockExecutor()
			// RealExecutor returns a nil Go error for nonzero exits,
			// including a process killed after context cancellation.
			mock.Register("restic", platform.CmdResult{ExitCode: code}, nil)
			var restic backupcfg.Restic
			assert.Equal(t, []string{"snapshots"}, restic.Args(context.Background(), mock, "snapshots"))
			mock.Register("restic", platform.CmdResult{Stdout: "restic 0.18.0 compiled with go1.24.4 on linux/amd64"}, nil)
			assert.Equal(t, []string{"snapshots", "--retry-lock", backupcfg.ResticRetryLock},
				restic.Args(context.Background(), mock, "snapshots"))
			assert.Equal(t, 2, versionProbes(mock))
		})
	}
}

func TestResticSupportsRetryLock(t *testing.T) {
	for out, want := range map[string]bool{
		"restic 0.16.0 compiled with go1.21.1 on linux/amd64":        true,
		"restic 0.18.0 compiled with go1.24.4 on linux/amd64\n":      true,
		"restic 0.17.0-dev (compiled manually) compiled with go1.22": true,
		"restic 1.0.0 compiled with go1.25 on linux/arm64":           true,
		"restic 0.15.2 compiled with go1.19.8 on linux/amd64":        false,
		"restic 0.9.6 compiled with go1.12 on linux/amd64":           false,
		"":           false,
		"not restic": false,
	} {
		assert.Equal(t, want, backupcfg.ResticSupportsRetryLock(out), out)
	}
}
