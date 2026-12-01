package state_test

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/identity"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func TestEncryptorSealOpen(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "agent-key.pem")
	keyData := make([]byte, 64)
	_, err := rand.Read(keyData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, keyData, 0600))

	machineIDFile := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineIDFile, []byte("test-machine-id-1234\n"), 0644))

	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := state.Open(dbPath)
	require.NoError(t, err)
	defer store.Close()

	enc, err := state.NewEncryptor(store, state.KeyFiles{
		StateKey:        filepath.Join(t.TempDir(), "state.key"),
		LegacyAgentKey:  keyFile,
		LegacyMachineID: machineIDFile,
	})
	require.NoError(t, err)

	plaintext := []byte("secret-acme-key-data")
	ciphertext, err := enc.Seal(plaintext)
	require.NoError(t, err)
	assert.NotEqual(t, plaintext, ciphertext)

	decrypted, err := enc.Open(ciphertext)
	require.NoError(t, err)
	assert.Equal(t, plaintext, decrypted)
}

func TestEncryptorPersistsAcrossRestarts(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "agent-key.pem")
	keyData := make([]byte, 64)
	_, err := rand.Read(keyData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, keyData, 0600))

	machineIDFile := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineIDFile, []byte("test-machine-id-5678\n"), 0644))

	dbPath := filepath.Join(t.TempDir(), "test.db")
	files := state.KeyFiles{
		StateKey:        filepath.Join(t.TempDir(), "state.key"),
		LegacyAgentKey:  keyFile,
		LegacyMachineID: machineIDFile,
	}

	store1, err := state.Open(dbPath)
	require.NoError(t, err)
	enc1, err := state.NewEncryptor(store1, files)
	require.NoError(t, err)

	ciphertext, err := enc1.Seal([]byte("persistent-secret"))
	require.NoError(t, err)
	require.NoError(t, store1.Set("certs", "acme_key", ciphertext))
	require.NoError(t, store1.Close())

	store2, err := state.Open(dbPath)
	require.NoError(t, err)
	defer store2.Close()
	enc2, err := state.NewEncryptor(store2, files)
	require.NoError(t, err)

	stored, err := store2.Get("certs", "acme_key")
	require.NoError(t, err)
	decrypted, err := enc2.Open(stored)
	require.NoError(t, err)
	assert.Equal(t, []byte("persistent-secret"), decrypted)
}

// The key-encryption key now comes from the state key file, so a
// different state key must be refused. A different agent TLS key must
// not be: TestEncryptorSurvivesAgentKeyRegeneration covers that.
func TestEncryptorDifferentKeyFails(t *testing.T) {
	files := newTestKeyFiles(t)
	dbPath := filepath.Join(t.TempDir(), "test.db")

	store, err := state.Open(dbPath)
	require.NoError(t, err)
	enc1, err := state.NewEncryptor(store, files)
	require.NoError(t, err)
	_, err = enc1.Seal([]byte("secret"))
	require.NoError(t, err)
	require.NoError(t, store.Close())

	otherKey := filepath.Join(t.TempDir(), "state.key")
	otherKeyData := make([]byte, 32)
	_, err = rand.Read(otherKeyData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(otherKey, otherKeyData, 0o600))
	files.StateKey = otherKey

	store2, err := state.Open(dbPath)
	require.NoError(t, err)
	defer store2.Close()
	enc2, err := state.NewEncryptor(store2, files)
	require.ErrorIs(t, err, state.ErrStateKeyMismatch)
	assert.Nil(t, enc2)
	assert.Contains(t, err.Error(), otherKey)

	got, err := os.ReadFile(otherKey)
	require.NoError(t, err)
	assert.Equal(t, otherKeyData, got, "a mismatching state key must never be rewritten")
}

// newTestKeyFiles returns key files in separate directories, the way an
// installed agent keeps them: the state key outside certs_dir, the
// agent TLS key inside it.
func newTestKeyFiles(t *testing.T) state.KeyFiles {
	t.Helper()
	agentKey := filepath.Join(t.TempDir(), "agent-key.pem")
	_, err := identity.GenerateAndSaveKey(agentKey)
	require.NoError(t, err)
	machineID := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineID, []byte("test-machine-id\n"), 0o644))
	return state.KeyFiles{
		StateKey:        filepath.Join(t.TempDir(), "state.key"),
		LegacyAgentKey:  agentKey,
		LegacyMachineID: machineID,
	}
}

func openTestStore(t *testing.T, path string) *state.Store {
	t.Helper()
	store, err := state.Open(path)
	require.NoError(t, err)
	return store
}

// An unregistered restart and a re-bootstrap both write a fresh key to
// agent-key.pem through identity.GenerateAndSaveKey. Sealed secrets
// must stay readable afterwards.
func TestEncryptorSurvivesAgentKeyRegeneration(t *testing.T) {
	files := newTestKeyFiles(t)
	dbPath := filepath.Join(t.TempDir(), "agent.state")

	store := openTestStore(t, dbPath)
	enc, err := state.NewEncryptor(store, files)
	require.NoError(t, err)
	sealed, err := enc.Seal([]byte("restic-password"))
	require.NoError(t, err)
	require.NoError(t, store.Close())

	before, err := os.ReadFile(files.LegacyAgentKey)
	require.NoError(t, err)
	_, err = identity.GenerateAndSaveKey(files.LegacyAgentKey)
	require.NoError(t, err)
	after, err := os.ReadFile(files.LegacyAgentKey)
	require.NoError(t, err)
	require.NotEqual(t, before, after, "the agent key must actually change")

	store = openTestStore(t, dbPath)
	defer store.Close()
	enc, err = state.NewEncryptor(store, files)
	require.NoError(t, err)
	plain, err := enc.Open(sealed)
	require.NoError(t, err)
	assert.Equal(t, "restic-password", string(plain))
}

func TestEncryptorCreatesPrivateStateKeyFile(t *testing.T) {
	files := newTestKeyFiles(t)
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.state"))
	defer store.Close()

	_, err := state.NewEncryptor(store, files)
	require.NoError(t, err)

	info, err := os.Lstat(files.StateKey)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.Equal(t, int64(32), info.Size())
}

func TestEncryptorKeepsExistingStateKeyFile(t *testing.T) {
	files := newTestKeyFiles(t)
	keyData := make([]byte, 32)
	_, err := rand.Read(keyData)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(files.StateKey, keyData, 0o600))
	dbPath := filepath.Join(t.TempDir(), "agent.state")

	store := openTestStore(t, dbPath)
	enc, err := state.NewEncryptor(store, files)
	require.NoError(t, err)
	sealed, err := enc.Seal([]byte("secret"))
	require.NoError(t, err)
	require.NoError(t, store.Close())

	got, err := os.ReadFile(files.StateKey)
	require.NoError(t, err)
	assert.Equal(t, keyData, got, "an existing state key must be used, not replaced")

	// Moving the key away proves the data key is wrapped by this file.
	moved := files.StateKey + ".moved"
	require.NoError(t, os.Rename(files.StateKey, moved))
	store = openTestStore(t, dbPath)
	_, err = state.NewEncryptor(store, files)
	require.ErrorIs(t, err, state.ErrStateKeyMissing)
	require.NoError(t, store.Close())

	require.NoError(t, os.Rename(moved, files.StateKey))
	store = openTestStore(t, dbPath)
	defer store.Close()
	enc, err = state.NewEncryptor(store, files)
	require.NoError(t, err)
	plain, err := enc.Open(sealed)
	require.NoError(t, err)
	assert.Equal(t, "secret", string(plain))
}

func TestEncryptorRefusesUnsafeStateKeyFile(t *testing.T) {
	validKey := make([]byte, 32)
	_, err := rand.Read(validKey)
	require.NoError(t, err)

	tests := []struct {
		name    string
		prepare func(t *testing.T, path string)
		wantErr string
	}{
		{
			name: "short",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.WriteFile(path, validKey[:16], 0o600))
			},
			wantErr: "32 bytes",
		},
		{
			name: "long",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.WriteFile(path, append(append([]byte{}, validKey...), '\n'), 0o600))
			},
			wantErr: "32 bytes",
		},
		{
			name: "group readable",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.WriteFile(path, validKey, 0o600))
				require.NoError(t, os.Chmod(path, 0o640))
			},
			wantErr: "group or other",
		},
		{
			name: "symlink",
			prepare: func(t *testing.T, path string) {
				target := filepath.Join(t.TempDir(), "real.key")
				require.NoError(t, os.WriteFile(target, validKey, 0o600))
				require.NoError(t, os.Symlink(target, path))
			},
			wantErr: "symbolic link",
		},
		{
			name: "directory",
			prepare: func(t *testing.T, path string) {
				require.NoError(t, os.Mkdir(path, 0o700))
			},
			wantErr: "regular file",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			files := newTestKeyFiles(t)
			tc.prepare(t, files.StateKey)
			before, err := os.Lstat(files.StateKey)
			require.NoError(t, err)

			store := openTestStore(t, filepath.Join(t.TempDir(), "agent.state"))
			defer store.Close()
			enc, err := state.NewEncryptor(store, files)
			require.Error(t, err)
			assert.Nil(t, enc)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Contains(t, err.Error(), files.StateKey)

			after, err := os.Lstat(files.StateKey)
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after), "the file must not be replaced")
			assert.Equal(t, before.Mode(), after.Mode())
			assert.Equal(t, before.Size(), after.Size())
		})
	}
}

func TestEncryptorDoesNotRecreateMissingStateKey(t *testing.T) {
	files := newTestKeyFiles(t)
	dbPath := filepath.Join(t.TempDir(), "agent.state")

	store := openTestStore(t, dbPath)
	enc, err := state.NewEncryptor(store, files)
	require.NoError(t, err)
	_, err = enc.Seal([]byte("secret"))
	require.NoError(t, err)
	require.NoError(t, store.Close())
	require.NoError(t, os.Remove(files.StateKey))

	for range 2 {
		store = openTestStore(t, dbPath)
		enc, err = state.NewEncryptor(store, files)
		require.NoError(t, store.Close())
		require.ErrorIs(t, err, state.ErrStateKeyMissing)
		assert.Nil(t, enc)
		assert.Contains(t, err.Error(), files.StateKey)
		assert.Contains(t, err.Error(), "restore")
		_, statErr := os.Lstat(files.StateKey)
		require.ErrorIs(t, statErr, os.ErrNotExist, "a missing state key must never be recreated while a data key depends on it")
	}
}

func TestEncryptorRequiresStateKeyPath(t *testing.T) {
	files := newTestKeyFiles(t)
	files.StateKey = " "
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.state"))
	defer store.Close()

	enc, err := state.NewEncryptor(store, files)
	require.Error(t, err)
	assert.Nil(t, enc)
}

func TestAgentKeyFilesUsesInstalledAgentLayout(t *testing.T) {
	files := state.AgentKeyFiles("/etc/phpanel/state.key", "/etc/phpanel/certs")
	assert.Equal(t, state.KeyFiles{
		StateKey:        "/etc/phpanel/state.key",
		LegacyAgentKey:  "/etc/phpanel/certs/agent-key.pem",
		LegacyMachineID: "/etc/machine-id",
	}, files)
}
