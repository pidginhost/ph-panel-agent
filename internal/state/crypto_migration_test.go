package state

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
)

// Golden vectors written by the pre-state-key NewEncryptor, which derived
// the KEK from the agent-key.pem bytes salted with the machine id. They
// pin the migration to the format real nodes carry on disk.
const (
	goldenLegacyAgentKey   = "legacy-agent-key-test-vector\n"
	goldenLegacyMachineID  = "0123456789abcdef0123456789abcdef\n"
	goldenLegacyWrappedDEK = "d4790573d8476b6460498bd8a26ff6dbc90c435d95333a1411169b1b860377f80612f9757c54940e66ea8a4ed191963aff44c4a3d5844b2784013a28"
	goldenLegacySealed     = "9b8b966ff722f88cdc9208bb3ce546a3a957a2a7cc272e3a3484b7ae77711ec78bea4fea0d63169a0f8d7a479c19353b"
	goldenLegacyPlaintext  = "legacy-sealed-secret"
)

var errSimulatedCrash = errors.New("simulated crash")

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// legacyNode lays out a node that ran an agent from before the state key:
// the DEK wrapped by the agent-key.pem KEK, a secret sealed under it, and
// no state key file yet.
func legacyNode(t *testing.T) (*Store, string, KeyFiles) {
	t.Helper()
	agentKey := filepath.Join(t.TempDir(), "agent-key.pem")
	require.NoError(t, os.WriteFile(agentKey, []byte(goldenLegacyAgentKey), 0o600))
	machineID := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineID, []byte(goldenLegacyMachineID), 0o644))
	dbPath := filepath.Join(t.TempDir(), "agent.state")
	store, err := Open(dbPath)
	require.NoError(t, err)
	require.NoError(t, store.Set(dekBucket, legacyDEKKey, mustHex(t, goldenLegacyWrappedDEK)))
	require.NoError(t, store.Set("acme", "account", mustHex(t, goldenLegacySealed)))
	return store, dbPath, KeyFiles{
		StateKey:        filepath.Join(t.TempDir(), "state.key"),
		LegacyAgentKey:  agentKey,
		LegacyMachineID: machineID,
	}
}

func crashAt(point faultPoint) func(faultPoint) error {
	return func(p faultPoint) error {
		if p == point {
			return errSimulatedCrash
		}
		return nil
	}
}

func requireOpensGoldenSecret(t *testing.T, store *Store, enc *Encryptor) {
	t.Helper()
	sealed, err := store.Get("acme", "account")
	require.NoError(t, err)
	plain, err := enc.Open(sealed)
	require.NoError(t, err)
	assert.Equal(t, goldenLegacyPlaintext, string(plain))
}

func TestEncryptorMigratesLegacyDataKey(t *testing.T) {
	store, _, files := legacyNode(t)
	defer store.Close()

	enc, err := NewEncryptor(store, files)
	require.NoError(t, err)
	requireOpensGoldenSecret(t, store, enc)

	wrapped, err := store.Get(dekBucket, stateKeyDEKKey)
	require.NoError(t, err)
	require.NotEmpty(t, wrapped, "the data key must be wrapped by the state key after migration")
	legacy, err := store.Get(dekBucket, legacyDEKKey)
	require.NoError(t, err)
	assert.Equal(t, mustHex(t, goldenLegacyWrappedDEK), legacy,
		"the legacy record stays byte-identical so a rolled-back agent still reads the same data key")

	// After migration the agent key no longer matters: rotate it and
	// remove the machine id, then open again.
	require.NoError(t, os.WriteFile(files.LegacyAgentKey, []byte("renewed-agent-key\n"), 0o600))
	require.NoError(t, os.Remove(files.LegacyMachineID))
	enc, err = NewEncryptor(store, files)
	require.NoError(t, err)
	requireOpensGoldenSecret(t, store, enc)
}

func TestEncryptorMigrationSurvivesCrashAtEachStep(t *testing.T) {
	tests := []struct {
		name          string
		point         faultPoint
		keyFileExists bool
	}{
		{name: "after legacy unwrap", point: afterLegacyUnwrap, keyFileExists: false},
		{name: "after state key created", point: afterStateKeyCreated, keyFileExists: true},
		{name: "after data key wrapped before commit", point: afterDEKWrapped, keyFileExists: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store, dbPath, files := legacyNode(t)

			enc, err := newEncryptor(store, files, crashAt(tc.point))
			require.ErrorIs(t, err, errSimulatedCrash)
			require.Nil(t, enc)
			require.NoError(t, store.Close())

			// The process died here. Reopen what is on disk.
			store, err = Open(dbPath)
			require.NoError(t, err)
			defer store.Close()

			legacy, err := store.Get(dekBucket, legacyDEKKey)
			require.NoError(t, err)
			assert.Equal(t, mustHex(t, goldenLegacyWrappedDEK), legacy, "the legacy data key must survive the crash")
			wrapped, err := store.Get(dekBucket, stateKeyDEKKey)
			require.NoError(t, err)
			assert.Nil(t, wrapped, "an uncommitted wrapping must not be visible")

			var keyBefore []byte
			if tc.keyFileExists {
				keyBefore, err = os.ReadFile(files.StateKey)
				require.NoError(t, err)
				require.Len(t, keyBefore, stateKeySize)
			} else {
				_, err = os.Lstat(files.StateKey)
				require.ErrorIs(t, err, os.ErrNotExist)
			}

			enc, err = NewEncryptor(store, files)
			require.NoError(t, err)
			requireOpensGoldenSecret(t, store, enc)

			keyAfter, err := os.ReadFile(files.StateKey)
			require.NoError(t, err)
			if tc.keyFileExists {
				assert.Equal(t, keyBefore, keyAfter, "a state key left by the crash is reused, never replaced")
			}

			// The retry completed the migration: renewal no longer matters.
			require.NoError(t, os.WriteFile(files.LegacyAgentKey, []byte("renewed-agent-key\n"), 0o600))
			enc, err = NewEncryptor(store, files)
			require.NoError(t, err)
			requireOpensGoldenSecret(t, store, enc)
		})
	}
}

func TestEncryptorFreshStateSurvivesCrashAtEachStep(t *testing.T) {
	tests := []struct {
		name  string
		point faultPoint
	}{
		{name: "after state key created", point: afterStateKeyCreated},
		{name: "after data key wrapped before commit", point: afterDEKWrapped},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			files := KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")}
			dbPath := filepath.Join(t.TempDir(), "agent.state")
			store, err := Open(dbPath)
			require.NoError(t, err)

			_, err = newEncryptor(store, files, crashAt(tc.point))
			require.ErrorIs(t, err, errSimulatedCrash)
			require.NoError(t, store.Close())

			keyBefore, err := os.ReadFile(files.StateKey)
			require.NoError(t, err)
			store, err = Open(dbPath)
			require.NoError(t, err)
			defer store.Close()
			wrapped, err := store.Get(dekBucket, stateKeyDEKKey)
			require.NoError(t, err)
			assert.Nil(t, wrapped)

			enc, err := NewEncryptor(store, files)
			require.NoError(t, err)
			sealed, err := enc.Seal([]byte("fresh"))
			require.NoError(t, err)
			keyAfter, err := os.ReadFile(files.StateKey)
			require.NoError(t, err)
			assert.Equal(t, keyBefore, keyAfter)

			enc, err = NewEncryptor(store, files)
			require.NoError(t, err)
			plain, err := enc.Open(sealed)
			require.NoError(t, err)
			assert.Equal(t, "fresh", string(plain))
		})
	}
}

func TestEncryptorReportsLostLegacyAgentKey(t *testing.T) {
	tests := []struct {
		name   string
		damage func(t *testing.T, files KeyFiles)
	}{
		{
			name: "renewed before upgrade",
			damage: func(t *testing.T, files KeyFiles) {
				require.NoError(t, os.WriteFile(files.LegacyAgentKey, []byte("renewed-agent-key\n"), 0o600))
			},
		},
		{
			name: "agent key removed",
			damage: func(t *testing.T, files KeyFiles) {
				require.NoError(t, os.Remove(files.LegacyAgentKey))
			},
		},
		{
			name: "machine id changed",
			damage: func(t *testing.T, files KeyFiles) {
				require.NoError(t, os.WriteFile(files.LegacyMachineID, []byte("fedcba9876543210fedcba9876543210\n"), 0o644))
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store, _, files := legacyNode(t)
			defer store.Close()
			tc.damage(t, files)

			enc, err := NewEncryptor(store, files)
			require.ErrorIs(t, err, ErrLegacyKeyLost)
			assert.Nil(t, enc)
			assert.Contains(t, err.Error(), files.LegacyAgentKey)

			_, statErr := os.Lstat(files.StateKey)
			require.ErrorIs(t, statErr, os.ErrNotExist, "no state key is created for a data key that cannot be recovered")
			legacy, err := store.Get(dekBucket, legacyDEKKey)
			require.NoError(t, err)
			assert.Equal(t, mustHex(t, goldenLegacyWrappedDEK), legacy, "the unreadable data key is left for recovery")
			wrapped, err := store.Get(dekBucket, stateKeyDEKKey)
			require.NoError(t, err)
			assert.Nil(t, wrapped)
		})
	}
}

func TestEncryptorLegacyMachineIDReadFailureIsNotReportedAsLost(t *testing.T) {
	store, _, files := legacyNode(t)
	defer store.Close()
	require.NoError(t, os.Remove(files.LegacyMachineID))

	_, err := NewEncryptor(store, files)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrLegacyKeyLost)
	assert.Contains(t, err.Error(), "machine")
}

func TestEncryptorRejectsCorruptWrappedDataKey(t *testing.T) {
	files := KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")}
	store, err := Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close()
	_, err = NewEncryptor(store, files)
	require.NoError(t, err)
	require.NoError(t, store.Set(dekBucket, stateKeyDEKKey, []byte("short")))

	_, err = NewEncryptor(store, files)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "corrupt")
}

func TestCreateStateKeyNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.key")
	existing := []byte("operator-restored-state-key-0123")
	require.NoError(t, os.WriteFile(path, existing, 0o600))

	key, err := createStateKey(path)
	require.ErrorIs(t, err, fs.ErrExist)
	assert.Nil(t, key)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, existing, got)
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	assert.Len(t, entries, 1, "a refused create must not leave a temp file behind")
}

func TestCreateStateKeyNeverReplacesDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.key")
	target := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.Symlink(target, path))

	_, err := createStateKey(path)
	require.ErrorIs(t, err, fs.ErrExist)
	_, err = os.Lstat(target)
	require.ErrorIs(t, err, os.ErrNotExist, "creation must not follow a symlink at the key path")
}

func TestCreateStateKeyIsExclusive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.key")

	const racers = 8
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		winners [][]byte
		losers  int
	)
	start := make(chan struct{})
	for range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			key, err := createStateKey(path)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				winners = append(winners, key)
				return
			}
			if errors.Is(err, fs.ErrExist) {
				losers++
			}
		}()
	}
	close(start)
	wg.Wait()

	require.Len(t, winners, 1, "exactly one creator may publish the state key")
	assert.Equal(t, racers-1, losers)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, winners[0], got)
	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no temp files may be left behind")
}

func TestCreateStateKeyIsRandom(t *testing.T) {
	a, err := createStateKey(filepath.Join(t.TempDir(), "state.key"))
	require.NoError(t, err)
	b, err := createStateKey(filepath.Join(t.TempDir(), "state.key"))
	require.NoError(t, err)
	require.Len(t, a, stateKeySize)
	assert.NotEqual(t, a, b)
	zero := make([]byte, stateKeySize)
	assert.NotEqual(t, zero, a)
}

func TestStateKeyWrappingIsBoundToItsRecord(t *testing.T) {
	key := make([]byte, stateKeySize)
	_, err := rand.Read(key)
	require.NoError(t, err)
	dek := make([]byte, dekSize)
	_, err = rand.Read(dek)
	require.NoError(t, err)

	wrapped, err := wrapDEK(key, dek)
	require.NoError(t, err)
	got, err := unwrapDEK(key, wrapped)
	require.NoError(t, err)
	assert.Equal(t, dek, got)

	// A legacy-format open of the same bytes must fail: the record is
	// authenticated together with its purpose.
	kek, err := deriveStateKEK(key)
	require.NoError(t, err)
	aead, err := newAEAD(kek)
	require.NoError(t, err)
	_, err = aead.Open(nil, wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():], nil)
	require.Error(t, err)
}

func TestReadStateKeyRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.key")
	require.NoError(t, syscall.Mkfifo(path, 0o600))
	done := make(chan error, 1)
	go func() {
		_, err := readStateKey(path)
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "regular file")
	case <-time.After(time.Second):
		// Release a regressed blocking open so the test leaves no goroutine.
		writer, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0)
		require.NoError(t, err)
		defer writer.Close()
		_ = <-done
		t.Fatal("opening a non-regular state key must not block startup")
	}
}

func TestMigrationFailureRequiresIdentityPreservation(t *testing.T) {
	for _, point := range []faultPoint{afterLegacyUnwrap, afterStateKeyCreated, afterDEKWrapped} {
		t.Run(fmt.Sprint(point), func(t *testing.T) {
			store, _, files := legacyNode(t)
			defer store.Close()
			_, err := newEncryptor(store, files, crashAt(point))
			require.ErrorIs(t, err, errSimulatedCrash)
			assert.ErrorContains(t, err, "legacy state key migration is incomplete")
			enc, err := NewEncryptor(store, files)
			require.NoError(t, err)
			requireOpensGoldenSecret(t, store, enc)
		})
	}
}

func TestMigrationWaitsForDurableKeyDirectories(t *testing.T) {
	for _, existing := range []bool{false, true} {
		for _, ancestor := range []bool{false, true} {
			t.Run(fmt.Sprintf("existing=%t/ancestor=%t", existing, ancestor), func(t *testing.T) {
				store, _, files := legacyNode(t)
				defer store.Close()
				root := t.TempDir()
				root, err := filepath.EvalSymlinks(root)
				require.NoError(t, err)
				files.StateKey = filepath.Join(root, "new", "keys", "state.key")
				if existing {
					// A process died after link publication but before directory fsync.
					require.NoError(t, os.MkdirAll(filepath.Dir(files.StateKey), 0o700))
					require.NoError(t, os.WriteFile(files.StateKey, make([]byte, stateKeySize), 0o600))
				}
				failDir := filepath.Dir(files.StateKey)
				if ancestor {
					failDir = root
				}
				syncErr := errors.New("directory sync failed")
				enc, err := newEncryptorWithKeySync(store, files, nil, func(dir string) error {
					if dir == failDir {
						return syncErr
					}
					return fsyncDir(dir)
				})
				require.ErrorIs(t, err, syncErr)
				assert.Nil(t, enc)
				wrapped, err := store.Get(dekBucket, stateKeyDEKKey)
				require.NoError(t, err)
				assert.Nil(t, wrapped, "no DEK may depend on a key with an undurable path")
				keyBefore, err := os.ReadFile(files.StateKey)
				require.NoError(t, err)
				enc, err = NewEncryptor(store, files)
				require.NoError(t, err)
				requireOpensGoldenSecret(t, store, enc)
				keyAfter, err := os.ReadFile(files.StateKey)
				require.NoError(t, err)
				assert.Equal(t, keyBefore, keyAfter)
			})
		}
	}
}

// lostLegacyNode is a legacyNode whose agent key was replaced before the
// data key migrated, so the sealed secrets cannot be decrypted any more.
func lostLegacyNode(t *testing.T) (string, KeyFiles) {
	t.Helper()
	store, dbPath, files := legacyNode(t)
	require.NoError(t, store.Set("agent", "id", []byte("node-1")))
	require.NoError(t, store.Close())
	require.NoError(t, os.WriteFile(files.LegacyAgentKey, []byte("renewed-agent-key\n"), 0o600))
	return dbPath, files
}

func TestResetLostDataKeyDiscardsSealedSecrets(t *testing.T) {
	dbPath, files := lostLegacyNode(t)

	discards := 0
	preserved, err := ResetLostDataKey(dbPath, files, func(tx *Tx) error {
		discards++
		return tx.Delete("acme", "account")
	})
	require.NoError(t, err)
	assert.Equal(t, 1, discards)
	assert.Equal(t, dbPath+".pre-key-reset", preserved)
	assert.FileExists(t, files.StateKey)

	store, err := Open(dbPath)
	require.NoError(t, err)
	defer store.Close()
	sealed, err := store.Get("acme", "account")
	require.NoError(t, err)
	assert.Nil(t, sealed, "the discard callback runs in the reset transaction")
	id, err := store.Get("agent", "id")
	require.NoError(t, err)
	assert.Equal(t, []byte("node-1"), id, "state that is not sealed is kept")
	legacy, err := store.Get(dekBucket, legacyDEKKey)
	require.NoError(t, err)
	assert.Nil(t, legacy)
	enc, err := NewEncryptor(store, files)
	require.NoError(t, err, "the new state key unwraps the new data key")
	box, err := enc.Seal([]byte("fresh"))
	require.NoError(t, err)
	plain, err := enc.Open(box)
	require.NoError(t, err)
	assert.Equal(t, "fresh", string(plain))

	// The copy taken before the reset still holds the old data key and
	// secrets for recovery with an agent key found later.
	db, err := bbolt.Open(preserved, 0o600, &bbolt.Options{ReadOnly: true, Timeout: time.Second})
	require.NoError(t, err)
	defer db.Close()
	require.NoError(t, db.View(func(tx *bbolt.Tx) error {
		assert.Equal(t, mustHex(t, goldenLegacyWrappedDEK), tx.Bucket([]byte(dekBucket)).Get([]byte(legacyDEKKey)))
		assert.Equal(t, mustHex(t, goldenLegacySealed), tx.Bucket([]byte("acme")).Get([]byte("account")))
		return nil
	}))
}

func TestResetLostDataKeyRefusesRecoverableKeys(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T) (string, KeyFiles)
	}{
		{
			name: "fresh database",
			setup: func(t *testing.T) (string, KeyFiles) {
				dbPath := filepath.Join(t.TempDir(), "agent.state")
				store, err := Open(dbPath)
				require.NoError(t, err)
				require.NoError(t, store.Close())
				return dbPath, KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")}
			},
		},
		{
			name: "state key file missing",
			setup: func(t *testing.T) (string, KeyFiles) {
				dbPath := filepath.Join(t.TempDir(), "agent.state")
				files := KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")}
				store, err := Open(dbPath)
				require.NoError(t, err)
				_, err = NewEncryptor(store, files)
				require.NoError(t, err)
				require.NoError(t, store.Close())
				require.NoError(t, os.Remove(files.StateKey))
				return dbPath, files
			},
		},
		{
			name: "legacy key still unwraps",
			setup: func(t *testing.T) (string, KeyFiles) {
				store, dbPath, files := legacyNode(t)
				require.NoError(t, store.Close())
				return dbPath, files
			},
		},
		{
			name: "machine id unreadable",
			setup: func(t *testing.T) (string, KeyFiles) {
				store, dbPath, files := legacyNode(t)
				require.NoError(t, store.Close())
				require.NoError(t, os.Remove(files.LegacyMachineID))
				return dbPath, files
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dbPath, files := tc.setup(t)
			before, err := os.ReadFile(dbPath)
			require.NoError(t, err)

			_, err = ResetLostDataKey(dbPath, files, func(*Tx) error {
				t.Fatal("nothing may be discarded while the data key can still be recovered")
				return nil
			})
			require.ErrorIs(t, err, ErrDataKeyNotLost)
			assert.NoFileExists(t, dbPath+".pre-key-reset")
			assert.NoFileExists(t, files.StateKey)
			after, err := os.ReadFile(dbPath)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}

func TestResetLostDataKeyFailedDiscardChangesNothing(t *testing.T) {
	dbPath, files := lostLegacyNode(t)

	_, err := ResetLostDataKey(dbPath, files, func(tx *Tx) error {
		require.NoError(t, tx.Delete("acme", "account"))
		return errSimulatedCrash
	})
	require.ErrorIs(t, err, errSimulatedCrash)
	assert.FileExists(t, dbPath+".pre-key-reset", "a transaction error must never delete recovery material")
	_, keyErr := readStateKey(files.StateKey)
	require.NoError(t, keyErr, "a prepared key may remain after an aborted reset")

	store, err := Open(dbPath)
	require.NoError(t, err)
	defer store.Close()
	sealed, err := store.Get("acme", "account")
	require.NoError(t, err)
	assert.Equal(t, mustHex(t, goldenLegacySealed), sealed)
	legacy, err := store.Get(dekBucket, legacyDEKKey)
	require.NoError(t, err)
	assert.Equal(t, mustHex(t, goldenLegacyWrappedDEK), legacy)
	wrapped, err := store.Get(dekBucket, stateKeyDEKKey)
	require.NoError(t, err)
	assert.Nil(t, wrapped, "an aborted discard must not commit the new wrapping")
}

func TestResetLostDataKeyRequiresDurableRecoveryCopy(t *testing.T) {
	dbPath, files := lostLegacyNode(t)
	dbDir, err := filepath.EvalSymlinks(filepath.Dir(dbPath))
	require.NoError(t, err)
	before, err := os.ReadFile(dbPath)
	require.NoError(t, err)
	preserved, err := resetLostDataKey(dbPath, files, func(*Tx) error {
		t.Fatal("secrets must not be discarded without a durable recovery copy")
		return nil
	}, func(dir string) error {
		if dir == dbDir {
			return errSimulatedCrash
		}
		return fsyncDir(dir)
	})
	require.ErrorIs(t, err, errSimulatedCrash)
	assert.Equal(t, dbPath+PreResetSuffix, preserved)
	require.NoError(t, ValidateSnapshot(preserved))
	after, err := os.ReadFile(dbPath)
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

func TestResetLostDataKeyRefusesWhileStateIsOpen(t *testing.T) {
	dbPath, files := lostLegacyNode(t)
	live, err := Open(dbPath)
	require.NoError(t, err)
	defer live.Close()

	_, err = ResetLostDataKey(dbPath, files, func(*Tx) error {
		t.Fatal("a running agent's state must not be reset")
		return nil
	})
	require.ErrorContains(t, err, "stop the agent")
	assert.NoFileExists(t, files.StateKey)
}

func TestResetLostDataKeyKeepsAnEarlierPreservedCopy(t *testing.T) {
	dbPath, files := lostLegacyNode(t)
	earlier := []byte("earlier recovery copy")
	require.NoError(t, os.WriteFile(dbPath+".pre-key-reset", earlier, 0o600))

	_, err := ResetLostDataKey(dbPath, files, func(*Tx) error {
		t.Fatal("nothing may be discarded without a preserved copy")
		return nil
	})
	require.ErrorContains(t, err, ".pre-key-reset")
	got, err := os.ReadFile(dbPath + ".pre-key-reset")
	require.NoError(t, err)
	assert.Equal(t, earlier, got)
	assert.NoFileExists(t, files.StateKey)
}

func TestResetLostDataKeyRefusesInvalidReplacementKey(t *testing.T) {
	for _, kind := range []string{"short", "oversized", "public", "symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dbPath, files := lostLegacyNode(t)
			switch kind {
			case "short":
				require.NoError(t, os.WriteFile(files.StateKey, []byte("short"), 0o600))
			case "oversized":
				require.NoError(t, os.WriteFile(files.StateKey, make([]byte, stateKeySize+1), 0o600))
			case "public":
				require.NoError(t, os.WriteFile(files.StateKey, make([]byte, stateKeySize), 0o600))
				require.NoError(t, os.Chmod(files.StateKey, 0o644))
			case "symlink":
				require.NoError(t, os.Symlink(files.LegacyAgentKey, files.StateKey))
			case "directory":
				require.NoError(t, os.Mkdir(files.StateKey, 0o700))
			}
			before, err := os.ReadFile(dbPath)
			require.NoError(t, err)
			_, err = ResetLostDataKey(dbPath, files, func(*Tx) error {
				t.Fatal("an unusable replacement key must be rejected before discarding secrets")
				return nil
			})
			require.Error(t, err)
			after, err := os.ReadFile(dbPath)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}

func TestResetLostDataKeyRefusesMalformedLegacyRecord(t *testing.T) {
	for _, size := range []int{0, 1, 59, 61, 1024} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			dbPath, files := lostLegacyNode(t)
			require.NoError(t, os.Remove(files.LegacyAgentKey))
			store, err := Open(dbPath)
			require.NoError(t, err)
			require.NoError(t, store.Set(dekBucket, legacyDEKKey, make([]byte, size)))
			require.NoError(t, store.Close())
			_, err = ResetLostDataKey(dbPath, files, func(*Tx) error {
				t.Fatal("a missing identity key must not make a malformed record eligible for reset")
				return nil
			})
			require.ErrorIs(t, err, ErrDataKeyNotLost)
			assert.NoFileExists(t, files.StateKey)
		})
	}
}

func TestNewEncryptorPreservesUnownedTempLookalikes(t *testing.T) {
	for _, kind := range []string{"unrelated file", "another database"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, ".state.key.tmp-123")
			if kind == "another database" {
				live, err := Open(path)
				require.NoError(t, err)
				defer live.Close()
				require.NoError(t, live.Set("agent", "id", []byte("live")))
			} else {
				require.NoError(t, os.WriteFile(path, []byte("operator recovery material"), 0o600))
			}
			before, err := os.ReadFile(path)
			require.NoError(t, err)
			store, err := Open(filepath.Join(dir, "agent.state"))
			require.NoError(t, err)
			defer store.Close()
			_, err = NewEncryptor(store, KeyFiles{StateKey: filepath.Join(dir, "state.key")})
			require.NoError(t, err)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, before, after)
		})
	}
}

// A leftover beside the state key can be the only copy of a key that was
// being published, so it is reported, never removed.
func TestNewEncryptorReportsStateKeyTempLeftovers(t *testing.T) {
	logs := captureLogs(t)
	dir := t.TempDir()
	leftover := filepath.Join(dir, ".state.key.tmp-123")
	require.NoError(t, os.WriteFile(leftover, bytes.Repeat([]byte{7}, stateKeySize), 0o600))
	unrelated := filepath.Join(dir, ".state.key.tmp-12a")
	require.NoError(t, os.WriteFile(unrelated, []byte("x"), 0o600))
	store, err := Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close()

	_, err = NewEncryptor(store, KeyFiles{StateKey: filepath.Join(dir, "state.key")})
	require.NoError(t, err)

	assert.FileExists(t, leftover)
	out := logs.String()
	assert.Contains(t, out, leftover)
	assert.Contains(t, out, "needs operator review")
	assert.NotContains(t, out, unrelated)
}
