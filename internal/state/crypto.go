package state

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"go.etcd.io/bbolt"
	bolterrors "go.etcd.io/bbolt/errors"
	"golang.org/x/crypto/hkdf"
)

// Secrets sealed in the state store share one random data encryption key
// (DEK). The DEK is stored wrapped by a key encryption key (KEK), and the
// record name says which KEK wraps it:
//
//   - state_key_dek: the KEK comes from the state key, 32 random bytes the
//     agent creates once at state.key_path and never rotates. Once this
//     record exists it is the only wrapping NewEncryptor reads.
//   - encrypted_dek: the legacy KEK came from agent-key.pem salted with
//     /etc/machine-id. Certificate renewal and re-registration replace
//     agent-key.pem, so this wrapping broke on the first renewal.
//
// NewEncryptor migrates a legacy wrapping by adding state_key_dek in the
// bbolt transaction that read the legacy record, after the state key file
// is durable on disk. A crash at any step therefore leaves either the
// legacy wrapping alone or both wrappings, each next to the key file it
// needs, and the next start finishes the job. The legacy record is left in
// place: an agent rolled back to an older build keeps reading the same DEK
// instead of generating a new one and stranding what was sealed since.
const (
	dekBucket      = "encryption"
	legacyDEKKey   = "encrypted_dek"
	stateKeyDEKKey = "state_key_dek"
	dekSize        = 32 // AES-256
	stateKeySize   = 32

	legacyKEKInfo = "phpanel-agent-dek-v1"
	stateKEKInfo  = "phpanel-agent-state-kek-v1"
)

// stateKeyDEKAAD binds a state-key wrapping to its record, so the bytes
// cannot be passed off as any other ciphertext under the same key.
var stateKeyDEKAAD = []byte(dekBucket + "/" + stateKeyDEKKey)

var (
	// ErrStateKeyMissing reports a data key wrapped by the state key while
	// the state key file is gone. NewEncryptor never creates a new state
	// key in that case, so restoring the original file recovers everything.
	ErrStateKeyMissing = errors.New("state key file is missing")

	// ErrStateKeyMismatch reports a state key file that does not unwrap the
	// stored data key.
	ErrStateKeyMismatch = errors.New("state key file does not unwrap the stored data key")

	// ErrLegacyKeyLost reports a data key that still has only its legacy
	// wrapping while the current agent-key.pem and machine id no longer
	// unwrap it: the agent key was replaced before this agent migrated it.
	ErrLegacyKeyLost = errors.New("stored data key is wrapped by a replaced agent key")

	// ErrLegacyMigrationPending means the legacy wrapping is still authoritative.
	// Callers must not rotate or replace the identity key until migration succeeds,
	// even if the immediate error (permissions, disk space, or machine ID) is fixed.
	ErrLegacyMigrationPending = errors.New("legacy state key migration is incomplete")

	// ErrDataKeyNotLost reports a ResetLostDataKey refused because the
	// stored data key is absent, wrapped by the state key, or still
	// readable: restoring the right key file recovers it.
	ErrDataKeyNotLost = errors.New("the stored data key is not lost")

	errCorruptDataKeyRecord = errors.New("stored data key record is corrupt")
	errLegacyAgentKeyAbsent = errors.New("agent key file is absent")
)

type Encryptor struct {
	aead cipher.AEAD
}

// KeyFiles names the files the key encryption key is derived from.
type KeyFiles struct {
	// StateKey is the state key file. NewEncryptor creates it on first use
	// and never replaces it.
	StateKey string
	// LegacyAgentKey and LegacyMachineID are read only to migrate a data
	// key that still has only its legacy wrapping.
	LegacyAgentKey  string
	LegacyMachineID string
}

// AgentKeyFiles returns the key files of an installed agent: the state key
// at stateKeyPath and, for migration only, agent-key.pem in certsDir and
// /etc/machine-id.
func AgentKeyFiles(stateKeyPath, certsDir string) KeyFiles {
	return KeyFiles{
		StateKey:        stateKeyPath,
		LegacyAgentKey:  filepath.Join(certsDir, "agent-key.pem"),
		LegacyMachineID: "/etc/machine-id",
	}
}

// faultPoint names a step of NewEncryptor after which tests simulate a
// crash.
type faultPoint int

const (
	afterLegacyUnwrap faultPoint = iota + 1
	afterStateKeyCreated
	afterDEKWrapped
)

// NewEncryptor loads the data key from store, creating it and the state key
// on first use and migrating a legacy wrapping. It never replaces a stored
// data key or an existing state key file; when neither available key
// unwraps the stored data key it returns an error that wraps
// ErrStateKeyMissing, ErrStateKeyMismatch or ErrLegacyKeyLost and leaves
// the store and the key files as they were. Failed legacy migrations also
// wrap ErrLegacyMigrationPending: callers must preserve the identity key.
// A failure after key publication can leave a state key for the next retry.
func NewEncryptor(store *Store, files KeyFiles) (*Encryptor, error) {
	return newEncryptor(store, files, nil)
}

func newEncryptor(store *Store, files KeyFiles, fault func(faultPoint) error) (*Encryptor, error) {
	return newEncryptorWithKeySync(store, files, fault, fsyncDir)
}

func newEncryptorWithKeySync(store *Store, files KeyFiles, fault func(faultPoint) error, syncDir func(string) error) (*Encryptor, error) {
	if store == nil {
		return nil, errors.New("state encryptor: nil state store")
	}
	if strings.TrimSpace(files.StateKey) == "" {
		return nil, errors.New("state encryptor: state key path is required")
	}
	if fault == nil {
		fault = func(faultPoint) error { return nil }
	}

	// A leftover beside the key can be the only copy of a key being
	// published, so it is reported and kept.
	cleanTempFiles(filepath.Dir(files.StateKey), "", stateKeyTempPattern(files.StateKey))

	var dek []byte
	legacyOnly := false
	err := store.db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(dekBucket))
		if err != nil {
			return fmt.Errorf("open %s bucket: %w", dekBucket, err)
		}
		if wrapped := b.Get([]byte(stateKeyDEKKey)); wrapped != nil {
			dek, err = openStateKeyDEK(files.StateKey, wrapped)
			return err
		}

		if legacy := b.Get([]byte(legacyDEKKey)); legacy != nil {
			legacyOnly = true
			dek, err = openLegacyDEK(files, legacy)
			if err != nil {
				return err
			}
			if err := fault(afterLegacyUnwrap); err != nil {
				return err
			}
		} else {
			dek = make([]byte, dekSize)
			if _, err := rand.Read(dek); err != nil {
				return fmt.Errorf("generate data key: %w", err)
			}
		}

		key, err := loadOrCreateStateKey(files.StateKey, syncDir)
		if err != nil {
			return err
		}
		if err := fault(afterStateKeyCreated); err != nil {
			return err
		}
		wrapped, err := wrapDEK(key, dek)
		if err != nil {
			return err
		}
		if err := b.Put([]byte(stateKeyDEKKey), wrapped); err != nil {
			return fmt.Errorf("store wrapped data key: %w", err)
		}
		return fault(afterDEKWrapped)
	})
	if err != nil {
		if legacyOnly {
			return nil, fmt.Errorf("%w; preserve the agent key and retry before registration or renewal: %w", ErrLegacyMigrationPending, err)
		}
		return nil, err
	}

	aead, err := newAEAD(dek)
	if err != nil {
		return nil, fmt.Errorf("create data key cipher: %w", err)
	}
	return &Encryptor{aead: aead}, nil
}

// PreResetSuffix names the copy ResetLostDataKey keeps of the state
// database, at the state path plus this suffix. config.ValidateStateKeyPath
// reserves the same name.
const PreResetSuffix = ".pre-key-reset"

// ResetLostDataKey recovers a node whose data key has only its legacy
// wrapping and can no longer be unwrapped (ErrLegacyKeyLost). The agent
// never replaces such a key itself, so without this the node waits for the
// lost agent key forever. It is an offline operation and refuses while
// another process holds the state database.
//
// It copies the database to statePath+PreResetSuffix, the only material an
// agent key found later could still recover the secrets from. Then, in one
// transaction, it checks again that the key is lost, calls discard to
// remove every record sealed under it, and replaces the legacy wrapping
// with a new data key wrapped by the state key at files.StateKey. That key
// file and the recovery copy must be durable before the transaction starts.
// A failed attempt can leave a new state key and a recovery copy, but never
// commits the discard without its replacement wrapping. The recovery copy
// is retained on errors, including an uncertain commit. Other key states fail with
// ErrDataKeyNotLost before anything is written. It returns the copy's path.
func ResetLostDataKey(statePath string, files KeyFiles, discard func(*Tx) error) (string, error) {
	return resetLostDataKey(statePath, files, discard, fsyncDir)
}

func resetLostDataKey(statePath string, files KeyFiles, discard func(*Tx) error, syncDir func(string) error) (string, error) {
	if strings.TrimSpace(files.StateKey) == "" {
		return "", errors.New("state key path is required")
	}
	if discard == nil {
		return "", errors.New("sealed secret discard function is required")
	}
	if _, err := os.Lstat(statePath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("%w: there is no state database at %s", ErrDataKeyNotLost, statePath)
		}
		return "", fmt.Errorf("stat state database: %w", err)
	}
	store, err := open(statePath, lockProbeTimeout)
	if errors.Is(err, bolterrors.ErrTimeout) {
		return "", fmt.Errorf("state database %s is locked; stop the agent before resetting its key", statePath)
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = store.Close() }()

	if err := store.db.View(func(tx *bbolt.Tx) error { return checkDataKeyLost(tx, files) }); err != nil {
		return "", err
	}
	preserved := statePath + PreResetSuffix
	if _, err := os.Lstat(preserved); err == nil {
		return "", fmt.Errorf("%s already exists; move it somewhere safe before resetting again", preserved)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("stat %s: %w", preserved, err)
	}
	key, err := loadOrCreateStateKey(files.StateKey, syncDir)
	if err != nil {
		return "", fmt.Errorf("prepare replacement state key: %w", err)
	}
	dek := make([]byte, dekSize)
	if _, err := rand.Read(dek); err != nil {
		return "", fmt.Errorf("generate replacement data key: %w", err)
	}
	wrapped, err := wrapDEK(key, dek)
	if err != nil {
		return "", fmt.Errorf("wrap replacement data key: %w", err)
	}
	if _, err := store.snapshotToFile(preserved, true); err != nil {
		return "", fmt.Errorf("preserve state database: %w", err)
	}
	// SnapshotToFile normally treats directory sync as best effort. This
	// copy is the sole recovery material for a destructive operation.
	if err := syncStateKeyDirs(filepath.Dir(preserved), syncDir); err != nil {
		return preserved, fmt.Errorf("sync recovery copy %s; state was not reset: %w", preserved, err)
	}
	err = store.Transact(func(tx *Tx) error {
		if err := checkDataKeyLost(tx.tx, files); err != nil {
			return err
		}
		if err := discard(tx); err != nil {
			return fmt.Errorf("discard sealed secrets: %w", err)
		}
		if err := tx.Delete(dekBucket, legacyDEKKey); err != nil {
			return err
		}
		return tx.Put(dekBucket, stateKeyDEKKey, wrapped)
	})
	if err != nil {
		// A commit/sync error does not prove that the old metadata is still
		// authoritative on disk. Never remove the only recovery copy.
		return preserved, fmt.Errorf("reset state data key failed; keep recovery copy %s: %w", preserved, err)
	}
	return preserved, nil
}

// checkDataKeyLost returns nil only when the data key has just its legacy
// wrapping and the legacy key files no longer unwrap it.
func checkDataKeyLost(tx *bbolt.Tx, files KeyFiles) error {
	var legacy []byte
	if b := tx.Bucket([]byte(dekBucket)); b != nil {
		if b.Get([]byte(stateKeyDEKKey)) != nil {
			return fmt.Errorf("%w: it is wrapped by the state key; restore %s from backup instead", ErrDataKeyNotLost, files.StateKey)
		}
		legacy = b.Get([]byte(legacyDEKKey))
	}
	if legacy == nil {
		return fmt.Errorf("%w: the state database holds no data key; the agent creates one on start", ErrDataKeyNotLost)
	}
	_, err := openLegacyDEK(files, legacy)
	switch {
	case err == nil:
		return fmt.Errorf("%w: %s still unwraps it; start the agent to migrate it", ErrDataKeyNotLost, files.LegacyAgentKey)
	case errors.Is(err, ErrLegacyKeyLost):
		return nil
	default:
		return fmt.Errorf("%w: %w", ErrDataKeyNotLost, err)
	}
}

func (e *Encryptor) Seal(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return e.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (e *Encryptor) Open(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < e.aead.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce := ciphertext[:e.aead.NonceSize()]
	return e.aead.Open(nil, nonce, ciphertext[e.aead.NonceSize():], nil)
}

func openStateKeyDEK(path string, wrapped []byte) ([]byte, error) {
	key, err := readStateKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: the stored data key is wrapped by %s; restore that file from backup, the agent does not create a new one while the state database depends on it", ErrStateKeyMissing, path)
	}
	if err != nil {
		return nil, err
	}
	dek, err := unwrapDEK(key, wrapped)
	if errors.Is(err, errCorruptDataKeyRecord) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not the state key this state database was written with; restore the matching state key from backup", ErrStateKeyMismatch, path)
	}
	return dek, nil
}

func openLegacyDEK(files KeyFiles, wrapped []byte) ([]byte, error) {
	// Validate the record before classifying a missing identity key as a
	// lost DEK. Corruption is not evidence that secrets may be discarded.
	if len(wrapped) != 12+dekSize+16 { // AES-GCM nonce and authentication tag sizes.
		return nil, fmt.Errorf("%w: %s holds %d bytes", errCorruptDataKeyRecord, legacyDEKKey, len(wrapped))
	}
	if strings.TrimSpace(files.LegacyAgentKey) == "" || strings.TrimSpace(files.LegacyMachineID) == "" {
		return nil, errors.New("the stored data key has only its legacy wrapping and no legacy key files are configured")
	}
	lost := func() error {
		return fmt.Errorf("%w: %s and %s no longer unwrap it; certificate renewal or re-registration replaced the agent key, or the machine id changed, before the data key moved under %s, so the secrets sealed in the state database cannot be decrypted with the files on this host",
			ErrLegacyKeyLost, files.LegacyAgentKey, files.LegacyMachineID, files.StateKey)
	}

	kek, err := deriveLegacyKEK(files.LegacyAgentKey, files.LegacyMachineID)
	if errors.Is(err, errLegacyAgentKeyAbsent) {
		return nil, lost()
	}
	if err != nil {
		return nil, fmt.Errorf("derive legacy key encryption key: %w", err)
	}
	aead, err := newAEAD(kek)
	if err != nil {
		return nil, fmt.Errorf("create legacy key cipher: %w", err)
	}
	dek, err := aead.Open(nil, wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():], nil)
	if err != nil {
		return nil, lost()
	}
	return dek, nil
}

// deriveLegacyKEK reproduces the key encryption key of agents that predate
// the state key. It is read-only: nothing is wrapped with it any more.
func deriveLegacyKEK(agentKeyPath, machineIDPath string) ([]byte, error) {
	secret, err := os.ReadFile(agentKeyPath) // #nosec G304 -- agent-key.pem under the configured certs_dir
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", errLegacyAgentKeyAbsent, agentKeyPath)
	}
	if err != nil {
		return nil, fmt.Errorf("read agent key: %w", err)
	}
	salt, err := os.ReadFile(machineIDPath) // #nosec G304 -- machineIDPath is /etc/machine-id or a test fixture
	if err != nil {
		return nil, fmt.Errorf("read machine id: %w", err)
	}
	salt = []byte(strings.TrimSpace(string(salt)))
	return hkdfKey(secret, salt, legacyKEKInfo)
}

// deriveStateKEK derives the key encryption key from the state key. There
// is no salt: the state key is uniformly random, so HKDF needs none, and a
// host-bound salt such as /etc/machine-id would make the data key depend
// on a file the agent does not own. The machine id changes when an image
// is re-sealed or a host is rebuilt, and it would stop an operator from
// restoring the state database together with its key file on a new host.
func deriveStateKEK(key []byte) ([]byte, error) {
	return hkdfKey(key, nil, stateKEKInfo)
}

func hkdfKey(secret, salt []byte, info string) ([]byte, error) {
	kek := make([]byte, dekSize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt, []byte(info)), kek); err != nil {
		return nil, fmt.Errorf("HKDF expand: %w", err)
	}
	return kek, nil
}

func wrapDEK(key, dek []byte) ([]byte, error) {
	aead, err := stateKeyAEAD(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return aead.Seal(nonce, nonce, dek, stateKeyDEKAAD), nil
}

func unwrapDEK(key, wrapped []byte) ([]byte, error) {
	aead, err := stateKeyAEAD(key)
	if err != nil {
		return nil, err
	}
	if len(wrapped) != aead.NonceSize()+dekSize+aead.Overhead() {
		return nil, fmt.Errorf("%w: %s holds %d bytes", errCorruptDataKeyRecord, stateKeyDEKKey, len(wrapped))
	}
	return aead.Open(nil, wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():], stateKeyDEKAAD)
}

func stateKeyAEAD(key []byte) (cipher.AEAD, error) {
	kek, err := deriveStateKEK(key)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(kek)
	if err != nil {
		return nil, fmt.Errorf("create state key cipher: %w", err)
	}
	return aead, nil
}

func loadOrCreateStateKey(path string, syncDir func(string) error) ([]byte, error) {
	key, err := readStateKeyFile(path, true)
	if errors.Is(err, fs.ErrNotExist) {
		key, err = createStateKey(path)
		if errors.Is(err, fs.ErrExist) {
			// Another process published a key first; use that one, but
			// do not assume the publisher finished syncing its path.
			key, err = readStateKeyFile(path, true)
		}
	}
	if err != nil {
		return nil, err
	}
	// An existing file can be an interrupted publication. Its inode and
	// every directory entry leading to it must be durable before committing
	// a wrapping, including parents created by an interrupted MkdirAll.
	if err := syncStateKeyDirs(filepath.Dir(path), syncDir); err != nil {
		return nil, fmt.Errorf("sync state key path: %w", err)
	}
	return key, nil
}

// readStateKey reads the state key without following a symlink. It refuses
// anything but a regular file of exactly stateKeySize bytes that is owned by
// the user running the agent and grants no group or other access. A
// missing file yields an error that matches fs.ErrNotExist.
func readStateKey(path string) ([]byte, error) {
	return readStateKeyFile(path, false)
}

func readStateKeyFile(path string, durable bool) ([]byte, error) {
	// O_NONBLOCK lets fstat reject FIFOs without waiting for a writer.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- path is state.key_path from the agent config
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("state key file %s is a symbolic link; set state.key_path to the file itself", path)
	}
	if err != nil {
		return nil, fmt.Errorf("open state key file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat state key file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("state key file %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("state key file %s has mode %04o; it must not grant group or other access (chmod 600)", path, perm)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int64(st.Uid) != int64(os.Geteuid()) {
		return nil, fmt.Errorf("state key file %s is owned by uid %d, not by uid %d running the agent", path, st.Uid, os.Geteuid())
	}
	if info.Size() != stateKeySize {
		return nil, fmt.Errorf("state key file %s holds %d bytes; a state key is exactly %d bytes", path, info.Size(), stateKeySize)
	}
	key := make([]byte, stateKeySize)
	if _, err := io.ReadFull(f, key); err != nil {
		return nil, fmt.Errorf("read state key file %s: %w", path, err)
	}
	if durable {
		if err := f.Sync(); err != nil {
			return nil, fmt.Errorf("sync state key file %s: %w", path, err)
		}
	}
	return key, nil
}

// createStateKey generates a state key and publishes it at path. The key
// is written to a temp file opened with O_EXCL, synced, then linked into
// place: link(2) fails with EEXIST when anything, even a dangling symlink,
// holds the name, so an existing key is never overwritten and a key is
// never visible half-written. The directory is synced before returning so
// the name is durable before any data key is wrapped with the key.
func createStateKey(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create state key directory: %w", err)
	}
	key := make([]byte, stateKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate state key: %w", err)
	}

	tmp, err := os.CreateTemp(dir, stateKeyTempPattern(path))
	if err != nil {
		return nil, fmt.Errorf("create state key temp file: %w", err)
	}
	tmpName := tmp.Name()
	if err := writeKeyFile(tmp, key); err != nil {
		return nil, errors.Join(err, os.Remove(tmpName))
	}
	if err := os.Link(tmpName, path); err != nil {
		return nil, errors.Join(fmt.Errorf("publish state key: %w", err), os.Remove(tmpName))
	}
	if err := os.Remove(tmpName); err != nil {
		return nil, fmt.Errorf("remove state key temp file: %w", err)
	}
	if err := syncStateKeyDirs(dir, fsyncDir); err != nil {
		return nil, fmt.Errorf("sync state key directory: %w", err)
	}
	return key, nil
}

// stateKeyTempPattern is the os.CreateTemp pattern of the file
// createStateKey links into place at path.
func stateKeyTempPattern(path string) string {
	return "." + filepath.Base(path) + ".tmp-*"
}

// syncStateKeyDirs persists the key's name and any newly created parent
// directories, leaf first. Syncing only the leaf cannot persist its own
// entry in its parent. Resolve aliases so the actual ancestors are synced.
func syncStateKeyDirs(dir string, syncDir func(string) error) error {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	for {
		if err := syncDir(dir); err != nil {
			return fmt.Errorf("sync directory %s: %w", dir, err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		dir = parent
	}
}

// writeKeyFile writes key to f with mode 0600, syncs it and closes it.
func writeKeyFile(f *os.File, key []byte) error {
	if err := f.Chmod(0o600); err != nil {
		return errors.Join(fmt.Errorf("chmod state key temp file: %w", err), f.Close())
	}
	if _, err := f.Write(key); err != nil {
		return errors.Join(fmt.Errorf("write state key temp file: %w", err), f.Close())
	}
	if err := f.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync state key temp file: %w", err), f.Close())
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close state key temp file: %w", err)
	}
	return nil
}

// fsyncDir makes a new directory entry durable. Unlike syncDir it reports
// failure, because a data key must never be wrapped with a key file whose
// name can still vanish on power loss.
func fsyncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- directory of the configured state key path
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		return errors.Join(err, d.Close())
	}
	return d.Close()
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
