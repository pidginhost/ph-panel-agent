package mail

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// memStateBackend is a tiny in-memory replacement for state.Store
// scoped to the master-credential bucket. Concurrent-safe so the
// rotation test can exercise Ensure twice in sequence without
// surprises.
type memStateBackend struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemStateBackend() *memStateBackend {
	return &memStateBackend{data: map[string][]byte{}}
}

func (m *memStateBackend) key(bucket, key string) string { return bucket + "/" + key }

func (m *memStateBackend) Get(bucket, key string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[m.key(bucket, key)]
	if !ok {
		return nil, nil
	}
	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

func (m *memStateBackend) Set(bucket, key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]byte, len(value))
	copy(cp, value)
	m.data[m.key(bucket, key)] = cp
	return nil
}

func (m *memStateBackend) Delete(bucket, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, m.key(bucket, key))
	return nil
}

// memEncryptor implements stateEncryptor with a deterministic
// AES-256-GCM key. Real production code uses state.Encryptor with a
// machine-bound KEK; for unit tests an in-memory key is enough to
// exercise the seal/open round-trip.
type memEncryptor struct {
	aead cipher.AEAD
}

func newMemEncryptor(t *testing.T) *memEncryptor {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	return &memEncryptor{aead: gcm}
}

func (e *memEncryptor) Seal(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return e.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (e *memEncryptor) Open(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < e.aead.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := ciphertext[:e.aead.NonceSize()]
	return e.aead.Open(nil, nonce, ciphertext[e.aead.NonceSize():], nil)
}

func newTestProvisioner(t *testing.T, root string, version dovecotVersion, opts ...MasterOption) (*MasterCredentialProvisioner, *memStateBackend) {
	t.Helper()
	store := newMemStateBackend()
	enc := newMemEncryptor(t)
	exec := platform.NewMockExecutor()
	combined := append([]MasterOption{
		WithFilesystemRoot(root),
		WithVersionOverride(version),
		WithMasterUsersOwnership(-1, -1),
		WithSkipReload(true),
	}, opts...)
	p, err := NewMasterCredentialProvisioner(store, enc, exec, nil, combined...)
	require.NoError(t, err)
	return p, store
}

func TestNewMasterCredentialProvisionerDefaultsMasterUsersRootDovecot(t *testing.T) {
	p, err := NewMasterCredentialProvisioner(newMemStateBackend(), newMemEncryptor(t), platform.NewMockExecutor(), nil)
	require.NoError(t, err)

	assert.Equal(t, 0, p.usersOwnerUID)
	assert.Equal(t, -1, p.usersOwnerGID)
	assert.Equal(t, "dovecot", p.usersGroup)
}

func TestEnsure_GeneratesCredentialAndRendersFiles_V23(t *testing.T) {
	root := t.TempDir()
	p, store := newTestProvisioner(t, root, dovecotV23)

	require.NoError(t, p.Ensure(context.Background()))

	usersPath := filepath.Join(root, "etc/dovecot/master-users")
	confPath := filepath.Join(root, "etc/dovecot/conf.d/95-phpanel-webmail-master.conf")

	users := mustRead(t, usersPath)
	assert.True(t, strings.HasPrefix(users, masterUsername+":{SHA512-CRYPT}$6$"),
		"users file does not start with master user + SHA512-CRYPT prefix: %q", users)
	assert.True(t, strings.HasSuffix(users, "\n"))
	assert.Equal(t, 1, strings.Count(users, "\n"), "users file must have exactly one entry")

	conf := mustRead(t, confPath)
	assert.Contains(t, conf, "auth_master_user_separator = *")
	assert.Contains(t, conf, "passdb {")
	assert.Contains(t, conf, "args = "+usersPath)
	assert.NotContains(t, conf, "passdb phpanel_webmail_master {",
		"2.3 template must use unnamed passdb block")

	assertFileMode(t, usersPath, 0o640)
	assertFileMode(t, confPath, 0o640)

	// Stored credential is present and password is the unpadded
	// base64url 43-character form (32 random bytes).
	pw := mustReadStateString(t, store, p, masterStatePassKey)
	assert.Len(t, pw, 43, "password should be 43 chars unpadded base64url for 32 bytes")
	salt := mustReadStateString(t, store, p, masterStateSaltKey)
	assert.LessOrEqual(t, len(salt), 16)
	assert.NotEmpty(t, salt)
	// Salt characters belong to the SHA512-CRYPT alphabet.
	for _, r := range salt {
		ok := (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '.' || r == '/'
		assert.True(t, ok, "salt char %q not in SHA512-CRYPT alphabet", r)
	}

	// File content must not include the plain-text password.
	assert.NotContains(t, users, pw, "rendered file leaks plain-text master password")
	assert.NotContains(t, conf, pw)
}

func TestEnsure_RendersV24NamedPassdb(t *testing.T) {
	root := t.TempDir()
	p, _ := newTestProvisioner(t, root, dovecotV24)
	require.NoError(t, p.Ensure(context.Background()))

	conf := mustRead(t, filepath.Join(root, "etc/dovecot/conf.d/95-phpanel-webmail-master.conf"))
	assert.Contains(t, conf, "passdb phpanel_webmail_master {")
	assert.Contains(t, conf, "passwd_file_path = "+filepath.Join(root, "etc/dovecot/master-users"))
	assert.NotContains(t, conf, "args = ")
}

func TestEnsure_IdempotentAcrossBoots(t *testing.T) {
	root := t.TempDir()
	p, _ := newTestProvisioner(t, root, dovecotV23)

	require.NoError(t, p.Ensure(context.Background()))
	usersPath := filepath.Join(root, "etc/dovecot/master-users")
	confPath := filepath.Join(root, "etc/dovecot/conf.d/95-phpanel-webmail-master.conf")

	firstUsers := mustRead(t, usersPath)
	firstConf := mustRead(t, confPath)
	firstUsersStat, err := os.Stat(usersPath)
	require.NoError(t, err)

	// Second Ensure must not touch files: same content, same
	// modtime (best effort — we tolerate a 1ns drift on
	// filesystems that round timestamps but rewriting would shift
	// the inode mtime by many ns).
	require.NoError(t, p.Ensure(context.Background()))
	secondUsers := mustRead(t, usersPath)
	secondConf := mustRead(t, confPath)
	secondUsersStat, err := os.Stat(usersPath)
	require.NoError(t, err)

	assert.Equal(t, firstUsers, secondUsers, "users file changed across boots")
	assert.Equal(t, firstConf, secondConf, "conf file changed across boots")
	assert.True(t, firstUsersStat.ModTime().Equal(secondUsersStat.ModTime()),
		"users file mtime changed across idempotent Ensure (first=%v second=%v)",
		firstUsersStat.ModTime(), secondUsersStat.ModTime())
}

func TestEnsure_RepairsMetadataWhenContentMatches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode assertions are not meaningful on Windows")
	}
	root := t.TempDir()
	p, _ := newTestProvisioner(t, root, dovecotV23)
	require.NoError(t, p.Ensure(context.Background()))

	usersPath := filepath.Join(root, "etc/dovecot/master-users")
	confPath := filepath.Join(root, "etc/dovecot/conf.d/95-phpanel-webmail-master.conf")
	require.NoError(t, os.Chmod(usersPath, 0o666))
	require.NoError(t, os.Chmod(confPath, 0o666))

	require.NoError(t, p.Ensure(context.Background()))

	assertFileMode(t, usersPath, 0o640)
	assertFileMode(t, confPath, 0o640)
}

func TestEnsure_IgnoresStaleFixedTempFile(t *testing.T) {
	root := t.TempDir()
	p, _ := newTestProvisioner(t, root, dovecotV23)
	usersPath := filepath.Join(root, "etc/dovecot/master-users")
	require.NoError(t, os.MkdirAll(filepath.Dir(usersPath), 0o755))
	require.NoError(t, os.WriteFile(usersPath+".tmp", []byte("stale"), 0o600))

	require.NoError(t, p.Ensure(context.Background()))

	require.FileExists(t, usersPath)
	assert.Equal(t, "stale", mustRead(t, usersPath+".tmp"), "stale fixed temp path must be left untouched")
}

func TestEnsure_AppliesConfiguredMasterUsersGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX ownership assertions are not meaningful on Windows")
	}
	root := t.TempDir()
	p, _ := newTestProvisioner(t, root, dovecotV23, WithMasterUsersOwnership(-1, os.Getgid()))

	require.NoError(t, p.Ensure(context.Background()))

	st, err := os.Stat(filepath.Join(root, "etc/dovecot/master-users"))
	require.NoError(t, err)
	sysStat, ok := st.Sys().(*syscall.Stat_t)
	require.True(t, ok, "expected syscall.Stat_t")
	assert.Equal(t, uint32(os.Getgid()), sysStat.Gid)
}

func TestEnsure_ValidatesDovecotConfigBeforeReload(t *testing.T) {
	root := t.TempDir()
	plat := &masterTestPlatform{}
	p, _ := newTestProvisioner(t, root, dovecotV23, WithSkipReload(false))
	p.platform = plat

	require.NoError(t, p.Ensure(context.Background()))

	assert.Equal(t, []string{"validate:dovecot", "reload:dovecot"}, plat.calls)
	plat.calls = nil
	require.NoError(t, p.Ensure(context.Background()))
	assert.Empty(t, plat.calls, "unchanged files must not validate or reload Dovecot")
}

func TestEnsure_ValidationFailureSkipsReload(t *testing.T) {
	root := t.TempDir()
	plat := &masterTestPlatform{validateErr: errors.New("doveconf failed")}
	p, _ := newTestProvisioner(t, root, dovecotV23, WithSkipReload(false))
	p.platform = plat

	err := p.Ensure(context.Background())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "validate dovecot config")
	assert.Equal(t, []string{"validate:dovecot"}, plat.calls)
}

func TestRotateMaster_ChangesPasswordAndHash(t *testing.T) {
	root := t.TempDir()
	p, _ := newTestProvisioner(t, root, dovecotV23)
	require.NoError(t, p.Ensure(context.Background()))
	usersPath := filepath.Join(root, "etc/dovecot/master-users")
	firstUsers := mustRead(t, usersPath)

	require.NoError(t, p.RotateMaster(context.Background()))
	secondUsers := mustRead(t, usersPath)

	assert.NotEqual(t, firstUsers, secondUsers, "rotation must change hash")
	assert.True(t, strings.HasPrefix(secondUsers, masterUsername+":{SHA512-CRYPT}$6$"))
}

func TestLoadPasswordReturnsProvisionedSecretAndTracksRotation(t *testing.T) {
	root := t.TempDir()
	p, store := newTestProvisioner(t, root, dovecotV23)
	require.NoError(t, p.Ensure(context.Background()))

	firstWant := mustReadStateString(t, store, p, masterStatePassKey)
	firstGot, err := p.LoadPassword(context.Background())
	require.NoError(t, err)
	assert.Equal(t, firstWant, string(firstGot))

	require.NoError(t, p.RotateMaster(context.Background()))
	secondWant := mustReadStateString(t, store, p, masterStatePassKey)
	secondGot, err := p.LoadPassword(context.Background())
	require.NoError(t, err)
	assert.Equal(t, secondWant, string(secondGot))
	assert.NotEqual(t, string(firstGot), string(secondGot), "rotation must change the loaded password")
}

func TestLoadPasswordWithoutCredentialReturnsSentinel(t *testing.T) {
	root := t.TempDir()
	p, _ := newTestProvisioner(t, root, dovecotV23)

	_, err := p.LoadPassword(context.Background())

	assert.ErrorIs(t, err, ErrCredentialNotProvisioned)
}

func TestRemoveMaster_DeletesBothFilesAndIsIdempotent(t *testing.T) {
	root := t.TempDir()
	p, _ := newTestProvisioner(t, root, dovecotV23)
	require.NoError(t, p.Ensure(context.Background()))

	usersPath := filepath.Join(root, "etc/dovecot/master-users")
	confPath := filepath.Join(root, "etc/dovecot/conf.d/95-phpanel-webmail-master.conf")
	require.FileExists(t, usersPath)
	require.FileExists(t, confPath)

	require.NoError(t, p.RemoveMaster(context.Background()))
	_, err := os.Stat(usersPath)
	assert.True(t, errors.Is(err, os.ErrNotExist))
	_, err = os.Stat(confPath)
	assert.True(t, errors.Is(err, os.ErrNotExist))

	// Idempotent: second call must succeed without changes.
	require.NoError(t, p.RemoveMaster(context.Background()))
}

func TestEnsure_DovecotMissingReturnsSentinel(t *testing.T) {
	root := t.TempDir()
	store := newMemStateBackend()
	enc := newMemEncryptor(t)
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("dovecot", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 0}, &execNotFoundErr{msg: "exec: \"dovecot\": executable file not found in $PATH"}
	})
	p, err := NewMasterCredentialProvisioner(store, enc, exec, nil,
		WithFilesystemRoot(root),
		WithMasterUsersOwnership(-1, -1),
		WithSkipReload(true),
	)
	require.NoError(t, err)

	err = p.Ensure(context.Background())
	assert.ErrorIs(t, err, ErrDovecotUnavailable)

	// No files written when Dovecot is unavailable.
	_, statErr := os.Stat(filepath.Join(root, "etc/dovecot/master-users"))
	assert.True(t, errors.Is(statErr, os.ErrNotExist))
}

func TestEnsure_UnknownDovecotVersionRejected(t *testing.T) {
	root := t.TempDir()
	store := newMemStateBackend()
	enc := newMemEncryptor(t)
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("dovecot", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{Stdout: "2.2.99 (unsupported)\n", ExitCode: 0}, nil
	})
	p, err := NewMasterCredentialProvisioner(store, enc, exec, nil,
		WithFilesystemRoot(root),
		WithMasterUsersOwnership(-1, -1),
		WithSkipReload(true),
	)
	require.NoError(t, err)

	err = p.Ensure(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unrecognised dovecot version")
	// Sanity: no files were rendered when version probe rejected.
	_, statErr := os.Stat(filepath.Join(root, "etc/dovecot/master-users"))
	assert.True(t, errors.Is(statErr, os.ErrNotExist))
}

func TestEnsure_NonZeroDovecotVersionProbeDoesNotCreateCredential(t *testing.T) {
	root := t.TempDir()
	store := newMemStateBackend()
	enc := newMemEncryptor(t)
	exec := platform.NewMockExecutor()
	exec.RegisterFunc("dovecot", func(args []string) (platform.CmdResult, error) {
		return platform.CmdResult{ExitCode: 75, Stderr: "temporary failure"}, nil
	})
	p, err := NewMasterCredentialProvisioner(store, enc, exec, nil,
		WithFilesystemRoot(root),
		WithMasterUsersOwnership(-1, -1),
		WithSkipReload(true),
	)
	require.NoError(t, err)

	err = p.Ensure(context.Background())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "exit 75")
	assert.Contains(t, err.Error(), "temporary failure")
	raw, stateErr := store.Get(masterStateBucket, masterStatePassKey)
	require.NoError(t, stateErr)
	assert.Nil(t, raw, "version probe failure must not create credential state")
	_, statErr := os.Stat(filepath.Join(root, "etc/dovecot/master-users"))
	assert.True(t, errors.Is(statErr, os.ErrNotExist))
}

func TestParseDovecotVersion(t *testing.T) {
	cases := []struct {
		in   string
		want dovecotVersion
	}{
		{"2.3.21 (47349e2482)\n", dovecotV23},
		{" 2.3.0 \n", dovecotV23},
		{"2.4.1 (abcdef123)", dovecotV24},
		{"2.2.99", dovecotUnknown},
		{"", dovecotUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, parseDovecotVersion(tc.in))
		})
	}
}

func TestEnsure_NoSecretLeakInErrorOnSealFailure(t *testing.T) {
	root := t.TempDir()
	store := newMemStateBackend()
	enc := &failingEncryptor{}
	exec := platform.NewMockExecutor()
	p, err := NewMasterCredentialProvisioner(store, enc, exec, nil,
		WithFilesystemRoot(root),
		WithVersionOverride(dovecotV23),
		WithMasterUsersOwnership(-1, -1),
		WithSkipReload(true),
	)
	require.NoError(t, err)

	err = p.Ensure(context.Background())
	require.Error(t, err)
	// The error path runs after rand.Read produced the random
	// password but before persisting; verify the error string
	// does not embed any 32+ character base64url blob.
	for _, token := range strings.Fields(err.Error()) {
		if len(token) >= 40 && isBase64URLLooking(token) {
			t.Fatalf("error leaks something that looks like a credential: %q (full=%q)", token, err.Error())
		}
	}
}

// failingEncryptor fails Seal so Ensure cannot persist the new
// credential. Used to exercise the no-leak guarantee on the error
// path that runs after random generation.
type failingEncryptor struct{}

func (failingEncryptor) Seal([]byte) ([]byte, error) { return nil, errors.New("seal failed") }
func (failingEncryptor) Open([]byte) ([]byte, error) { return nil, errors.New("open not implemented") }

type masterTestPlatform struct {
	calls       []string
	validateErr error
	reloadErr   error
}

func (m *masterTestPlatform) ID() string                                                  { return "debian" }
func (m *masterTestPlatform) String() string                                              { return "debian-13" }
func (m *masterTestPlatform) InstallPackages(context.Context, ...string) error            { return nil }
func (m *masterTestPlatform) RemovePackages(context.Context, ...string) error             { return nil }
func (m *masterTestPlatform) InstallPackageVersion(context.Context, string, string) error { return nil }
func (m *masterTestPlatform) ServiceStart(context.Context, string) error                  { return nil }
func (m *masterTestPlatform) ServiceStop(context.Context, string) error                   { return nil }
func (m *masterTestPlatform) ServiceReload(_ context.Context, name string) error {
	m.calls = append(m.calls, "reload:"+name)
	return m.reloadErr
}
func (m *masterTestPlatform) ServiceEnable(context.Context, string) error  { return nil }
func (m *masterTestPlatform) ConfigPath(service string) string             { return "/etc/" + service }
func (m *masterTestPlatform) LoadMACProfile(context.Context, []byte) error { return nil }
func (m *masterTestPlatform) ValidateServiceConfig(_ context.Context, name string) error {
	m.calls = append(m.calls, "validate:"+name)
	return m.validateErr
}
func (m *masterTestPlatform) CreateUser(context.Context, string, string, int, int) error {
	return nil
}
func (m *masterTestPlatform) DeleteUser(context.Context, string) error { return nil }
func (m *masterTestPlatform) LockUser(context.Context, string) error   { return nil }
func (m *masterTestPlatform) UnlockUser(context.Context, string) error { return nil }
func (m *masterTestPlatform) UserExists(context.Context, string) bool  { return true }
func (m *masterTestPlatform) LookupUserIDs(context.Context, string) (int, int, error) {
	return 1001, 1001, nil
}
func (m *masterTestPlatform) AddNftablesRule(context.Context, int) (bool, error)   { return false, nil }
func (m *masterTestPlatform) RemoveNftablesRule(context.Context, int) error        { return nil }
func (m *masterTestPlatform) AddUserToGroup(context.Context, string, string) error { return nil }
func (m *masterTestPlatform) WebServerUser() string                                { return "www-data" }

func isBase64URLLooking(s string) bool {
	for _, r := range s {
		ok := (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '-' || r == '_'
		if !ok {
			return false
		}
	}
	return len(s) >= 40
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(b)
}

func mustReadStateString(t *testing.T, store *memStateBackend, p *MasterCredentialProvisioner, key string) string {
	t.Helper()
	raw, err := store.Get(masterStateBucket, key)
	require.NoError(t, err)
	require.NotNil(t, raw)
	plain, err := p.encryptor.Open(raw)
	require.NoError(t, err)
	return string(plain)
}

func assertFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	st, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS == "windows" {
		return // Windows does not honour POSIX perms; skip.
	}
	got := st.Mode() & os.ModePerm
	assert.Equalf(t, want, got, "file %s mode want=%o got=%o", path, want, got)
	if want != 0o640 {
		return
	}
	// Owner is process uid in tests; we only assert the mode bits.
	sysStat, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	// Diagnostic only: log the uid/gid we see; do not assert
	// because t.TempDir() inherits the process uid.
	fmt.Fprintf(os.Stderr, "dovecot_master test file %s uid=%d gid=%d\n", path, sysStat.Uid, sysStat.Gid)
}

func TestDiscardMasterCredentialRemovesSealedValues(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, store.Set(masterStateBucket, masterStatePassKey, []byte("sealed password")))
	require.NoError(t, store.Set(masterStateBucket, masterStateSaltKey, []byte("sealed salt")))

	require.NoError(t, store.Transact(DiscardMasterCredential))

	for _, key := range []string{masterStatePassKey, masterStateSaltKey} {
		v, err := store.Get(masterStateBucket, key)
		require.NoError(t, err)
		assert.Nil(t, v, key)
	}
}
