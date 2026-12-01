// dovecot_master.go provisions a Dovecot master user for the panel
// webmail draft IMAP path. The master user lets the agent's draft
// HTTP handler (Phase 6.1 B2) authenticate against Dovecot on behalf
// of any tenant mailbox without ever holding the tenant's IMAP
// password. The master credential is generated locally on first
// boot, stored AES-256-GCM-encrypted in the agent state store, and
// never crosses the panel↔agent boundary.
//
// Files rendered:
//
//   - /etc/dovecot/master-users
//     One line: `phpanel-webmail:{SHA512-CRYPT}$6$<salt>$<hash>`.
//     Mode 0640, owner root:dovecot.
//   - /etc/dovecot/conf.d/95-phpanel-webmail-master.conf
//     `passdb` block referencing master-users. Version-aware:
//     Dovecot 2.3 uses an unnamed `passdb { ... }` block; Dovecot
//     2.4 requires a named `passdb phpanel_webmail_master { ... }`
//     with `passwd_file_path` instead of `args`.
//
// Idempotency: every Ensure call re-renders the files only if their
// SHA-256 differs from the on-disk content or their mode/ownership
// drifted. Dovecot is reloaded only when at least one file changed.
//
// Rotation: RotateMaster deletes the password+salt pair from the
// state store and re-runs Ensure, producing a fresh hash. The old
// password is unrecoverable; in-flight draft requests fail and the
// next request opens a new IMAP session under the new credential.
//
// Removal: RemoveMaster deletes both rendered files and reloads
// Dovecot. Used by the operator-facing rollback command when the
// draft route is being decommissioned.
package mail

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	sha512crypt "github.com/GehirnInc/crypt/sha512_crypt"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// ErrDovecotUnavailable is returned by Ensure when Dovecot is not
// installed on the host. Callers treat it as a soft failure: the
// CalDAV/CardDAV listener still starts, the draft HTTP route does
// not.
var ErrDovecotUnavailable = errors.New("dovecot_master: dovecot binary not found")

const (
	masterUsersPath    = "/etc/dovecot/master-users"
	masterConfPath     = "/etc/dovecot/conf.d/95-phpanel-webmail-master.conf"
	masterUsername     = "phpanel-webmail"
	masterUsersMode    = 0o640
	masterConfMode     = 0o640
	masterStateBucket  = "dovecot_master"
	masterStatePassKey = "phpanel-webmail.password" // #nosec G101 -- state-store key name, not credential material
	masterStateSaltKey = "phpanel-webmail.salt"     // #nosec G101 -- state-store key name, not credential material

	// rawPasswordBytes generates a 32-byte secret. Encoded as
	// unpadded base64url it produces a 43-character ASCII string
	// safe to drop into a Dovecot LOGIN command body without
	// quoting.
	rawPasswordBytes = 32
	// rawSaltBytes generates a 12-byte salt. Encoded as
	// base64 it produces a 16-character salt suitable for the
	// SHA512-CRYPT `$6$<salt>$` format (the algorithm accepts up
	// to 16 salt characters).
	rawSaltBytes = 12
)

// dovecotVersion identifies the major.minor branch of Dovecot
// detected on the host. Only the branches the Phase 6.1 release
// matrix supports are recognised; anything else is rejected before
// any file is touched.
type dovecotVersion int

const (
	dovecotUnknown dovecotVersion = iota
	dovecotV23
	dovecotV24
)

// MasterCredentialProvisioner renders and maintains the Dovecot
// master credential. Its zero value is not usable; construct with
// NewMasterCredentialProvisioner.
type MasterCredentialProvisioner struct {
	store     stateBackend
	encryptor stateEncryptor
	exec      platform.Executor
	platform  platform.Platform // may be nil on Darwin; service reload is skipped then
	mu        sync.Mutex

	// fsRoot, dovecotBinary, and the path overrides exist so unit
	// tests can run against a temp dir without touching /etc or
	// invoking real dovecot.
	fsRoot          string
	dovecotBinary   string
	usersPath       string
	confPath        string
	usersOwnerUID   int
	usersOwnerGID   int
	usersGroup      string
	skipReload      bool
	versionOverride dovecotVersion
}

// stateBackend is the narrow surface the provisioner needs from
// state.Store. Defining it lets the master-credential tests stub a
// non-bbolt store without dragging in a full state.Store harness.
type stateBackend interface {
	Get(bucket, key string) ([]byte, error)
	Set(bucket, key string, value []byte) error
	Delete(bucket, key string) error
}

// stateEncryptor mirrors the narrow surface state.Encryptor exposes.
type stateEncryptor interface {
	Seal(plaintext []byte) ([]byte, error)
	Open(ciphertext []byte) ([]byte, error)
}

// MasterOption customises MasterCredentialProvisioner construction.
// Production callers pass nothing; tests override fsRoot and the
// dovecot/version probes.
type MasterOption func(*MasterCredentialProvisioner)

// WithFilesystemRoot reroots master-users and the conf.d snippet
// under an alternate prefix (test usage).
func WithFilesystemRoot(root string) MasterOption {
	return func(p *MasterCredentialProvisioner) {
		p.fsRoot = root
		p.usersPath = filepath.Join(root, "etc/dovecot/master-users")
		p.confPath = filepath.Join(root, "etc/dovecot/conf.d/95-phpanel-webmail-master.conf")
	}
}

// WithVersionOverride forces a specific dovecot version branch.
// Tests use this to exercise both 2.3 and 2.4 templates without an
// installed Dovecot.
func WithVersionOverride(v dovecotVersion) MasterOption {
	return func(p *MasterCredentialProvisioner) {
		p.versionOverride = v
	}
}

// WithDovecotBinary overrides the binary path the version probe
// invokes. An empty string keeps the production default.
func WithDovecotBinary(path string) MasterOption {
	return func(p *MasterCredentialProvisioner) {
		p.dovecotBinary = path
	}
}

// WithSkipReload disables the post-write reload call. Tests set
// this so they do not need to register doveadm/systemctl in the
// MockExecutor.
func WithSkipReload(skip bool) MasterOption {
	return func(p *MasterCredentialProvisioner) {
		p.skipReload = skip
	}
}

// WithMasterUsersGroup overrides the group name applied to the
// master-users file. Production keeps the default "dovecot"; tests
// use an empty group to avoid depending on host accounts.
func WithMasterUsersGroup(group string) MasterOption {
	return func(p *MasterCredentialProvisioner) {
		p.usersGroup = group
		p.usersOwnerGID = -1
	}
}

// WithMasterUsersOwnership overrides the numeric owner/group applied
// to the master-users file. A value of -1 leaves that side unchanged.
func WithMasterUsersOwnership(uid, gid int) MasterOption {
	return func(p *MasterCredentialProvisioner) {
		p.usersOwnerUID = uid
		p.usersOwnerGID = gid
		p.usersGroup = ""
	}
}

// NewMasterCredentialProvisioner returns a ready provisioner.
func NewMasterCredentialProvisioner(store stateBackend, enc stateEncryptor, exec platform.Executor, plat platform.Platform, opts ...MasterOption) (*MasterCredentialProvisioner, error) {
	if store == nil {
		return nil, errors.New("dovecot_master: state store is nil")
	}
	if enc == nil {
		return nil, errors.New("dovecot_master: encryptor is nil")
	}
	if exec == nil {
		return nil, errors.New("dovecot_master: executor is nil")
	}
	p := &MasterCredentialProvisioner{
		store:         store,
		encryptor:     enc,
		exec:          exec,
		platform:      plat,
		dovecotBinary: "dovecot",
		usersPath:     masterUsersPath,
		confPath:      masterConfPath,
		usersOwnerUID: 0,
		usersOwnerGID: -1,
		usersGroup:    "dovecot",
	}
	for _, opt := range opts {
		opt(p)
	}
	return p, nil
}

// Ensure provisions the Dovecot master credential. Safe to call on
// every agent boot. Returns ErrDovecotUnavailable when Dovecot is
// not installed; the caller then refuses to start the draft HTTP
// route but keeps the rest of the listener active.
func (p *MasterCredentialProvisioner) Ensure(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ensureLocked(ctx)
}

func (p *MasterCredentialProvisioner) ensureLocked(ctx context.Context) error {
	version, err := p.detectVersion(ctx)
	if err != nil {
		return err
	}

	password, salt, generated, err := p.loadOrCreateCredential()
	if err != nil {
		return err
	}

	hash, err := computeSHA512Crypt(password, salt)
	if err != nil {
		return fmt.Errorf("dovecot_master: hash password: %w", err)
	}

	usersChanged, err := p.writeMasterUsersFile(hash)
	if err != nil {
		return err
	}
	confChanged, err := p.writeMasterConfFile(version)
	if err != nil {
		return err
	}

	if generated && !usersChanged {
		// Defence in depth: if we generated a new password but
		// the rendered file matched what is on disk, something
		// upstream is wrong (e.g. an attacker pre-staged a file
		// with our exact hash). Treat as fatal.
		return errors.New("dovecot_master: newly-generated credential collided with on-disk hash")
	}

	if usersChanged || confChanged {
		if err := p.validateDovecotConfig(ctx); err != nil {
			return fmt.Errorf("dovecot_master: validate dovecot config: %w", err)
		}
	}
	if (usersChanged || confChanged) && !p.skipReload {
		if err := p.reloadDovecot(ctx); err != nil {
			return fmt.Errorf("dovecot_master: reload dovecot: %w", err)
		}
	}
	return nil
}

// RotateMaster deletes the stored credential and re-runs Ensure to
// generate + render a fresh master credential. Existing in-flight
// IMAP sessions using the old password fail; the wrapper opens a
// new session for the next call.
func (p *MasterCredentialProvisioner) RotateMaster(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.store.Delete(masterStateBucket, masterStatePassKey); err != nil {
		return fmt.Errorf("dovecot_master: delete password: %w", err)
	}
	if err := p.store.Delete(masterStateBucket, masterStateSaltKey); err != nil {
		return fmt.Errorf("dovecot_master: delete salt: %w", err)
	}
	return p.ensureLocked(ctx)
}

// DiscardMasterCredential deletes the sealed master password and salt
// inside tx, for a state key reset after the data key that sealed them was
// lost. Ensure creates and renders a new credential on the next start.
func DiscardMasterCredential(tx *state.Tx) error {
	if err := tx.Delete(masterStateBucket, masterStatePassKey); err != nil {
		return fmt.Errorf("dovecot_master: delete password: %w", err)
	}
	if err := tx.Delete(masterStateBucket, masterStateSaltKey); err != nil {
		return fmt.Errorf("dovecot_master: delete salt: %w", err)
	}
	return nil
}

// RemoveMaster deletes both rendered files and reloads Dovecot.
// Idempotent: missing files are treated as already-removed. The
// state-store credential is NOT deleted; operators rerun Ensure
// after RemoveMaster only if they want the file back.
func (p *MasterCredentialProvisioner) RemoveMaster(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	removed := false
	for _, path := range []string{p.usersPath, p.confPath} {
		err := os.Remove(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("dovecot_master: remove %s: %w", path, err)
		}
		if err == nil {
			removed = true
		}
	}
	if removed && !p.skipReload {
		if err := p.reloadDovecot(ctx); err != nil {
			return fmt.Errorf("dovecot_master: reload dovecot: %w", err)
		}
	}
	return nil
}

func (p *MasterCredentialProvisioner) detectVersion(ctx context.Context) (dovecotVersion, error) {
	if p.versionOverride != dovecotUnknown {
		return p.versionOverride, nil
	}
	res, err := p.exec.Run(ctx, p.dovecotBinary, "--version")
	if err != nil {
		// Distinguish "binary not found" from operational errors.
		if isExecNotFound(err) || res.ExitCode == 127 {
			return dovecotUnknown, ErrDovecotUnavailable
		}
		return dovecotUnknown, fmt.Errorf("dovecot_master: probe dovecot version: %w", err)
	}
	if res.ExitCode == 127 {
		return dovecotUnknown, ErrDovecotUnavailable
	}
	if res.ExitCode != 0 {
		return dovecotUnknown, fmt.Errorf("dovecot_master: probe dovecot version: exit %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	version := parseDovecotVersion(res.Stdout)
	if version == dovecotUnknown {
		return dovecotUnknown, fmt.Errorf("dovecot_master: unrecognised dovecot version %q", strings.TrimSpace(res.Stdout))
	}
	return version, nil
}

// parseDovecotVersion classifies the `dovecot --version` output.
// Examples:
//
//	2.3.21 (47349e2482)
//	2.4.1 (abcdef123)
func parseDovecotVersion(out string) dovecotVersion {
	out = strings.TrimSpace(out)
	switch {
	case strings.HasPrefix(out, "2.3."):
		return dovecotV23
	case strings.HasPrefix(out, "2.4."):
		return dovecotV24
	default:
		return dovecotUnknown
	}
}

// loadOrCreateCredential returns the persistent master password and
// salt. On first boot it generates random values, encrypts them with
// the state encryptor, and persists. The `generated` return is true
// only when both fields were freshly generated.
func (p *MasterCredentialProvisioner) loadOrCreateCredential() (password, salt string, generated bool, err error) {
	passwordBytes, err := p.readSealed(masterStatePassKey)
	if err != nil {
		return "", "", false, err
	}
	saltBytes, err := p.readSealed(masterStateSaltKey)
	if err != nil {
		return "", "", false, err
	}
	if passwordBytes != nil && saltBytes != nil {
		return string(passwordBytes), string(saltBytes), false, nil
	}
	if passwordBytes != nil || saltBytes != nil {
		// Half-state: one of the two persisted but not the other.
		// Treat as corruption — regenerate both.
		return "", "", false, errors.New("dovecot_master: stored credential is partial; regenerate explicitly via RotateMaster")
	}
	pw := make([]byte, rawPasswordBytes)
	if _, err := rand.Read(pw); err != nil {
		return "", "", false, fmt.Errorf("dovecot_master: read random password: %w", err)
	}
	saltRaw := make([]byte, rawSaltBytes)
	if _, err := rand.Read(saltRaw); err != nil {
		return "", "", false, fmt.Errorf("dovecot_master: read random salt: %w", err)
	}
	password = base64.RawURLEncoding.EncodeToString(pw)
	// SHA512-CRYPT allows up to 16 salt characters from
	// `./0-9A-Za-z`. RawURLEncoding produces that alphabet plus
	// `-_`; replace those two characters with `.` and `/` to stay
	// inside the SHA512-CRYPT salt set.
	salt = base64ToCryptSaltAlphabet(base64.RawStdEncoding.EncodeToString(saltRaw))
	if len(salt) > 16 {
		salt = salt[:16]
	}
	if err := p.writeSealed(masterStatePassKey, []byte(password)); err != nil {
		return "", "", false, err
	}
	if err := p.writeSealed(masterStateSaltKey, []byte(salt)); err != nil {
		return "", "", false, err
	}
	return password, salt, true, nil
}

// ErrCredentialNotProvisioned is returned by LoadPassword when the
// state store has no master password yet. Callers treat this as a
// signal that Ensure has not been invoked on this host (or the agent
// state is corrupt).
var ErrCredentialNotProvisioned = errors.New("dovecot_master: credential not provisioned")

// LoadPassword decrypts and returns the current Dovecot master
// password. The agent draft IMAP dialer (Phase 6.1 B1) calls this
// at each Dial so a rotation via the operator tool is picked up by
// the next IMAP session without an agent restart.
//
// The returned slice is the raw plaintext; callers MUST NOT log it,
// embed it in error messages, or hand it to a sub-process command
// line. The function never logs the password itself.
func (p *MasterCredentialProvisioner) LoadPassword(_ context.Context) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pw, err := p.readSealed(masterStatePassKey)
	if err != nil {
		return nil, err
	}
	if pw == nil {
		return nil, ErrCredentialNotProvisioned
	}
	return pw, nil
}

func (p *MasterCredentialProvisioner) readSealed(key string) ([]byte, error) {
	v, err := p.store.Get(masterStateBucket, key)
	if err != nil {
		return nil, fmt.Errorf("dovecot_master: state read %s: %w", key, err)
	}
	if v == nil {
		return nil, nil
	}
	plain, err := p.encryptor.Open(v)
	if err != nil {
		return nil, fmt.Errorf("dovecot_master: decrypt %s: %w", key, err)
	}
	return plain, nil
}

func (p *MasterCredentialProvisioner) writeSealed(key string, value []byte) error {
	sealed, err := p.encryptor.Seal(value)
	if err != nil {
		return fmt.Errorf("dovecot_master: seal %s: %w", key, err)
	}
	if err := p.store.Set(masterStateBucket, key, sealed); err != nil {
		return fmt.Errorf("dovecot_master: persist %s: %w", key, err)
	}
	return nil
}

// computeSHA512Crypt produces the `$6$<salt>$<hash>` portion that
// Dovecot's SHA512-CRYPT scheme expects. Deterministic for a given
// (password, salt) pair so file content is stable across boots.
func computeSHA512Crypt(password, salt string) (string, error) {
	if password == "" {
		return "", errors.New("dovecot_master: empty password")
	}
	if salt == "" {
		return "", errors.New("dovecot_master: empty salt")
	}
	c := sha512crypt.New()
	prefixed := "$6$" + salt
	hash, err := c.Generate([]byte(password), []byte(prefixed))
	if err != nil {
		return "", err
	}
	return hash, nil
}

func (p *MasterCredentialProvisioner) writeMasterUsersFile(hash string) (changed bool, err error) {
	line := fmt.Sprintf("%s:{SHA512-CRYPT}%s\n", masterUsername, hash)
	ownerUID, ownerGID, err := p.masterUsersOwnership()
	if err != nil {
		return false, err
	}
	return p.writeFileIfChanged(p.usersPath, []byte(line), masterUsersMode, ownerUID, ownerGID)
}

func (p *MasterCredentialProvisioner) writeMasterConfFile(version dovecotVersion) (changed bool, err error) {
	conf, err := renderMasterConf(version, p.usersPath)
	if err != nil {
		return false, err
	}
	return p.writeFileIfChanged(p.confPath, []byte(conf), masterConfMode, -1, -1)
}

// renderMasterConf returns the contents of
// /etc/dovecot/conf.d/95-phpanel-webmail-master.conf for the
// detected Dovecot major version. The block enables passwd-file
// master-user lookups for the dedicated `phpanel-webmail` master
// user.
//
// The `auth_master_user_separator = *` line is included on both
// branches so the LOGIN syntax (`mailbox*phpanel-webmail`) works
// the same way regardless of distro defaults.
//
// Dovecot 2.3 uses an unnamed `passdb` block with the `args`
// keyword; 2.4 requires a named `passdb` block and replaces `args`
// with `passwd_file_path`. The two snippets are otherwise
// equivalent.
func renderMasterConf(version dovecotVersion, usersPath string) (string, error) {
	switch version {
	case dovecotV23:
		return fmt.Sprintf(`# Managed by phpanel-server-agent; do not edit by hand.
# Dovecot 2.3 master-user passdb for the phpanel webmail draft path.
auth_master_user_separator = *

passdb {
  driver = passwd-file
  args = %s
  master = yes
  result_success = continue
}
`, usersPath), nil
	case dovecotV24:
		return fmt.Sprintf(`# Managed by phpanel-server-agent; do not edit by hand.
# Dovecot 2.4 master-user passdb for the phpanel webmail draft path.
auth_master_user_separator = *

passdb phpanel_webmail_master {
  driver = passwd-file
  passwd_file_path = %s
  master = yes
  result_success = continue
}
`, usersPath), nil
	default:
		return "", fmt.Errorf("dovecot_master: cannot render conf for unknown dovecot version")
	}
}

// writeFileIfChanged writes data to path iff the existing file's
// SHA-256 differs, or repairs metadata when only mode/ownership
// drifted. Returns changed=false on a no-op. Parent directories are
// created with mode 0755 when missing so a fresh Dovecot install
// still gets the conf.d/ tree.
func (p *MasterCredentialProvisioner) writeFileIfChanged(path string, data []byte, mode os.FileMode, ownerUID, ownerGID int) (bool, error) {
	contentMatches := false
	if existing, err := os.ReadFile(path); err == nil { // #nosec G304 -- path is one of the provisioner-owned Dovecot config paths or a test override
		contentMatches = sha256.Sum256(existing) == sha256.Sum256(data)
		if contentMatches && p.fileMetadataMatches(path, mode, ownerUID, ownerGID) {
			return false, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("dovecot_master: read %s: %w", path, err)
	}
	if contentMatches {
		if err := p.applyFileMetadata(path, mode, ownerUID, ownerGID); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- Dovecot config directories must remain traversable by service tooling
		return false, fmt.Errorf("dovecot_master: mkdir %s: %w", filepath.Dir(path), err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return false, fmt.Errorf("dovecot_master: create temp for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("dovecot_master: write %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("dovecot_master: close %s: %w", tmpPath, err)
	}
	if err := p.applyFileMetadata(tmpPath, mode, ownerUID, ownerGID); err != nil {
		return false, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return false, fmt.Errorf("dovecot_master: rename %s: %w", path, err)
	}
	cleanup = false
	return true, nil
}

func (p *MasterCredentialProvisioner) masterUsersOwnership() (int, int, error) {
	ownerUID, ownerGID := p.usersOwnerUID, p.usersOwnerGID
	if p.usersGroup == "" {
		return ownerUID, ownerGID, nil
	}
	group, err := user.LookupGroup(p.usersGroup)
	if err != nil {
		return -1, -1, fmt.Errorf("dovecot_master: lookup group %q: %w", p.usersGroup, err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return -1, -1, fmt.Errorf("dovecot_master: parse group %q gid %q: %w", p.usersGroup, group.Gid, err)
	}
	return ownerUID, gid, nil
}

func (p *MasterCredentialProvisioner) fileMetadataMatches(path string, mode os.FileMode, ownerUID, ownerGID int) bool {
	st, err := os.Stat(path)
	if err != nil {
		return false
	}
	if st.Mode()&os.ModePerm != mode {
		return false
	}
	if ownerUID < 0 && ownerGID < 0 {
		return true
	}
	sysStat, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if ownerUID >= 0 && int(sysStat.Uid) != ownerUID {
		return false
	}
	if ownerGID >= 0 && int(sysStat.Gid) != ownerGID {
		return false
	}
	return true
}

func (p *MasterCredentialProvisioner) applyFileMetadata(path string, mode os.FileMode, ownerUID, ownerGID int) error {
	if ownerUID >= 0 || ownerGID >= 0 {
		if err := os.Chown(path, ownerUID, ownerGID); err != nil {
			return fmt.Errorf("dovecot_master: chown %s: %w", path, err)
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("dovecot_master: chmod %s: %w", path, err)
	}
	return nil
}

func (p *MasterCredentialProvisioner) validateDovecotConfig(ctx context.Context) error {
	if p.platform == nil {
		return nil
	}
	return p.platform.ValidateServiceConfig(ctx, "dovecot")
}

func (p *MasterCredentialProvisioner) reloadDovecot(ctx context.Context) error {
	if p.platform == nil {
		// Darwin / unsupported. No-op; tests cover the Linux
		// path by registering a fake service handler.
		return nil
	}
	return p.platform.ServiceReload(ctx, "dovecot")
}

// base64ToCryptSaltAlphabet rewrites a base64-std encoded value
// (containing `+`, `/`, and `=`) into the SHA512-CRYPT salt alphabet
// (`./0-9A-Za-z`). `+` -> `.`, `=` is dropped (padding), `/` is kept
// as it is already in the crypt set.
func base64ToCryptSaltAlphabet(s string) string {
	r := strings.NewReplacer("+", ".", "=", "")
	return r.Replace(s)
}

// isExecNotFound is true when the underlying *exec.Error reports an
// `executable not found` style failure. Used by detectVersion to
// classify a missing Dovecot binary as ErrDovecotUnavailable rather
// than a generic execution error.
func isExecNotFound(err error) bool {
	var execErr *execNotFoundErr
	if errors.As(err, &execErr) {
		return true
	}
	// Match the message that platform.RealExecutor returns when
	// the binary is missing: "exec: \"dovecot\": executable file
	// not found in $PATH". Stable enough to match by substring.
	return strings.Contains(err.Error(), "executable file not found")
}

// execNotFoundErr is a sentinel used by tests to drive the
// not-found classification without depending on exec internals.
type execNotFoundErr struct{ msg string }

func (e *execNotFoundErr) Error() string {
	if e == nil || e.msg == "" {
		return "executable file not found"
	}
	return e.msg
}
