package host

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// KnotTLSKeyPath is the persistent Knot transfer identity. Peers pin its
// public key, so it is created once and never regenerated.
const KnotTLSKeyPath = "/var/lib/knot/phpanel-tls.key"

// maxKnotTLSKeySize bounds reads of the key file; an Ed25519 PKCS#8 PEM is
// about 120 bytes.
const maxKnotTLSKeySize = 16 << 10

// EnsureKnotTLSIdentity creates the Knot TLS private key at path once, derives
// its self-signed certificate next to it and points server.key-file and
// server.cert-file at both. Knot 3.4 and 3.5 refuse a key-file without a
// cert-file. The returned pin is the raw SHA-256 over the DER
// SubjectPublicKeyInfo; `knotc status cert-key` prints it in base64.
// pin and created describe the key file even when configuring Knot fails.
// chown receives the unpublished key file and must hand it to the knot user.
// An existing key or certificate owned by another trusted user, such as a
// restore made as root, is handed to knot through its open descriptor.
func EnsureKnotTLSIdentity(ctx context.Context, path string, run knotCommandRunner, chown func(path string) error) (pin []byte, created bool, err error) {
	return ensureKnotTLSIdentity(ctx, path, run, chown, defaultKnotTLSOwner)
}

// knotTLSOwner decides who may own the identity files and hands them to knot.
type knotTLSOwner struct {
	trusted func(uid uint32) bool
	knotIDs func() (uid, gid int, err error)
	fchown  func(f *os.File, uid, gid int) error
}

var defaultKnotTLSOwner = knotTLSOwner{
	trusted: knotTLSKeyOwnerTrusted,
	knotIDs: knotOwner,
	fchown:  (*os.File).Chown,
}

// handOver gives an open identity file to knot unless knot already owns it.
// The descriptor was opened without following links, so it cannot be
// redirected to another file.
func (o knotTLSOwner) handOver(f *os.File, st *syscall.Stat_t) error {
	uid, gid, err := o.knotIDs()
	if err != nil {
		return fmt.Errorf("hand %s to knot: %w", f.Name(), err)
	}
	if int64(st.Uid) == int64(uid) && int64(st.Gid) == int64(gid) {
		return nil
	}
	if err := o.fchown(f, uid, gid); err != nil {
		return fmt.Errorf("hand %s to knot: %w", f.Name(), err)
	}
	return nil
}

func ensureKnotTLSIdentity(ctx context.Context, path string, run knotCommandRunner, chown func(string) error, own knotTLSOwner) ([]byte, bool, error) {
	pin, created, err := ensureKnotTLSFiles(path, chown, own)
	if err == nil {
		err = ensureKnotTLSConfdb(ctx, path, knotTLSCertPath(path), run)
	}
	return pin, created, err
}

// ensureKnotTLSFiles prepares readable credentials before Knot is restarted.
func ensureKnotTLSFiles(path string, chown func(string) error, own knotTLSOwner) ([]byte, bool, error) {
	key, created, err := ensureKnotTLSKey(path, chown, own)
	if err != nil {
		return nil, false, err
	}
	pin, err := knotTLSPublicKeyPin(key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, created, err
	}
	return pin, created, writeKnotTLSCert(knotTLSCertPath(path), key, own)
}

// KnotTLSPin returns the 32-byte Knot pin of an Ed25519 PKCS#8 PEM key.
func KnotTLSPin(pemBytes []byte) ([]byte, error) {
	key, err := parseKnotTLSKey(pemBytes)
	if err != nil {
		return nil, err
	}
	return knotTLSPublicKeyPin(key.Public().(ed25519.PublicKey))
}

// ReadKnotTLSPin reads the pin of an existing key file, applying the same
// symlink, permission and ownership checks as EnsureKnotTLSIdentity.
func ReadKnotTLSPin(path string) ([]byte, error) {
	data, err := readKnotTLSKey(path, defaultKnotTLSOwner, false)
	if err != nil {
		return nil, err
	}
	return KnotTLSPin(data)
}

// ErrKnotTLSKeyNotKnotOwned means the key passed the checks but knot does not
// own it, as after a restore made as root; knotd cannot load it until the
// next host bootstrap hands it over.
var ErrKnotTLSKeyNotKnotOwned = errors.New("knot TLS key is not owned by knot")

// ReadKnotTransferPin is ReadKnotTLSPin for a key knotd can load: it also
// requires the knot user to own the file.
func ReadKnotTransferPin(path string) ([]byte, error) {
	return readKnotTransferPin(path, defaultKnotTLSOwner)
}

func readKnotTransferPin(path string, own knotTLSOwner) ([]byte, error) {
	var owner uint32
	trusted := own.trusted
	own.trusted = func(uid uint32) bool { owner = uid; return trusted(uid) }
	data, err := readKnotTLSKey(path, own, false)
	if err != nil {
		return nil, err
	}
	knotUID, _, err := own.knotIDs()
	if err != nil {
		return nil, err
	}
	if int64(owner) != int64(knotUID) {
		return nil, fmt.Errorf("%s: %w", path, ErrKnotTLSKeyNotKnotOwned)
	}
	return KnotTLSPin(data)
}

func knotTLSPublicKeyPin(pub ed25519.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("encode Knot TLS public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:], nil
}

func parseKnotTLSKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	if len(pemBytes) > maxKnotTLSKeySize {
		return nil, fmt.Errorf("knot TLS key exceeds %d bytes", maxKnotTLSKeySize)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("knot TLS key: no PEM block")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, errors.New("knot TLS key: want PRIVATE KEY PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("knot TLS key: parse PKCS#8: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("knot TLS key: %T, want Ed25519", parsed)
	}
	return key, nil
}

// knotTLSCertPath names the derived certificate next to the key.
func knotTLSCertPath(keyPath string) string {
	return strings.TrimSuffix(keyPath, ".key") + ".crt"
}

// knotTLSKeyOwnerTrusted accepts the agent's own user (root in production)
// and the knot user that reads the key.
func knotTLSKeyOwnerTrusted(uid uint32) bool {
	if uid == uint32(os.Geteuid()) { // #nosec G115 -- euid is never negative
		return true
	}
	knotUID, _, err := knotOwner()
	return err == nil && uid == uint32(knotUID) // #nosec G115 -- uid parsed from the passwd database
}

func ensureKnotTLSKey(path string, chown func(string) error, own knotTLSOwner) (ed25519.PrivateKey, bool, error) {
	data, err := readKnotTLSKey(path, own, true)
	if errors.Is(err, fs.ErrNotExist) {
		key, cerr := createKnotTLSKey(path, chown)
		if cerr == nil {
			return key, true, nil
		}
		if !errors.Is(cerr, fs.ErrExist) {
			return nil, false, cerr
		}
		// A concurrent creator published first; use its key.
		data, err = readKnotTLSKey(path, own, true)
	}
	if err != nil {
		return nil, false, err
	}
	key, err := parseKnotTLSKey(data)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	return key, false, nil
}

// readKnotTLSKey reads a validated key file. With handOver it also gives an
// accepted file to knot, after the content checks pass.
func readKnotTLSKey(path string, own knotTLSOwner, handOver bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- fixed agent-managed key path, opened without following links
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("knot TLS key %s is a symlink", path)
	}
	if err != nil {
		return nil, fmt.Errorf("open knot TLS key: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat knot TLS key %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("knot TLS key %s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("knot TLS key %s has mode %04o that allows group or other access", path, perm)
	}
	if info.Mode().Perm()&0o400 == 0 {
		return nil, fmt.Errorf("knot TLS key %s is not readable by its owner", path)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("knot TLS key %s: ownership metadata unavailable", path)
	}
	if !own.trusted(st.Uid) {
		return nil, fmt.Errorf("knot TLS key %s is owned by uid %d, want root or knot", path, st.Uid)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKnotTLSKeySize+1))
	if err != nil {
		return nil, fmt.Errorf("read knot TLS key %s: %w", path, err)
	}
	if len(data) > maxKnotTLSKeySize {
		return nil, fmt.Errorf("knot TLS key %s exceeds %d bytes", path, maxKnotTLSKeySize)
	}
	if handOver {
		if _, err := parseKnotTLSKey(data); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if err := own.handOver(f, st); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// createKnotTLSKey writes a new key to a private temporary file and publishes
// it with link(2), which never replaces an existing key. A crash before the
// link leaves only an unused temporary file.
func createKnotTLSKey(path string, chown func(string) error) (ed25519.PrivateKey, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate knot TLS key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode knot TLS key: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, fmt.Errorf("create knot TLS key: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := writeSyncClose(tmp, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, fmt.Errorf("write knot TLS key: %w", err)
	}
	if err := chown(tmpPath); err != nil {
		return nil, fmt.Errorf("chown knot TLS key: %w", err)
	}
	if err := os.Link(tmpPath, path); err != nil {
		return nil, fmt.Errorf("publish knot TLS key: %w", err)
	}
	if err := os.Remove(tmpPath); err != nil {
		return nil, fmt.Errorf("remove temporary knot TLS key: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	return key, nil
}

// knotTLSCertificate derives a self-signed certificate. Peers authenticate
// the key pin only. Fixed fields and deterministic Ed25519 signatures give
// the same bytes on every run, so an unchanged file is never rewritten.
func knotTLSCertificate(key ed25519.PrivateKey) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "phpanel-knot"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), // RFC 5280 4.1.2.5: no expiry
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, fmt.Errorf("create knot TLS certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func writeKnotTLSCert(path string, key ed25519.PrivateKey, own knotTLSOwner) error {
	want, err := knotTLSCertificate(key)
	if err != nil {
		return err
	}
	if f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0); err == nil { // #nosec G304 -- fixed agent-managed certificate path, opened without following links
		current, herr := currentKnotTLSCert(f, want, own)
		f.Close()
		if herr != nil {
			return herr
		}
		if current {
			return nil
		}
	}
	// rename(2) replaces a link at path rather than following it.
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create knot TLS certificate: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	uid, gid, err := own.knotIDs()
	if err == nil {
		err = own.fchown(tmp, uid, gid)
	}
	if err != nil {
		tmp.Close()
		return fmt.Errorf("hand knot TLS certificate to knot: %w", err)
	}
	if err := writeSyncClose(tmp, want, 0o644); err != nil {
		return fmt.Errorf("write knot TLS certificate: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("publish knot TLS certificate: %w", err)
	}
	return syncDir(dir)
}

// currentKnotTLSCert reports whether f is a regular file holding want, and
// then hands it to knot.
func currentKnotTLSCert(f *os.File, want []byte, own knotTLSOwner) (bool, error) {
	info, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("stat knot TLS certificate %s: %w", f.Name(), err)
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false, fmt.Errorf("knot TLS certificate %s: ownership metadata unavailable", f.Name())
	}
	// An untrusted writer can retain a writable descriptor after chown.
	// Replace unsafe certificates instead of adopting their inode.
	if !own.trusted(st.Uid) || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o400 == 0 {
		return false, nil
	}
	have, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	if err != nil {
		return false, fmt.Errorf("read knot TLS certificate %s: %w", f.Name(), err)
	}
	if string(have) != string(want) {
		return false, nil
	}
	return true, own.handOver(f, st)
}

func writeSyncClose(f *os.File, data []byte, mode os.FileMode) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- parent of an agent-managed file the caller just wrote
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	if err := errors.Join(d.Sync(), d.Close()); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}

// ensureKnotTLSConfdb points Knot at the identity files. Both items change in
// one transaction because Knot rejects a key-file without a cert-file.
func ensureKnotTLSConfdb(ctx context.Context, keyPath, certPath string, run knotCommandRunner) error {
	sets := [][]string{
		{"conf-set", "server.cert-file", certPath},
		{"conf-set", "server.key-file", keyPath},
	}
	current := true
	for _, item := range [][2]string{{"server.key-file", keyPath}, {"server.cert-file", certPath}} {
		out, err := run(ctx, "conf-read", item[0])
		if err != nil && !knotConfigItemNotFound(out) {
			return knotCommandError("read "+item[0], out, err)
		}
		if err != nil || strings.TrimSpace(string(out)) != item[0]+" = "+item[1] {
			current = false
		}
	}
	if current {
		return nil
	}
	return knotConfTransaction(ctx, run, "server TLS identity", sets)
}

// knotConfTransaction applies conf-set commands in one confdb transaction
// and aborts it when a step fails.
func knotConfTransaction(ctx context.Context, run knotCommandRunner, what string, sets [][]string) error {
	release, err := knotctl.Transactions.Conf(ctx)
	if err != nil {
		return fmt.Errorf("wait for Knot configuration: %w", err)
	}
	defer release()
	abort := func(cause error) error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if out, err := run(cleanupCtx, "conf-abort"); err != nil {
			return errors.Join(cause, knotCommandError("abort "+what+" transaction", out, err))
		}
		return cause
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("begin %s transaction: %w", what, err)
	}
	if out, err := run(ctx, "conf-begin"); err != nil {
		cause := knotCommandError("begin "+what+" transaction", out, err)
		var exitErr *exec.ExitError
		if strings.Contains(string(out), knotctl.ErrBusy.Error()) || (errors.As(err, &exitErr) && exitErr.ExitCode() >= 0) {
			// Knot refused the begin. An operator may own the transaction.
			return cause
		}
		// A canceled or killed knotc may have opened the transaction. As
		// with provisioner begins, a lost answer cannot establish ownership.
		return abort(cause)
	}
	for _, args := range sets {
		if out, err := run(ctx, args...); err != nil {
			return abort(knotCommandError("set "+args[1], out, err))
		}
	}
	if _, err := run(ctx, "conf-commit"); err != nil {
		// Validation can echo TSIG secrets from unrelated configuration.
		return abort(knotCommandError("commit "+what, nil, err))
	}
	return nil
}

// knotOwner returns the knot system user's uid and gid.
func knotOwner() (int, int, error) {
	u, err := user.Lookup("knot")
	if err != nil {
		return 0, 0, fmt.Errorf("look up knot user: %w", err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("knot uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("knot gid %q: %w", u.Gid, err)
	}
	return uid, gid, nil
}

// chownToKnot hands an agent-created file to the knot user.
func chownToKnot(path string) error {
	uid, gid, err := knotOwner()
	if err != nil {
		return err
	}
	return os.Lchown(path, uid, gid)
}

// secureKnotConfdbDir gives the confdb tree to knot and closes the directory
// to everyone else; confdb holds TSIG secrets. changed reports whether any
// mode or owner had to be repaired.
func secureKnotConfdbDir(dir string, uid, gid int) (changed bool, retErr error) {
	// The parent is the package-managed Knot data directory. Never follow
	// links at the confdb entry or below it, including during concurrent swaps.
	parent, err := tenantfs.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return false, fmt.Errorf("open parent of %s: %w", dir, err)
	}
	defer func() { retErr = errors.Join(retErr, parent.Close()) }()
	root, err := parent.OpenDir(filepath.Base(dir))
	if err != nil {
		return false, fmt.Errorf("open %s: %w", dir, err)
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()
	info, err := root.Stat()
	if err != nil {
		return false, fmt.Errorf("stat %s: %w", dir, err)
	}
	if info.Mode.Perm() != 0o700 {
		if err := root.Chmod(0o700); err != nil {
			return false, fmt.Errorf("chmod %s: %w", dir, err)
		}
		changed = true
	}
	owned, err := chownKnotConfdbTree(root, uid, gid)
	if err != nil {
		return changed, fmt.Errorf("chown %s: %w", dir, err)
	}
	return changed || owned, nil
}

func chownKnotConfdbTree(dir *tenantfs.Dir, uid, gid int) (bool, error) {
	names, err := dir.ReadDirNames()
	if err != nil {
		return false, err
	}
	changed := false
	for _, name := range names {
		info, err := dir.Lstat(name)
		if err != nil {
			return changed, err
		}
		if info.IsSymlink() {
			continue
		}
		if info.IsDir() {
			child, err := dir.OpenDir(name)
			if err != nil {
				return changed, err
			}
			owned, err := chownKnotConfdbTree(child, uid, gid)
			changed = changed || owned
			if err := errors.Join(err, child.Close()); err != nil {
				return changed, err
			}
		} else {
			f, info, err := dir.OpenFile(name)
			if err != nil {
				return changed, err
			}
			if info.UID == uid && info.GID == gid {
				f.Close()
				continue
			}
			changed = true
			if err := errors.Join(f.Chown(uid, gid), f.Close()); err != nil {
				return changed, err
			}
		}
	}
	info, err := dir.Stat()
	if err != nil || info.UID == uid && info.GID == gid {
		return changed, err
	}
	return true, dir.Chown(uid, gid)
}

// startKnotWithTLSIdentity repairs the identity before starting Knot, then
// configures the running daemon. Failed preflight leaves a serving daemon alone.
// start learns whether a file was created, replaced or handed to knot: knotd
// reads them only when it starts.
func startKnotWithTLSIdentity(ctx context.Context, path string, run knotCommandRunner, chown func(string) error, own knotTLSOwner, start func(ctx context.Context, identityChanged bool) error) ([]byte, bool, error) {
	// Every write and ownership change goes through chown or fchown.
	restart := knotRestart(path + ".restart-pending")
	changed, err := restart.needed()
	if err != nil {
		return nil, false, err
	}
	mark := func() error {
		if err := restart.mark(); err != nil {
			return err
		}
		changed = true
		return nil
	}
	recordChown := chown
	chown = func(p string) error {
		if err := mark(); err != nil {
			return err
		}
		return recordChown(p)
	}
	fchown := own.fchown
	own.fchown = func(f *os.File, uid, gid int) error {
		if err := mark(); err != nil {
			return err
		}
		return fchown(f, uid, gid)
	}
	pin, created, err := ensureKnotTLSFiles(path, chown, own)
	if err != nil {
		return pin, created, err
	}
	if err := start(ctx, changed); err != nil {
		return pin, created, err
	}
	if changed {
		if err := restart.complete(); err != nil {
			return pin, created, err
		}
	}
	return pin, created, ensureKnotTLSConfdb(ctx, path, knotTLSCertPath(path), run)
}
