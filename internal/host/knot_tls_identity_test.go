package host

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/knotctl"
)

// fakeKnotConf is a minimal confdb that answers the commands
// EnsureKnotTLSIdentity issues, in the output format knotc 3.4 and 3.5 use.
type fakeKnotConf struct {
	mu    sync.Mutex
	items map[string]string
	txn   map[string]string
	calls [][]string
}

func newFakeKnotConf() *fakeKnotConf {
	return &fakeKnotConf{items: map[string]string{}}
}

func (f *fakeKnotConf) run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), args...))
	switch args[0] {
	case "conf-read":
		if v, ok := f.items[args[1]]; ok {
			return []byte(args[1] + " = " + v + "\n"), nil
		}
		return nil, nil
	case "conf-begin":
		if f.txn != nil {
			return []byte("error: (too many transactions)"), errors.New("exit status 1")
		}
		f.txn = map[string]string{}
	case "conf-set":
		f.txn[args[1]] = args[2]
	case "conf-commit":
		for k, v := range f.txn {
			f.items[k] = v
		}
		f.txn = nil
	case "conf-abort":
		f.txn = nil
	}
	return []byte("OK\n"), nil
}

func (f *fakeKnotConf) commands(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c[0] == name {
			n++
		}
	}
	return n
}

type chownRecorder struct {
	mu    sync.Mutex
	paths []string
	err   error
}

func (c *chownRecorder) chown(path string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paths = append(c.paths, path)
	return c.err
}

func trustAnyOwner(uint32) bool { return true }

type fchownCall struct {
	name     string
	uid, gid int
}

// fchownRecorder stands in for the knot ownership change, which needs root.
type fchownRecorder struct {
	mu    sync.Mutex
	calls []fchownCall
	err   error
}

func (r *fchownRecorder) fchown(f *os.File, uid, gid int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, fchownCall{name: f.Name(), uid: uid, gid: gid})
	return r.err
}

// testKnotOwner trusts owners per trusted and reports knot as uid/gid.
func testKnotOwner(trusted func(uint32) bool, uid, gid int) (knotTLSOwner, *fchownRecorder) {
	rec := &fchownRecorder{}
	return knotTLSOwner{
		trusted: trusted,
		knotIDs: func() (int, int, error) { return uid, gid, nil },
		fchown:  rec.fchown,
	}, rec
}

// ensureAsSelf runs EnsureKnotTLSIdentity with the test user standing in
// for knot, so files the test creates already have the knot owner.
func ensureAsSelf(ctx context.Context, path string, run knotCommandRunner, chown func(string) error) ([]byte, bool, error) {
	own, _ := testKnotOwner(trustAnyOwner, os.Getuid(), os.Getgid())
	return ensureKnotTLSIdentity(ctx, path, run, chown, own)
}

func ephemeralKnotTLSKeyPEM(t *testing.T) ([]byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), pub
}

func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestKnotTLSPinVector(t *testing.T) {
	// RFC 8032 section 7.1 TEST 1 public key. The expected pin was computed
	// independently: openssl dgst -sha256 -binary over the DER SPKI, base64.
	pub, err := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	require.NoError(t, err)
	pin, err := knotTLSPublicKeyPin(ed25519.PublicKey(pub))
	require.NoError(t, err)
	assert.Equal(t, "BuP9j9opu2CrWVV95h7bCuzbIxE0vjDnW0Vfjht5L6k=", base64.StdEncoding.EncodeToString(pin))

	keyPEM, keyPub := ephemeralKnotTLSKeyPEM(t)
	got, err := KnotTLSPin(keyPEM)
	require.NoError(t, err)
	want, err := knotTLSPublicKeyPin(keyPub)
	require.NoError(t, err)
	assert.Len(t, got, 32)
	assert.Equal(t, want, got)
}

func TestKnotTLSPinRejectsInvalidKeys(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	edPEM, _ := ephemeralKnotTLSKeyPEM(t)
	edBlock, _ := pem.Decode(edPEM)

	for _, tt := range []struct {
		name    string
		data    []byte
		wantErr string
	}{
		{name: "empty", data: nil, wantErr: "no PEM"},
		{name: "garbage", data: []byte("not a key\n"), wantErr: "no PEM"},
		{name: "wrong block type", data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: edBlock.Bytes}), wantErr: "PRIVATE KEY"},
		{name: "corrupt PKCS#8", data: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{0x30, 0x01}}), wantErr: "parse"},
		{name: "ECDSA key", data: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}), wantErr: "Ed25519"},
		{name: "oversized", data: append(append([]byte{}, edPEM...), make([]byte, maxKnotTLSKeySize)...), wantErr: "exceeds"},
		{name: "private block label", data: pem.EncodeToMemory(&pem.Block{Type: "confidential-diagnostic", Bytes: edBlock.Bytes}), wantErr: "PRIVATE KEY"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pin, err := KnotTLSPin(tt.data)
			require.ErrorContains(t, err, tt.wantErr)
			assert.NotContains(t, err.Error(), "confidential-diagnostic")
			assert.Nil(t, pin)
		})
	}
}

func TestEnsureKnotTLSIdentityCreatesOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "phpanel-tls.key")
	conf := newFakeKnotConf()
	chown := &chownRecorder{}

	pin, created, err := ensureAsSelf(context.Background(), path, conf.run, chown.chown)
	require.NoError(t, err)
	assert.True(t, created)
	assert.Len(t, pin, 32)

	info, err := os.Lstat(path)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	keyPEM, err := os.ReadFile(path)
	require.NoError(t, err)
	block, _ := pem.Decode(keyPEM)
	require.NotNil(t, block)
	assert.Equal(t, "PRIVATE KEY", block.Type)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	priv, ok := parsed.(ed25519.PrivateKey)
	require.True(t, ok, "key is %T", parsed)
	filePin, err := KnotTLSPin(keyPEM)
	require.NoError(t, err)
	assert.Equal(t, filePin, pin)
	readPin, err := ReadKnotTLSPin(path)
	require.NoError(t, err)
	assert.Equal(t, pin, readPin)

	// The owner change happens before publication, on the unpublished file.
	require.Len(t, chown.paths, 1)
	assert.Equal(t, dir, filepath.Dir(chown.paths[0]))
	assert.NotEqual(t, path, chown.paths[0])

	certPath := knotTLSCertPath(path)
	assert.Equal(t, filepath.Join(dir, "phpanel-tls.crt"), certPath)
	certInfo, err := os.Lstat(certPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), certInfo.Mode().Perm())
	certPEM, err := os.ReadFile(certPath)
	require.NoError(t, err)
	certBlock, _ := pem.Decode(certPEM)
	require.NotNil(t, certBlock)
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	require.NoError(t, err)
	assert.Equal(t, priv.Public(), cert.PublicKey)
	require.NoError(t, cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature), "self-signed by the key")
	assert.Equal(t, 9999, cert.NotAfter.Year())

	assert.ElementsMatch(t, []string{"phpanel-tls.key", "phpanel-tls.crt"}, dirEntries(t, dir))
	assert.Equal(t, map[string]string{"server.key-file": path, "server.cert-file": certPath}, conf.items)
	assert.Equal(t, 2, conf.commands("conf-set"))

	again, created, err := ensureAsSelf(context.Background(), path, conf.run, chown.chown)
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, pin, again)
	assert.Len(t, chown.paths, 1)
	assert.Equal(t, 2, conf.commands("conf-set"), "configured identity must not be set again")
	unchanged, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, keyPEM, unchanged)
	certAgain, err := os.ReadFile(certPath)
	require.NoError(t, err)
	assert.Equal(t, certPEM, certAgain, "the certificate is derived deterministically from the key")

	// A lost or damaged certificate is derived again; the key is kept.
	require.NoError(t, os.WriteFile(certPath, []byte("junk"), 0o644))
	again, created, err = ensureAsSelf(context.Background(), path, conf.run, chown.chown)
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, pin, again)
	repaired, err := os.ReadFile(certPath)
	require.NoError(t, err)
	assert.Equal(t, certPEM, repaired)
	unchanged, err = os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, keyPEM, unchanged)
}

func TestEnsureKnotTLSIdentityRejectsBadFile(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	require.NoError(t, err)
	validPEM, _ := ephemeralKnotTLSKeyPEM(t)

	for _, tt := range []struct {
		name    string
		setup   func(t *testing.T, path string)
		trusted func(uint32) bool
		wantErr string
	}{
		{
			name: "unparsable PEM",
			setup: func(t *testing.T, path string) {
				require.NoError(t, os.WriteFile(path, []byte("garbage"), 0o600))
			},
			wantErr: "no PEM",
		},
		{
			name: "non-Ed25519 key",
			setup: func(t *testing.T, path string) {
				data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})
				require.NoError(t, os.WriteFile(path, data, 0o600))
			},
			wantErr: "Ed25519",
		},
		{
			name: "group readable",
			setup: func(t *testing.T, path string) {
				require.NoError(t, os.WriteFile(path, validPEM, 0o600))
				require.NoError(t, os.Chmod(path, 0o640))
			},
			wantErr: "group or other",
		},
		{
			name: "untrusted owner",
			setup: func(t *testing.T, path string) {
				require.NoError(t, os.WriteFile(path, validPEM, 0o600))
			},
			trusted: func(uint32) bool { return false },
			wantErr: "owned by uid",
		},
		{
			name: "symlink to a valid key",
			setup: func(t *testing.T, path string) {
				target := filepath.Join(t.TempDir(), "other.key")
				require.NoError(t, os.WriteFile(target, validPEM, 0o600))
				require.NoError(t, os.Symlink(target, path))
			},
			wantErr: "symlink",
		},
		{
			name: "dangling symlink",
			setup: func(t *testing.T, path string) {
				require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "missing"), path))
			},
			wantErr: "symlink",
		},
		{
			name: "directory",
			setup: func(t *testing.T, path string) {
				require.NoError(t, os.Mkdir(path, 0o700))
			},
			wantErr: "not a regular file",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "phpanel-tls.key")
			tt.setup(t, path)
			before, err := os.Lstat(path)
			require.NoError(t, err)
			var beforeData []byte
			if before.Mode().IsRegular() {
				beforeData, err = os.ReadFile(path)
				require.NoError(t, err)
			}
			conf := newFakeKnotConf()
			chown := &chownRecorder{}
			trusted := tt.trusted
			if trusted == nil {
				trusted = trustAnyOwner
			}
			own, handed := testKnotOwner(trusted, os.Getuid()+1, os.Getgid()+1)

			pin, created, err := ensureKnotTLSIdentity(context.Background(), path, conf.run, chown.chown, own)
			require.ErrorContains(t, err, tt.wantErr)
			assert.Nil(t, pin)
			assert.False(t, created)
			assert.Empty(t, conf.calls)
			assert.Empty(t, chown.paths)
			assert.Empty(t, handed.calls, "a rejected file must not change owner")

			after, err := os.Lstat(path)
			require.NoError(t, err)
			assert.Equal(t, before.Mode(), after.Mode())
			assert.True(t, os.SameFile(before, after), "existing file was replaced")
			if before.Mode().IsRegular() {
				afterData, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, beforeData, afterData)
			}
			assert.ElementsMatch(t, []string{"phpanel-tls.key"}, dirEntries(t, dir))

			_, err = ReadKnotTLSPin(path)
			if tt.trusted == nil {
				require.Error(t, err)
			}
		})
	}
}

func TestEnsureKnotTLSIdentitySetsKeyFile(t *testing.T) {
	const keyPath = "/var/lib/knot/phpanel-tls.key"
	const certPath = "/var/lib/knot/phpanel-tls.crt"
	keyLine := []byte("server.key-file = " + keyPath + "\n")
	certLine := []byte("server.cert-file = " + certPath + "\n")
	errExit := errors.New("exit status 1")
	txn := [][]string{
		{"conf-begin"},
		{"conf-set", "server.cert-file", certPath},
		{"conf-set", "server.key-file", keyPath},
		{"conf-commit"},
	}
	reads := [][]string{{"conf-read", "server.key-file"}, {"conf-read", "server.cert-file"}}

	for _, tt := range []struct {
		name      string
		responses []knotCommandResponse
		wantErr   string
		wantCalls [][]string
	}{
		{
			name:      "keeps a configured identity",
			responses: []knotCommandResponse{{output: keyLine}, {output: certLine}},
			wantCalls: reads,
		},
		{
			name:      "sets unset items in one transaction",
			responses: []knotCommandResponse{{}, {}, {}, {}, {}, {}},
			wantCalls: append(append([][]string{}, reads...), txn...),
		},
		{
			name: "replaces a different key file",
			responses: []knotCommandResponse{
				{output: []byte("server.key-file = /etc/knot/other.key\n")}, {output: certLine}, {}, {}, {}, {},
			},
			wantCalls: append(append([][]string{}, reads...), txn...),
		},
		{
			name: "sets a missing certificate",
			responses: []knotCommandResponse{
				{output: keyLine}, {output: []byte("error: (item not found)\n"), err: errExit}, {}, {}, {}, {},
			},
			wantCalls: append(append([][]string{}, reads...), txn...),
		},
		{
			name:      "stops on a control socket failure",
			responses: []knotCommandResponse{{output: []byte("failed to connect to socket"), err: errExit}},
			wantErr:   "read server.key-file",
			wantCalls: reads[:1],
		},
		{
			name: "aborts a rejected commit",
			responses: []knotCommandResponse{
				{}, {}, {}, {}, {},
				{output: []byte("error: (both server certificate and key must be set)"), err: errExit},
				{},
			},
			wantErr:   "commit server TLS identity",
			wantCalls: append(append(append([][]string{}, reads...), txn...), []string{"conf-abort"}),
		},
		{
			name: "aborts a failed set",
			responses: []knotCommandResponse{
				{}, {}, {},
				{output: []byte("invalid item"), err: errExit},
				{},
			},
			wantErr:   "set server.cert-file",
			wantCalls: append(append(append([][]string{}, reads...), txn[:2]...), []string{"conf-abort"}),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls [][]string
			next := 0
			run := func(_ context.Context, args ...string) ([]byte, error) {
				calls = append(calls, append([]string(nil), args...))
				require.Less(t, next, len(tt.responses), "unexpected command: %v", args)
				r := tt.responses[next]
				next++
				return r.output, r.err
			}

			err := ensureKnotTLSConfdb(context.Background(), keyPath, certPath, run)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantCalls, calls)
			assert.Equal(t, len(tt.responses), next)
		})
	}
}

func TestEnsureKnotTLSIdentityReportsConfigFailureWithPin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "phpanel-tls.key")
	run := func(context.Context, ...string) ([]byte, error) {
		return []byte("failed to connect to socket"), errors.New("exit status 1")
	}

	pin, created, err := ensureAsSelf(context.Background(), path, run, (&chownRecorder{}).chown)
	require.ErrorContains(t, err, "read server.key-file")
	assert.True(t, created, "the key is kept for the next attempt")
	readPin, readErr := ReadKnotTLSPin(path)
	require.NoError(t, readErr)
	assert.Equal(t, readPin, pin)
}

func TestEnsureKnotTLSIdentityConcurrentCreators(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "phpanel-tls.key")
	conf := newFakeKnotConf()
	chown := &chownRecorder{}

	const workers = 16
	type result struct {
		pin     []byte
		created bool
		err     error
	}
	results := make([]result, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			<-start
			pin, created, err := ensureAsSelf(context.Background(), path, conf.run, chown.chown)
			results[i] = result{pin, created, err}
		})
	}
	close(start)
	wg.Wait()

	filePin, err := ReadKnotTLSPin(path)
	require.NoError(t, err)
	createdCount := 0
	for _, r := range results {
		require.NoError(t, r.err)
		assert.Equal(t, filePin, r.pin)
		if r.created {
			createdCount++
		}
	}
	assert.Equal(t, 1, createdCount)
	assert.ElementsMatch(t, []string{"phpanel-tls.key", "phpanel-tls.crt"}, dirEntries(t, dir))
}

func TestEnsureKnotTLSIdentityCrashBeforePublication(t *testing.T) {
	t.Run("stale temporary key is never adopted", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "phpanel-tls.key")
		stalePEM, stalePub := ephemeralKnotTLSKeyPEM(t)
		stale := filepath.Join(dir, ".phpanel-tls.key.tmp-crashed")
		require.NoError(t, os.WriteFile(stale, stalePEM, 0o600))

		pin, created, err := ensureAsSelf(context.Background(), path, newFakeKnotConf().run, (&chownRecorder{}).chown)
		require.NoError(t, err)
		assert.True(t, created)
		stalePin, err := knotTLSPublicKeyPin(stalePub)
		require.NoError(t, err)
		assert.NotEqual(t, stalePin, pin)
		data, err := os.ReadFile(stale)
		require.NoError(t, err)
		assert.Equal(t, stalePEM, data)
	})

	t.Run("failure before publication leaves no key", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "phpanel-tls.key")
		conf := newFakeKnotConf()

		pin, created, err := ensureAsSelf(context.Background(), path, conf.run,
			(&chownRecorder{err: errors.New("operation not permitted")}).chown)
		require.ErrorContains(t, err, "operation not permitted")
		assert.Nil(t, pin)
		assert.False(t, created)
		assert.Empty(t, dirEntries(t, dir))
		assert.Empty(t, conf.calls)

		pin, created, err = ensureAsSelf(context.Background(), path, conf.run, (&chownRecorder{}).chown)
		require.NoError(t, err)
		assert.True(t, created)
		assert.Len(t, pin, 32)
	})
}

func TestKnotTLSKeyOwnerTrusted(t *testing.T) {
	assert.True(t, knotTLSKeyOwnerTrusted(uint32(os.Geteuid())))
	assert.False(t, knotTLSKeyOwnerTrusted(4294967000))
}

func TestSecureKnotConfdbDir(t *testing.T) {
	root := t.TempDir()
	confdb := filepath.Join(root, "confdb")
	require.NoError(t, os.Mkdir(confdb, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(confdb, "data.mdb"), []byte("x"), 0o644))
	nested := filepath.Join(confdb, "nested")
	require.NoError(t, os.Mkdir(nested, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(nested, "data.mdb"), []byte("x"), 0o600))
	outside := filepath.Join(root, "outside")
	require.NoError(t, os.WriteFile(outside, []byte("x"), 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(confdb, "link")))

	changed, err := secureKnotConfdbDir(confdb, os.Getuid(), os.Getgid())
	require.NoError(t, err)
	assert.True(t, changed, "the open directory mode was repaired")

	info, err := os.Stat(confdb)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	nestedData, err := os.ReadFile(filepath.Join(nested, "data.mdb"))
	require.NoError(t, err)
	assert.Equal(t, []byte("x"), nestedData)
	outsideInfo, err := os.Stat(outside)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o644), outsideInfo.Mode().Perm())

	changed, err = secureKnotConfdbDir(confdb, os.Getuid(), os.Getgid())
	require.NoError(t, err)
	assert.False(t, changed, "a secured tree needs no repair")

	_, err = secureKnotConfdbDir(filepath.Join(root, "missing"), os.Getuid(), os.Getgid())
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "missing"))
}

func TestEnsureKnotTLSIdentityHandsExistingFilesToKnot(t *testing.T) {
	const knotUID, knotGID = 4242, 4243
	dir := t.TempDir()
	path := filepath.Join(dir, "phpanel-tls.key")
	keyPEM, keyPub := ephemeralKnotTLSKeyPEM(t)
	// A restore made as root: a trusted owner that is not knot.
	require.NoError(t, os.WriteFile(path, keyPEM, 0o600))
	wantPin, err := knotTLSPublicKeyPin(keyPub)
	require.NoError(t, err)
	conf := newFakeKnotConf()
	chown := &chownRecorder{}
	own, handed := testKnotOwner(trustAnyOwner, knotUID, knotGID)

	pin, created, err := ensureKnotTLSIdentity(context.Background(), path, conf.run, chown.chown, own)
	require.NoError(t, err)
	assert.False(t, created)
	assert.Equal(t, wantPin, pin)
	assert.Empty(t, chown.paths, "the existing key is not reopened by path")
	certPath := knotTLSCertPath(path)
	require.Len(t, handed.calls, 2)
	assert.Equal(t, fchownCall{name: path, uid: knotUID, gid: knotGID}, handed.calls[0])
	assert.Equal(t, dir, filepath.Dir(handed.calls[1].name), "new certificate is handed over before publication")
	assert.NotEqual(t, certPath, handed.calls[1].name)
	assert.Equal(t, knotUID, handed.calls[1].uid)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, keyPEM, data, "handing over never rewrites the key")

	// The recorder does not change owners, so both files are handed over again.
	handed.calls = nil
	_, _, err = ensureKnotTLSIdentity(context.Background(), path, conf.run, chown.chown, own)
	require.NoError(t, err)
	assert.Equal(t, []fchownCall{
		{name: path, uid: knotUID, gid: knotGID},
		{name: certPath, uid: knotUID, gid: knotGID},
	}, handed.calls)

	// Files knot already owns are left alone.
	self, untouched := testKnotOwner(trustAnyOwner, os.Getuid(), os.Getgid())
	_, _, err = ensureKnotTLSIdentity(context.Background(), path, conf.run, chown.chown, self)
	require.NoError(t, err)
	assert.Empty(t, untouched.calls)
}

func TestEnsureKnotTLSIdentityReportsHandOverFailure(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{name: "existing key", setup: func(t *testing.T, path string) {
			keyPEM, _ := ephemeralKnotTLSKeyPEM(t)
			require.NoError(t, os.WriteFile(path, keyPEM, 0o600))
		}},
		{name: "new certificate", setup: func(t *testing.T, path string) {}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "phpanel-tls.key")
			tt.setup(t, path)
			before, _ := os.ReadFile(path)
			conf := newFakeKnotConf()
			own, handed := testKnotOwner(trustAnyOwner, os.Getuid()+1, os.Getgid()+1)
			handed.err = errors.New("operation not permitted")

			_, _, err := ensureKnotTLSIdentity(context.Background(), path, conf.run, (&chownRecorder{}).chown, own)
			require.ErrorContains(t, err, "to knot")
			require.ErrorContains(t, err, "operation not permitted")
			assert.Empty(t, conf.calls, "Knot is not pointed at files it cannot read")
			assert.NoFileExists(t, knotTLSCertPath(path))
			require.Len(t, handed.calls, 1, "stops at the first failed hand-over")
			if before != nil {
				assert.Equal(t, path, handed.calls[0].name)
				after, err := os.ReadFile(path)
				require.NoError(t, err)
				assert.Equal(t, before, after)
			}
		})
	}
}

func TestKnotTLSConfdbCanceledTransactionCanRetry(t *testing.T) {
	for _, failAt := range []string{"conf-set", "conf-commit"} {
		t.Run(failAt, func(t *testing.T) {
			conf := newFakeKnotConf()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			run := func(ctx context.Context, args ...string) ([]byte, error) {
				if args[0] == failAt {
					cancel()
				}
				if args[0] == "conf-abort" {
					_, bounded := ctx.Deadline()
					assert.True(t, bounded, "cleanup must have a deadline")
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return conf.run(ctx, args...)
			}
			err := ensureKnotTLSConfdb(ctx, "/key", "/cert", run)
			require.ErrorIs(t, err, context.Canceled)
			assert.Nil(t, conf.txn, "cancellation must not leave an open transaction")
			require.NoError(t, ensureKnotTLSConfdb(context.Background(), "/key", "/cert", conf.run))
		})
	}
}

func TestKnotTLSConfdbWaitsForZoneTransaction(t *testing.T) {
	release, err := knotctl.Transactions.Zone(context.Background(), "example.test")
	require.NoError(t, err)
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	conf := newFakeKnotConf()
	err = ensureKnotTLSConfdb(ctx, "/key", "/cert", conf.run)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Zero(t, conf.commands("conf-begin"))
}

func TestKnotTLSConfdbCommitDiagnosticIsPrivate(t *testing.T) {
	conf := newFakeKnotConf()
	run := func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "conf-commit" {
			return []byte("invalid TSIG secret: confidential-diagnostic"), errors.New("exit status 1")
		}
		return conf.run(ctx, args...)
	}
	err := ensureKnotTLSConfdb(context.Background(), "/key", "/cert", run)
	require.ErrorContains(t, err, "commit server TLS identity")
	assert.NotContains(t, err.Error(), "confidential-diagnostic")
	assert.Nil(t, conf.txn)
}

func TestKnotTLSCertificateReplacesUnsafeInode(t *testing.T) {
	for _, tt := range []struct {
		name    string
		mode    os.FileMode
		trusted bool
	}{
		{"untrusted owner", 0o644, false},
		{"writable by others", 0o666, true},
		{"unreadable by owner", 0o200, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, key, err := ed25519.GenerateKey(rand.Reader)
			require.NoError(t, err)
			data, err := knotTLSCertificate(key)
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "identity.crt")
			require.NoError(t, os.WriteFile(path, data, 0o600))
			require.NoError(t, os.Chmod(path, tt.mode))
			before, err := os.Stat(path)
			require.NoError(t, err)
			own, handed := testKnotOwner(func(uint32) bool { return tt.trusted }, os.Getuid()+1, os.Getgid()+1)
			require.NoError(t, writeKnotTLSCert(path, key, own))
			after, err := os.Stat(path)
			require.NoError(t, err)
			assert.False(t, os.SameFile(before, after), "do not adopt an unsafe inode")
			assert.Equal(t, os.FileMode(0o644), after.Mode().Perm())
			for _, call := range handed.calls {
				assert.NotEqual(t, path, call.name, "only hand over the private replacement")
			}
		})
	}
}

func TestStartKnotRepairsIdentityBeforeRestart(t *testing.T) {
	for _, state := range []string{"missing certificate", "restored identity", "unchanged identity", "invalid key", "restart failure"} {
		t.Run(state, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "phpanel-tls.key")
			conf := newFakeKnotConf()
			chown := &chownRecorder{}
			pin, _, err := ensureAsSelf(context.Background(), path, conf.run, chown.chown)
			require.NoError(t, err)
			switch state {
			case "missing certificate":
				require.NoError(t, os.Remove(knotTLSCertPath(path)))
			case "invalid key":
				require.NoError(t, os.WriteFile(path, []byte("invalid"), 0o600))
			}
			knotUID, knotGID := os.Getuid()+1, os.Getgid()+1
			if state == "unchanged identity" {
				knotUID, knotGID = os.Getuid(), os.Getgid()
			}
			own, handed := testKnotOwner(trustAnyOwner, knotUID, knotGID)
			if state == "unchanged identity" {
				own.fchown = func(*os.File, int, int) error { t.Error("knot already owns the files"); return nil }
			}
			restarts := 0
			errRestart := errors.New("restart failed")
			start := func(_ context.Context, identityChanged bool) error {
				restarts++
				if state == "restart failure" {
					return errRestart
				}
				assert.FileExists(t, knotTLSCertPath(path), "Knot needs the certificate at startup")
				if state == "unchanged identity" {
					assert.False(t, identityChanged, "untouched files need no restart")
					return nil
				}
				assert.True(t, identityChanged, "Knot loads replaced or handed-over files only when it starts")
				assert.NotEmpty(t, handed.calls, "restored ownership must be fixed before startup")
				return nil
			}
			conf.calls = nil
			got, created, err := startKnotWithTLSIdentity(context.Background(), path, conf.run, chown.chown, own, start)
			switch state {
			case "invalid key":
				require.Error(t, err)
				assert.Zero(t, restarts, "do not stop a serving daemon when its key is invalid")
				assert.Empty(t, conf.calls)
			case "restart failure":
				require.ErrorIs(t, err, errRestart)
				assert.Empty(t, conf.calls)
			default:
				require.NoError(t, err)
				assert.Equal(t, 1, restarts)
				assert.Equal(t, pin, got)
				assert.False(t, created)
			}
		})
	}
}

func TestKnotTLSIdentityRejectsOwnerUnreadableKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.key")
	data, _ := ephemeralKnotTLSKeyPEM(t)
	require.NoError(t, os.WriteFile(path, data, 0o200))
	conf := newFakeKnotConf()
	_, _, err := ensureAsSelf(context.Background(), path, conf.run, (&chownRecorder{}).chown)
	require.Error(t, err, "root must not accept a key that Knot cannot read")
	assert.Empty(t, conf.calls)
}

func TestKnotIdentityRetriesInterruptedActivation(t *testing.T) {
	for _, failure := range []string{"start", "certificate preparation"} {
		t.Run(failure, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "identity.key")
			conf := newFakeKnotConf()
			own, _ := testKnotOwner(trustAnyOwner, os.Getuid(), os.Getgid())
			chown := func(string) error { return nil }
			start := func(context.Context, bool) error { return errors.New("start interrupted") }
			if failure == "certificate preparation" {
				own.fchown = func(*os.File, int, int) error { return errors.New("handoff interrupted") }
			}
			_, _, err := startKnotWithTLSIdentity(t.Context(), path, conf.run, chown, own, start)
			require.Error(t, err)
			own.fchown = (*os.File).Chown
			// Finish file preparation separately, like recovery after publication
			// but before the restart. The next bootstrap sees unchanged files.
			_, _, err = ensureKnotTLSFiles(path, chown, own)
			require.NoError(t, err)
			var changes []bool
			start = func(_ context.Context, changed bool) error {
				changes = append(changes, changed)
				return nil
			}
			for range 2 {
				_, _, err = startKnotWithTLSIdentity(t.Context(), path, conf.run, chown, own, start)
				require.NoError(t, err)
			}
			assert.Equal(t, []bool{true, false}, changes, "retry activates once even when files already match")
		})
	}
}

func TestKnotIdentityRequiresRestartRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.key")
	marker := path + ".restart-pending"
	require.NoError(t, os.Mkdir(marker, 0o700))
	own, _ := testKnotOwner(trustAnyOwner, os.Getuid(), os.Getgid())
	_, _, err := startKnotWithTLSIdentity(t.Context(), path, newFakeKnotConf().run,
		func(string) error { t.Error("must record before publishing the key"); return nil }, own,
		func(context.Context, bool) error { t.Error("must not start on failed preparation"); return nil })
	require.ErrorContains(t, err, "pending Knot restart is not a regular file")
	assert.NoFileExists(t, path)
}

func TestSecureKnotConfdbRejectsLinkedRoot(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside")
	require.NoError(t, os.Mkdir(outside, 0o755))
	confdb := filepath.Join(dir, "confdb")
	require.NoError(t, os.Symlink(outside, confdb))
	_, err := secureKnotConfdbDir(confdb, os.Getuid(), os.Getgid())
	require.Error(t, err, "the confdb root itself must not redirect the ownership walk")
	info, err := os.Stat(outside)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm())
}

// knotd loads the key as knot: a key restored as root reads fine for the
// agent but is unusable until bootstrap hands it over, so the heartbeat must
// not advertise its pin yet.
func TestReadKnotTransferPinRequiresKnotOwner(t *testing.T) {
	keyPEM, pub := ephemeralKnotTLSKeyPEM(t)
	path := filepath.Join(t.TempDir(), "phpanel-tls.key")
	require.NoError(t, os.WriteFile(path, keyPEM, 0o600))
	wantPin, err := knotTLSPublicKeyPin(pub)
	require.NoError(t, err)

	t.Run("owned by knot", func(t *testing.T) {
		own, handed := testKnotOwner(trustAnyOwner, os.Getuid(), os.Getgid())
		pin, err := readKnotTransferPin(path, own)
		require.NoError(t, err)
		assert.Equal(t, wantPin, pin)
		assert.Empty(t, handed.calls, "reading never hands the key over")
	})
	t.Run("owned by another trusted user", func(t *testing.T) {
		own, handed := testKnotOwner(trustAnyOwner, os.Getuid()+1, os.Getgid())
		pin, err := readKnotTransferPin(path, own)
		require.ErrorIs(t, err, ErrKnotTLSKeyNotKnotOwned)
		assert.Nil(t, pin)
		assert.Empty(t, handed.calls)
	})
	t.Run("knot user unknown", func(t *testing.T) {
		own, _ := testKnotOwner(trustAnyOwner, 0, 0)
		own.knotIDs = func() (int, int, error) { return 0, 0, errors.New("look up knot user: unknown user knot") }
		_, err := readKnotTransferPin(path, own)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrKnotTLSKeyNotKnotOwned)
	})
	t.Run("missing key", func(t *testing.T) {
		own, _ := testKnotOwner(trustAnyOwner, os.Getuid(), os.Getgid())
		_, err := readKnotTransferPin(filepath.Join(t.TempDir(), "absent.key"), own)
		require.ErrorIs(t, err, fs.ErrNotExist)
	})
	t.Run("untrusted owner", func(t *testing.T) {
		own, _ := testKnotOwner(func(uint32) bool { return false }, os.Getuid(), os.Getgid())
		_, err := readKnotTransferPin(path, own)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrKnotTLSKeyNotKnotOwned)
	})
}
