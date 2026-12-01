package acme

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

func newDirectoryTestAccounts(t *testing.T) *AccountStore {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")})
	require.NoError(t, err)
	return NewAccountStore(store, enc)
}

// The custom provider reaches the configured directory and trusts it
// through the configured CA bundle, without lego's environment variable.
func TestCustomDirectoryUsesItsURLAndCABundle(t *testing.T) {
	ca := newFakeACME(t)
	// newFakeACME trusts its server through LEGO_CA_CERTIFICATES; clear it
	// so only the client's own pool can make the handshake succeed.
	t.Setenv("LEGO_CA_CERTIFICATES", "")
	bundle := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(bundle,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw}), 0o600))

	untrusted := NewCustomClient(newDirectoryTestAccounts(t), "admin@example.com", ca.URL+"/dir", nil)
	_, _, err := untrusted.Issue(context.Background(), []string{"example.com"}, "http-01", nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate", "without the bundle the system roots reject the test CA")
	assert.Zero(t, ca.newAccounts.Load())

	roots, err := LoadCARoots(bundle)
	require.NoError(t, err)
	trusted := NewCustomClient(newDirectoryTestAccounts(t), "admin@example.com", ca.URL+"/dir", roots)
	_, _, err = trusted.Issue(context.Background(), []string{"example.com"}, "http-01", nil)
	require.ErrorContains(t, err, "fake CA refuses orders")
	assert.Equal(t, int64(1), ca.newAccounts.Load(), "registration must reach the custom directory")
}

func TestLoadCARootsRejectsFilesWithoutCertificates(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	require.NoError(t, os.WriteFile(empty, []byte("not a certificate\n"), 0o600))
	_, err := LoadCARoots(empty)
	require.ErrorContains(t, err, "no PEM certificates")

	_, err = LoadCARoots(filepath.Join(dir, "absent.pem"))
	require.Error(t, err)
}

// A custom provider without a directory must fail, never fall back to a
// public CA.
func TestCustomProviderWithoutDirectoryNeverUsesAPublicCA(t *testing.T) {
	c := NewClient(nil, "admin@example.com", "custom")
	assert.Empty(t, c.caDir)
}

func TestCustomDirectoryIgnoresLegoTrustEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name       string
		bundle     bool
		badPath    bool
		serverName string
		want       string
	}{
		{name: "system roots ignore environment roots", want: "certificate"},
		{name: "explicit roots ignore missing environment bundle", bundle: true, badPath: true, want: "fake CA refuses orders"},
		{name: "explicit roots verify directory hostname", bundle: true, serverName: "mismatch.invalid", want: "fake CA refuses orders"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := newFakeACME(t)
			if tc.badPath {
				t.Setenv("LEGO_CA_CERTIFICATES", filepath.Join(t.TempDir(), "absent.pem"))
			}
			t.Setenv("LEGO_CA_SERVER_NAME", tc.serverName)
			var roots *x509.CertPool
			if tc.bundle {
				roots = x509.NewCertPool()
				roots.AddCert(ca.Certificate())
			}
			client := NewCustomClient(newDirectoryTestAccounts(t), "admin@example.com", ca.URL+"/dir", roots)
			require.NotPanics(t, func() {
				_, _, err := client.Issue(context.Background(), []string{"example.com"}, "http-01", nil)
				require.ErrorContains(t, err, tc.want)
			})
			if tc.bundle {
				assert.Equal(t, int64(1), ca.newAccounts.Load())
			} else {
				assert.Zero(t, ca.newAccounts.Load())
			}
		})
	}
}

func TestLoadCARootsRejectsSpecialFiles(t *testing.T) {
	for _, kind := range []string{"directory", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bundle")
			if kind == "directory" {
				require.NoError(t, os.Mkdir(path, 0700))
			} else {
				require.NoError(t, unix.Mkfifo(path, 0600))
			}
			done := make(chan error, 1)
			go func() { _, err := LoadCARoots(path); done <- err }()
			select {
			case err := <-done:
				require.ErrorContains(t, err, "regular file")
			case <-time.After(time.Second):
				writer, err := os.OpenFile(path, os.O_RDWR|unix.O_NONBLOCK, 0)
				require.NoError(t, err)
				require.NoError(t, writer.Close())
				assert.Error(t, <-done)
				t.Fatal("CA bundle loading blocked on a special file")
			}
		})
	}
}
