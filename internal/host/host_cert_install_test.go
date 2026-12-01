package host

import (
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHostCertRecoversInterruptedInstallation(t *testing.T) {
	key, _ := ephemeralKnotTLSKeyPEM(t)
	private, err := parseKnotTLSKey(key)
	require.NoError(t, err)
	cert, err := knotTLSCertificate(private)
	require.NoError(t, err)
	for _, tc := range []struct {
		name          string
		keyPublished  bool
		certPublished bool
	}{
		{"before key rename", false, false},
		{"after key rename", true, false},
		{"after cert rename", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "host.crt"), filepath.Join(dir, "host.key")
			require.NoError(t, atomicWrite(certPath+".pending", cert, 0o600))
			if tc.keyPublished {
				require.NoError(t, atomicWrite(keyPath, key, 0o600))
			} else {
				old, _ := ephemeralKnotTLSKeyPEM(t)
				require.NoError(t, atomicWrite(keyPath, old, 0o600))
			}
			if tc.certPublished {
				require.NoError(t, atomicWrite(certPath, cert, 0o644))
			}
			reloads := 0
			reload := func() {
				_, err := tls.LoadX509KeyPair(certPath, keyPath)
				require.NoError(t, err)
				reloads++
			}
			require.NoError(t, recoverHostCert(certPath, keyPath, reload))
			require.NoError(t, recoverHostCert(certPath, keyPath, reload))
			if tc.keyPublished {
				assert.Equal(t, 1, reloads)
			} else {
				assert.Zero(t, reloads)
				_, err := os.Stat(certPath)
				assert.True(t, errors.Is(err, os.ErrNotExist))
			}
			assert.NoFileExists(t, certPath+".pending")
		})
	}
}

func TestInstallHostCertRetainsIssuedCertificateOnFailure(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "host.crt"), filepath.Join(dir, "host.key")
	key, _ := ephemeralKnotTLSKeyPEM(t)
	private, err := parseKnotTLSKey(key)
	require.NoError(t, err)
	cert, err := knotTLSCertificate(private)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(certPath, 0o700))
	reloads := 0
	reload := func() { reloads++ }
	require.Error(t, installHostCert(certPath, keyPath, cert, key, reload))
	assert.Zero(t, reloads)
	require.NoError(t, os.Remove(certPath))
	require.NoError(t, recoverHostCert(certPath, keyPath, reload))
	_, err = tls.LoadX509KeyPair(certPath, keyPath)
	require.NoError(t, err)
	assert.Equal(t, 1, reloads)
}
