package control

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/identity"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Certificate renewal writes a new agent-key.pem. Secrets sealed in the
// state store before the renewal must still open afterwards, and the
// renewal must not touch the state key file.
func TestRenewer_RotationKeepsStateSecretsReadable(t *testing.T) {
	certsDir := t.TempDir()
	certPath := filepath.Join(certsDir, "agent-cert.pem")
	keyPath := filepath.Join(certsDir, "agent-key.pem")
	caPath := filepath.Join(certsDir, "ca-cert.pem")
	_, err := identity.GenerateAndSaveKey(keyPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(certPath, mintCertExpiringIn(t, 10*24*time.Hour), 0o600))
	require.NoError(t, os.WriteFile(caPath, mintCertExpiringIn(t, 365*24*time.Hour), 0o600))

	machineID := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineID, []byte("renewer-test-machine\n"), 0o644))
	files := state.KeyFiles{
		StateKey:        filepath.Join(t.TempDir(), "state.key"),
		LegacyAgentKey:  keyPath,
		LegacyMachineID: machineID,
	}
	dbPath := filepath.Join(t.TempDir(), "agent.state")

	store, err := state.Open(dbPath)
	require.NoError(t, err)
	enc, err := state.NewEncryptor(store, files)
	require.NoError(t, err)
	sealed, err := enc.Seal([]byte("acme-account-key"))
	require.NoError(t, err)
	require.NoError(t, store.Close())

	stateKeyBefore, err := os.ReadFile(files.StateKey)
	require.NoError(t, err)
	stateKeyInfoBefore, err := os.Lstat(files.StateKey)
	require.NoError(t, err)
	agentKeyBefore, err := os.ReadFile(keyPath)
	require.NoError(t, err)

	stub := &stubRenewClient{
		respPEM:    mintCertExpiringIn(t, 365*24*time.Hour),
		respExpiry: time.Now().Add(365 * 24 * time.Hour),
	}
	r := NewRenewer(RenewerConfig{
		Client:    stub,
		CertStore: newTestCertStore(t),
		NodeID:    "node-state",
		CertPath:  certPath,
		KeyPath:   keyPath,
		CAPath:    caPath,
		Logger:    quietLogger(),
	})
	r.readCert = func(string) (*x509.Certificate, error) {
		return &x509.Certificate{NotAfter: time.Now().Add(10 * 24 * time.Hour)}, nil
	}
	// The stub panel signs nothing, so the new pair cannot load for real.
	// The production writePair still runs and replaces agent-key.pem.
	r.loadKeyPair = func(string, string) (tls.Certificate, error) {
		return tls.Certificate{}, nil
	}
	require.NoError(t, r.renew(context.Background()))

	agentKeyAfter, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	require.NotEqual(t, agentKeyBefore, agentKeyAfter, "renewal must have rotated agent-key.pem")

	stateKeyAfter, err := os.ReadFile(files.StateKey)
	require.NoError(t, err)
	assert.Equal(t, stateKeyBefore, stateKeyAfter, "renewal must not touch the state key")
	stateKeyInfoAfter, err := os.Lstat(files.StateKey)
	require.NoError(t, err)
	assert.True(t, os.SameFile(stateKeyInfoBefore, stateKeyInfoAfter))
	assert.Equal(t, stateKeyInfoBefore.ModTime(), stateKeyInfoAfter.ModTime())

	store, err = state.Open(dbPath)
	require.NoError(t, err)
	defer store.Close()
	enc, err = state.NewEncryptor(store, files)
	require.NoError(t, err)
	plain, err := enc.Open(sealed)
	require.NoError(t, err)
	assert.Equal(t, "acme-account-key", string(plain))
}
