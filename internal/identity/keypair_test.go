package identity_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/identity"
)

func TestGenerateKeypair(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent-key.pem")

	key, err := identity.GenerateAndSaveKey(keyPath)
	require.NoError(t, err)
	require.NotNil(t, key)

	info, err := os.Stat(keyPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	data, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	assert.Equal(t, "EC PRIVATE KEY", block.Type)
}

func TestCreateCSR(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent-key.pem")

	key, err := identity.GenerateAndSaveKey(keyPath)
	require.NoError(t, err)

	csrDER, err := identity.CreateCSR(key, "test-host.example.com")
	require.NoError(t, err)

	csr, err := x509.ParseCertificateRequest(csrDER)
	require.NoError(t, err)
	assert.Contains(t, csr.DNSNames, "test-host.example.com")
	require.NoError(t, csr.CheckSignature())
}

func TestLoadExistingKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent-key.pem")

	key1, err := identity.GenerateAndSaveKey(keyPath)
	require.NoError(t, err)

	key2, err := identity.LoadKey(keyPath)
	require.NoError(t, err)

	assert.True(t, key1.Equal(key2))
}
