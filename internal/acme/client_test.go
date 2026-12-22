package acme_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func setupEncryptor(t *testing.T, store *state.Store) *state.Encryptor {
	t.Helper()
	keyFile := filepath.Join(t.TempDir(), "agent-key.pem")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyBytes, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}), 0600))

	machineIDFile := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineIDFile, []byte("test-machine-id"), 0644))

	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key"), LegacyAgentKey: keyFile, LegacyMachineID: machineIDFile})
	require.NoError(t, err)
	return enc
}

func TestAccountPersistence(t *testing.T) {
	store := openTestStore(t)
	enc := setupEncryptor(t, store)

	as := acme.NewAccountStore(store, enc)

	// No account initially
	acc, err := as.Load()
	require.NoError(t, err)
	assert.Nil(t, acc)

	// Save account
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.NoError(t, as.Save(&acme.Account{
		Email:           "test@example.com",
		RegistrationURI: "https://acme.example.com/acct/1",
		PrivateKey:      key,
	}))

	// Load it back
	acc, err = as.Load()
	require.NoError(t, err)
	require.NotNil(t, acc)
	assert.Equal(t, "test@example.com", acc.Email)
	assert.Equal(t, "https://acme.example.com/acct/1", acc.RegistrationURI)
	assert.NotNil(t, acc.PrivateKey)
}

func TestMockIssuerIssueCert(t *testing.T) {
	// Generate a self-signed cert for test purposes
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{"example.com", "www.example.com"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	issuer := &acme.MockIssuer{
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}
	cert, k, err := issuer.Issue(context.Background(), []string{"example.com", "www.example.com"}, "http-01", nil)
	require.NoError(t, err)
	assert.NotEmpty(t, cert)
	assert.NotEmpty(t, k)
}

func TestClientEmailFollowsItsSource(t *testing.T) {
	email := ""
	c := acme.NewClient(nil, "", "letsencrypt").WithEmailSource(func() string { return email })

	assert.False(t, c.Ready(), "a client without an email must not issue")
	_, _, err := c.Issue(context.Background(), []string{"example.com"}, "http-01", nil)
	require.ErrorIs(t, err, acme.ErrNoAccountEmail)

	email = "fleet@example.com"
	assert.True(t, c.Ready())
	assert.Equal(t, "fleet@example.com", c.Email())

	static := acme.NewClient(nil, "local@example.com", "letsencrypt")
	assert.True(t, static.Ready())
	assert.Equal(t, "local@example.com", static.Email())
	assert.False(t, acme.NewClient(nil, "", "letsencrypt").Ready())
}

func TestDiscardAccountRemovesTheSealedAccount(t *testing.T) {
	store := openTestStore(t)
	as := acme.NewAccountStore(store, setupEncryptor(t, store))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.NoError(t, as.Save(&acme.Account{Email: "ops@example.com", RegistrationURI: "https://ca.example.com/acct/1", PrivateKey: key}))

	require.NoError(t, store.Transact(acme.DiscardAccount))

	acc, err := as.Load()
	require.NoError(t, err)
	assert.Nil(t, acc)
}

func TestRejectOversizedOrderBeforeRegistration(t *testing.T) {
	client := acme.NewCustomClient(nil, "", "https://invalid.test/dir", nil)
	_, _, err := client.Issue(context.Background(), make([]string, 101), "http-01", nil)
	require.ErrorContains(t, err, "100 identifiers")
}
