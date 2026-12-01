package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// A persisted account is reused only for the address it was registered
// with. An email pushed later must reach the CA, so the next issuance
// registers again instead of silently keeping the old contact.
func TestGetOrCreateUserRegistersAgainForChangedEmail(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(t.TempDir(), "state.key")})
	require.NoError(t, err)
	accounts := NewAccountStore(store, enc)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.NoError(t, accounts.Save(&Account{Email: "old@example.com", RegistrationURI: "https://ca.example.com/acct/1", PrivateKey: key}))

	var hits atomic.Int64
	ca := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(ca.Close)

	email := "old@example.com"
	c := NewClient(accounts, "", "letsencrypt").WithEmailSource(func() string { return email })
	c.caDir = ca.URL

	user, err := c.getOrCreateUser(context.Background(), email)
	require.NoError(t, err)
	assert.Equal(t, "old@example.com", user.GetEmail())
	assert.Equal(t, "https://ca.example.com/acct/1", user.GetRegistration().Location)
	assert.Zero(t, hits.Load(), "the account for the current email is reused without contacting the CA")

	email = "new@example.com"
	_, err = c.getOrCreateUser(context.Background(), email)
	require.Error(t, err, "a changed email must register a new account, which this CA refuses")
	kept, err := accounts.Load()
	require.NoError(t, err)
	assert.Equal(t, "old@example.com", kept.Email, "a failed registration keeps the previous account")
}
