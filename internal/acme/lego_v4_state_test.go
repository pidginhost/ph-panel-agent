package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// testdata/lego-v4-state holds the state database and state key file as a
// node running lego v4 wrote them. main at 09d727c5 generated it through
// AccountStore.Save, BundleStore.Put and BundleStore.PutIssueFailure with a
// fresh test key; no host data is involved.
const (
	v4FixtureEmail = "v4-fixture@example.com"
	v4FixtureURI   = "https://acme.example.test/acme/acct/v4-fixture"
)

func openV4State(t *testing.T) (*state.Store, *state.Encryptor) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"agent.state", "state.key"} {
		data, err := os.ReadFile(filepath.Join("testdata", "lego-v4-state", name))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
	}
	store, err := state.Open(filepath.Join(dir, "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	enc, err := state.NewEncryptor(store, state.KeyFiles{StateKey: filepath.Join(dir, "state.key")})
	require.NoError(t, err)
	return store, enc
}

// fakeACME serves what lego needs to start an order and refuses the order,
// recording the signed request. lego requires HTTPS, so the server's
// certificate is handed to lego's default client through the environment.
type fakeACME struct {
	*httptest.Server
	newAccounts atomic.Int64
	mu          sync.Mutex
	order       []byte
}

func newFakeACME(t *testing.T) *fakeACME {
	t.Helper()
	ca := &fakeACME{}
	refuse := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", "fake-nonce")
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:unauthorized","detail":"fake CA refuses orders"}`)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /dir", func(w http.ResponseWriter, r *http.Request) {
		base := "https://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   base + "/nonce",
			"newAccount": base + "/account",
			"newOrder":   base + "/order",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "fake-nonce")
	})
	mux.HandleFunc("/account", func(w http.ResponseWriter, _ *http.Request) {
		ca.newAccounts.Add(1)
		refuse(w)
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		ca.mu.Lock()
		ca.order = body
		ca.mu.Unlock()
		refuse(w)
	})
	ca.Server = httptest.NewTLSServer(mux)
	t.Cleanup(ca.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw}), 0o600))
	t.Setenv("LEGO_CA_CERTIFICATES", caFile)
	return ca
}

func (ca *fakeACME) orderRequest() []byte {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.order
}

// verifyES256 checks a flattened JWS signature and returns its protected
// header and payload.
func verifyES256(t *testing.T, pub *ecdsa.PublicKey, body []byte) (header struct{ Alg, Kid, URL string }, payload []byte) {
	t.Helper()
	var msg struct{ Protected, Payload, Signature string }
	require.NoError(t, json.Unmarshal(body, &msg))
	sig, err := base64.RawURLEncoding.DecodeString(msg.Signature)
	require.NoError(t, err)
	require.Len(t, sig, 64)
	digest := sha256.Sum256([]byte(msg.Protected + "." + msg.Payload))
	require.True(t, ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])),
		"the request must be signed with the stored account key")
	protected, err := base64.RawURLEncoding.DecodeString(msg.Protected)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(protected, &header))
	payload, err = base64.RawURLEncoding.DecodeString(msg.Payload)
	require.NoError(t, err)
	return header, payload
}

func TestLegoV4AccountIsReusedWithoutRegistering(t *testing.T) {
	store, enc := openV4State(t)
	accounts := NewAccountStore(store, enc)

	acc, err := accounts.Load()
	require.NoError(t, err)
	require.NotNil(t, acc)
	assert.Equal(t, v4FixtureEmail, acc.Email)
	assert.Equal(t, v4FixtureURI, acc.RegistrationURI)

	pubPEM, err := os.ReadFile(filepath.Join("testdata", "lego-v4-state", "account-public.pem"))
	require.NoError(t, err)
	block, _ := pem.Decode(pubPEM)
	require.NotNil(t, block)
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	want, ok := parsed.(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, want.Equal(acc.PrivateKey.Public()), "the stored account key must load unchanged")

	sealedBefore, err := store.Get(accountBucket, accountKey)
	require.NoError(t, err)

	ca := newFakeACME(t)
	c := NewClient(accounts, v4FixtureEmail, "letsencrypt")
	c.caDir = ca.URL + "/dir"

	_, _, err = c.Issue(context.Background(), []string{"example.com"}, "http-01", nil)
	require.ErrorContains(t, err, "fake CA refuses orders")

	assert.Zero(t, ca.newAccounts.Load(), "a stored v4 account must not register again")
	order := ca.orderRequest()
	require.NotEmpty(t, order, "issuance must reach the order with the stored account")
	header, payload := verifyES256(t, want, order)
	assert.Equal(t, "ES256", header.Alg)
	assert.Equal(t, v4FixtureURI, header.Kid, "orders must name the stored registration URI")
	assert.Equal(t, ca.URL+"/order", header.URL)
	assert.JSONEq(t, `{"identifiers":[{"type":"dns","value":"example.com"}]}`, string(payload))

	sealedAfter, err := store.Get(accountBucket, accountKey)
	require.NoError(t, err)
	assert.Equal(t, sealedBefore, sealedAfter, "the stored account must not be rewritten")
}

func TestLegoV4BundleAndRetryStateLoads(t *testing.T) {
	store, _ := openV4State(t)
	bundles := NewBundleStore(store)

	httpDomains := []string{"example.com", "www.example.com"}
	dnsDomains := []string{"dns.example.com"}
	all, err := bundles.All()
	require.NoError(t, err)
	assert.ElementsMatch(t, []*BundleRecord{
		{
			BundleID:       BundleID("tenant-v4", "http-01", "", httpDomains),
			TenantID:       "tenant-v4",
			TenantUsername: "v4user",
			Domains:        httpDomains,
			ChallengeType:  "http-01",
			IssuedAt:       time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC),
			ExpiresAt:      time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC),
		},
		{
			BundleID:            BundleID("tenant-v4", "dns-01", "knot", dnsDomains),
			TenantID:            "tenant-v4",
			TenantUsername:      "v4user",
			Domains:             dnsDomains,
			ChallengeType:       "dns-01",
			DNSProvider:         "knot",
			IssuedAt:            time.Date(2026, 8, 20, 8, 0, 0, 0, time.UTC),
			ExpiresAt:           time.Date(2026, 11, 18, 8, 0, 0, 0, time.UTC),
			LastRenewalAttempt:  time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC),
			ConsecutiveFailures: 2,
		},
	}, all)

	failures, err := bundles.ListIssueFailuresByTenant("tenant-v4")
	require.NoError(t, err)
	assert.Equal(t, []*IssueFailure{{
		TenantID:     "tenant-v4",
		Domain:       "new.example.com",
		BundleID:     BundleID("tenant-v4", "http-01", "", []string{"new.example.com"}),
		FirstFailure: time.Date(2026, 11, 2, 8, 0, 0, 0, time.UTC),
		Failures:     3,
		NextAttempt:  time.Date(2026, 11, 2, 14, 0, 0, 0, time.UTC),
		LastError:    "obtain certificate: acme: error: 400 :: urn:ietf:params:acme:error:connection",
	}}, failures)
}
