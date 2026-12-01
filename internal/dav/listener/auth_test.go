package listener

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dav/backend"
	"github.com/pidginhost/phpanel-server-agent/internal/orchestrator"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

type stubVerifier struct {
	allow   map[string]string // user -> password
	calls   int
	failErr error
}

func (s *stubVerifier) Verify(_ context.Context, user, pass string) error {
	s.calls++
	if s.failErr != nil {
		return s.failErr
	}
	want, ok := s.allow[user]
	if !ok || want != pass {
		return errors.New("invalid credentials")
	}
	return nil
}

type stubResolver struct {
	identities map[string]state.TenantIdentity
	err        error
	calls      int
}

func (s *stubResolver) ResolveMailboxIdentity(_ context.Context, mailbox string) (state.TenantIdentity, string, error) {
	s.calls++
	if s.err != nil {
		return state.TenantIdentity{}, "", s.err
	}
	id, ok := s.identities[strings.ToLower(strings.TrimSpace(mailbox))]
	if !ok {
		return state.TenantIdentity{}, "", ErrMailboxIdentityNotFound
	}
	return id, "", nil
}

func newTestCache(t *testing.T) *CredentialCache {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	c, err := NewCredentialCache(key, 5*time.Minute, 30*time.Minute)
	require.NoError(t, err)
	return c
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func testListenerIdentity(mailbox string) state.TenantIdentity {
	return state.TenantIdentity{
		TenantID: "t1",
		Username: strings.ToLower(mailbox),
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
	}
}

func resolverFor(ids ...state.TenantIdentity) *stubResolver {
	resolver := &stubResolver{identities: map[string]state.TenantIdentity{}}
	for _, id := range ids {
		resolver.identities[strings.ToLower(strings.TrimSpace(id.Username))] = id
	}
	return resolver
}

func TestAuthMiddlewareAcceptsValidCredentials(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := resolverFor(testListenerIdentity("alice@example.com"))
	cache := newTestCache(t)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := backend.AuthFromContext(r.Context())
		require.NoError(t, err)
		assert.Equal(t, "alice@example.com", id.Username)
		w.WriteHeader(http.StatusNoContent)
	})
	handler := AuthMiddleware(verifier, resolver, cache, next)

	req := httptest.NewRequest("PROPFIND", "/dav/calendar/alice/", nil)
	req.Header.Set("Authorization", basicHeader("alice@example.com", "s3cret"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNoContent, rec.Code)
}

func TestAuthMiddlewareRejectsBadPassword(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := resolverFor(testListenerIdentity("alice@example.com"))
	cache := newTestCache(t)
	handler := AuthMiddleware(verifier, resolver, cache, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("next handler should not run on auth failure")
	}))

	req := httptest.NewRequest("GET", "/dav/calendar/alice/", nil)
	req.Header.Set("Authorization", basicHeader("alice@example.com", "wrong"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Basic")
}

func TestAuthMiddlewareCachesVerifiedCredentials(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := resolverFor(testListenerIdentity("alice@example.com"))
	cache := newTestCache(t)
	hits := 0
	handler := AuthMiddleware(verifier, resolver, cache, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/dav/calendar/alice/", nil)
		req.Header.Set("Authorization", basicHeader("alice@example.com", "s3cret"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusNoContent, rec.Code)
	}
	assert.Equal(t, 1, verifier.calls, "verifier should be called once; cache absorbs the rest")
	assert.Equal(t, 3, hits)
}

func TestAuthMiddlewareForgetClearsCache(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := resolverFor(testListenerIdentity("alice@example.com"))
	cache := newTestCache(t)
	handler := AuthMiddleware(verifier, resolver, cache, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	send := func() {
		req := httptest.NewRequest("GET", "/dav/calendar/alice/", nil)
		req.Header.Set("Authorization", basicHeader("alice@example.com", "s3cret"))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
	send()
	send()
	cache.Forget("alice@example.com")
	send()
	assert.Equal(t, 2, verifier.calls, "verifier should be hit again after Forget")
}

func TestAuthMiddlewareMissingHeaderReturns401(t *testing.T) {
	verifier := &stubVerifier{}
	resolver := resolverFor()
	cache := newTestCache(t)
	handler := AuthMiddleware(verifier, resolver, cache, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("next handler should not run without auth")
	}))
	req := httptest.NewRequest("GET", "/dav/calendar/alice/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestAuthMiddlewareUnknownMailboxStillRunsVerifier(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"unknown@example.com": "s3cret"}}
	resolver := resolverFor()
	cache := newTestCache(t)
	handler := AuthMiddleware(verifier, resolver, cache, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("next handler should not run for unknown mailbox")
	}))
	req := httptest.NewRequest("GET", "/dav/calendar/unknown@example.com/", nil)
	req.Header.Set("Authorization", basicHeader("unknown@example.com", "s3cret"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, 1, verifier.calls, "unknown mailbox should not take the immediate-return path")
}

func TestAuthMiddlewareRejectsResolverErrorAfterVerifier(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := resolverFor()
	resolver.err = errors.New("state unavailable")
	handler := AuthMiddleware(verifier, resolver, newTestCache(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("next handler should not run when identity resolution fails")
	}))
	req := httptest.NewRequest("GET", "/dav/calendar/alice@example.com/", nil)
	req.Header.Set("Authorization", basicHeader("alice@example.com", "s3cret"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Equal(t, 1, verifier.calls)
}

func TestAuthMiddlewareCacheHitUsesFreshResolvedIdentity(t *testing.T) {
	oldID := testListenerIdentity("alice@example.com")
	oldID.UID = 1001
	freshID := oldID
	freshID.UID = 2002
	cache := newTestCache(t)
	cache.Store("alice@example.com", "s3cret", "", oldID)
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := resolverFor(freshID)
	handler := AuthMiddleware(verifier, resolver, cache, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := backend.AuthFromContext(r.Context())
		require.NoError(t, err)
		assert.Equal(t, 2002, id.UID)
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest("GET", "/dav/calendar/alice@example.com/", nil)
	req.Header.Set("Authorization", basicHeader("alice@example.com", "s3cret"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Equal(t, 0, verifier.calls)
}

func TestAuthMiddlewareRateLimitsFailuresByIPAndMailbox(t *testing.T) {
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "s3cret"}}
	resolver := resolverFor(testListenerIdentity("alice@example.com"))
	limiter := NewAuthRateLimiter(2, time.Minute, time.Minute)
	handler := AuthMiddlewareWithOptions(verifier, resolver, newTestCache(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), AuthOptions{RateLimiter: limiter})

	send := func(remoteAddr, password string) int {
		req := httptest.NewRequest("GET", "/dav/calendar/alice@example.com/", nil)
		req.RemoteAddr = remoteAddr
		req.Header.Set("Authorization", basicHeader("alice@example.com", password))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	assert.Equal(t, http.StatusUnauthorized, send("203.0.113.10:44321", "wrong-1"))
	assert.Equal(t, http.StatusUnauthorized, send("203.0.113.10:44321", "wrong-2"))
	assert.Equal(t, http.StatusUnauthorized, send("203.0.113.10:44321", "s3cret"))
	assert.Equal(t, 2, verifier.calls, "locked pair should not keep hitting Dovecot")
	assert.Equal(t, http.StatusNoContent, send("203.0.113.11:44321", "s3cret"))
	assert.Equal(t, 3, verifier.calls, "rate limit must be scoped to IP + mailbox")
}

func TestCredentialCacheRejectsShortSecret(t *testing.T) {
	_, err := NewCredentialCache([]byte("too short"), time.Minute, 10*time.Minute)
	require.Error(t, err)
}

func TestCredentialCacheExpiresIdle(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, err := NewCredentialCache(key, 1*time.Millisecond, 1*time.Hour)
	require.NoError(t, err)
	c.Store("alice", "s3cret", "", state.TenantIdentity{Username: "alice", UID: 1, GID: 1})
	time.Sleep(2 * time.Millisecond)
	_, ok := c.Lookup("alice", "s3cret", "")
	assert.False(t, ok)
}

func TestCredentialCacheForgetDoesNotRequirePlaintextMailboxInKey(t *testing.T) {
	cache := newTestCache(t)
	cache.Store("alice@example.com", "s3cret", "", testListenerIdentity("alice@example.com"))
	require.NotContains(t, cache.cacheKey("alice@example.com", "s3cret", ""), "alice@example.com")
	_, ok := cache.Lookup("alice@example.com", "s3cret", "")
	require.True(t, ok)
	cache.Forget("alice@example.com")
	_, ok = cache.Lookup("alice@example.com", "s3cret", "")
	assert.False(t, ok)
}

func TestParseBasicRejectsMalformed(t *testing.T) {
	tests := []string{
		"",
		"NotBasic xxx",
		"Basic !!!",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("no-colon")),
		"Basic " + strings.Repeat("A", maxAuthorizationHeaderBytes),
	}
	for _, h := range tests {
		t.Run(h, func(t *testing.T) {
			_, _, ok := parseBasic(h)
			assert.False(t, ok)
		})
	}
}

func TestStateMailboxResolverResolvesActiveMailboxToTenantHome(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, store.SaveTenantIdentity(state.TenantIdentity{
		TenantID: "tenant-1",
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
	}))
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "tenant-1",
			Username: "alice",
			Status:   "active",
			Emails:   []*agentv1.EmailAccount{{Address: "Alice@Example.COM"}},
		}},
	}))

	resolver := testStateMailboxResolver(t, store)
	id, _, err := resolver.ResolveMailboxIdentity(context.Background(), " alice@example.com ")
	require.NoError(t, err)
	assert.Equal(t, "tenant-1", id.TenantID)
	assert.Equal(t, "alice@example.com", id.Username)
	assert.Equal(t, "/home/alice", id.HomeDir)
}

func TestStateMailboxResolverRejectsSuspendedMailbox(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, store.SaveTenantIdentity(state.TenantIdentity{
		TenantID: "tenant-1",
		Username: "alice",
		HomeDir:  "/home/alice",
		UID:      1001,
		GID:      1001,
	}))
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{
			Id:       "tenant-1",
			Username: "alice",
			Status:   "suspended",
			Emails:   []*agentv1.EmailAccount{{Address: "alice@example.com"}},
		}},
	}))

	resolver := testStateMailboxResolver(t, store)
	_, _, err = resolver.ResolveMailboxIdentity(context.Background(), "alice@example.com")
	require.ErrorIs(t, err, ErrMailboxIdentityNotFound)
}

// A password change reaches the agent as a new hash in desired state. The
// old password must stop working at once, not when its cache entry ages
// out, even though Dovecot is only asked on a cache miss.
func TestStateMailboxResolverPasswordChangeInvalidatesCachedCredential(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	defer store.Close()
	require.NoError(t, store.SaveTenantIdentity(state.TenantIdentity{
		TenantID: "tenant-1", Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001,
	}))
	setHash := func(hash string) {
		require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
			Tenants: []*agentv1.Tenant{{
				Id: "tenant-1", Username: "alice", Status: "active",
				Emails: []*agentv1.EmailAccount{{Address: "alice@example.com", PasswordHash: hash}},
			}},
		}))
	}
	setHash("$2a$10$old-hash-placeholder")
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "old-password"}}
	handler := AuthMiddleware(verifier, testStateMailboxResolver(t, store), newTestCache(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	send := func(password string) int {
		req := httptest.NewRequest("GET", "/dav/calendar/alice@example.com/", nil)
		req.Header.Set("Authorization", basicHeader("alice@example.com", password))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	require.Equal(t, http.StatusNoContent, send("old-password"))
	require.Equal(t, http.StatusNoContent, send("old-password"))
	require.Equal(t, 1, verifier.calls, "the second request is served from the cache")

	setHash("$2a$10$new-hash-placeholder")
	verifier.allow["alice@example.com"] = "new-password"
	assert.Equal(t, http.StatusUnauthorized, send("old-password"), "the old password must not survive in the cache")
	assert.Equal(t, http.StatusNoContent, send("new-password"))
}

func testStateMailboxResolver(t *testing.T, store *state.Store) *StateMailboxResolver {
	t.Helper()
	resolver := NewStateMailboxResolver(store)
	resolver.passwdPath = filepath.Join(t.TempDir(), "passwd")
	require.NoError(t, os.WriteFile(resolver.passwdPath, nil, 0o600))
	return resolver
}

// Partial provisioning persists desired state before Dovecot has the new
// credential. A login accepted in that gap must not survive publication.
func TestStateMailboxResolverInvalidatesCacheAfterDelayedPublication(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "agent.state"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	require.NoError(t, store.SaveTenantIdentity(state.TenantIdentity{
		TenantID: "tenant-1", Username: "alice", HomeDir: "/home/alice", UID: 1001, GID: 1001,
	}))
	require.NoError(t, orchestrator.SaveDesiredState(store, &agentv1.DesiredState{
		Tenants: []*agentv1.Tenant{{Id: "tenant-1", Username: "alice", Status: "active",
			Emails: []*agentv1.EmailAccount{{Address: "alice@example.com", PasswordHash: "new-hash"}},
		}},
	}))
	resolver := testStateMailboxResolver(t, store)
	verifier := &stubVerifier{allow: map[string]string{"alice@example.com": "old-password"}}
	handler := AuthMiddleware(verifier, resolver, newTestCache(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	send := func(password string) int {
		req := httptest.NewRequest("GET", "/dav/", nil)
		req.Header.Set("Authorization", basicHeader("alice@example.com", password))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	require.Equal(t, http.StatusNoContent, send("old-password"))
	require.Equal(t, http.StatusNoContent, send("old-password"))
	require.Equal(t, 1, verifier.calls)
	// Publish a different inode with the same size and timestamp, as the
	// provisioner's atomic replacement can do on a coarse filesystem clock.
	old, err := os.Stat(resolver.passwdPath)
	require.NoError(t, err)
	replacement := resolver.passwdPath + ".new"
	require.NoError(t, os.WriteFile(replacement, nil, 0o600))
	require.NoError(t, os.Chtimes(replacement, old.ModTime(), old.ModTime()))
	require.NoError(t, os.Rename(replacement, resolver.passwdPath))
	verifier.allow["alice@example.com"] = "new-password"
	assert.Equal(t, http.StatusUnauthorized, send("old-password"))
	assert.Equal(t, http.StatusNoContent, send("new-password"))
	require.NoError(t, os.Remove(resolver.passwdPath))
	assert.Equal(t, http.StatusUnauthorized, send("new-password"), "missing applied credentials must fail closed")
}
