package listener

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// dovecotVerifier answers as Dovecot does: a right password at once, a wrong
// one after a delay, and nothing useful once the caller gave up.
type dovecotVerifier struct {
	delay, okDelay time.Duration
	outage, panics atomic.Bool
	calls, open    atomic.Int64
	mostOpen       atomic.Int64
}

func (v *dovecotVerifier) Verify(ctx context.Context, _, password string) error {
	v.calls.Add(1)
	for open := v.open.Add(1); ; {
		most := v.mostOpen.Load()
		if open <= most || v.mostOpen.CompareAndSwap(most, open) {
			break
		}
	}
	defer v.open.Add(-1)
	if v.panics.Load() {
		panic("verifier")
	}
	delay, verdict := v.delay, ErrCredentialsRejected
	if password == "pw" {
		delay, verdict = v.okDelay, nil
	}
	if v.outage.Load() {
		verdict = errors.New("dovecot is down")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(delay):
		return verdict
	}
}

type anyMailbox struct{}

func (anyMailbox) ResolveMailboxIdentity(_ context.Context, mailbox string) (state.TenantIdentity, string, error) {
	return state.TenantIdentity{TenantID: "t1", Username: mailbox, HomeDir: "/nonexistent", UID: 1000, GID: 1000}, "", nil
}

func reserveTestLogin(t *testing.T, v *dovecotVerifier) func(ctx context.Context, mailbox, password string) int {
	h := AuthMiddleware(v, anyMailbox{}, newTestCache(t), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	return func(ctx context.Context, mailbox, password string) int {
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/dav/", nil)
		r.RemoteAddr = "192.0.2.1:4000"
		r.Header.Set("Authorization", basicHeader(mailbox, password))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
}

// burst runs n logins at once and returns how many succeeded.
func burst(n int, login func(i int) int) int {
	var ok atomic.Int64
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if login(i) == http.StatusOK {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	return int(ok.Load())
}

func TestAuthCountsGuessesOfClientsThatHangUp(t *testing.T) {
	v := &dovecotVerifier{delay: 30 * time.Millisecond}
	login := reserveTestLogin(t, v)
	for i := range maxFailedMailboxesPerAddress + 5 {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
		login(ctx, fmt.Sprintf("m%d@example.com", i), "guess")
		cancel()
	}
	assert.EqualValues(t, maxFailedMailboxesPerAddress, v.calls.Load())
	assert.Equal(t, http.StatusUnauthorized, login(t.Context(), "new@example.com", "pw"))
}

func TestAuthBoundsParallelGuesses(t *testing.T) {
	for name, tc := range map[string]struct {
		mailbox func(i int) string
		limit   int64
	}{
		"one mailbox":    {func(int) string { return "a@example.com" }, 5},
		"many mailboxes": {func(i int) string { return fmt.Sprintf("m%d@example.com", i) }, maxFailedMailboxesPerAddress},
	} {
		t.Run(name, func(t *testing.T) {
			v := &dovecotVerifier{delay: 50 * time.Millisecond}
			login := reserveTestLogin(t, v)
			assert.Zero(t, burst(100, func(i int) int { return login(t.Context(), tc.mailbox(i), fmt.Sprintf("guess%d", i)) }))
			assert.Equal(t, tc.limit, v.calls.Load())
		})
	}
}

// A calendar client opens several connections at once, and after a restart
// the webmail server logs in many users at once from one address.
func TestAuthAcceptsParallelLogins(t *testing.T) {
	for name, mailbox := range map[string]func(i int) string{
		"one mailbox":    func(int) string { return "a@example.com" },
		"many mailboxes": func(i int) string { return fmt.Sprintf("m%d@example.com", i) },
	} {
		t.Run(name, func(t *testing.T) {
			v := &dovecotVerifier{okDelay: 10 * time.Millisecond}
			login := reserveTestLogin(t, v)
			assert.Equal(t, 100, burst(100, func(i int) int { return login(t.Context(), mailbox(i), "pw") }))
			assert.LessOrEqual(t, v.mostOpen.Load(), int64(maxFailedMailboxesPerAddress))
		})
	}
}

func TestAuthOutageDoesNotChargeAddress(t *testing.T) {
	v := &dovecotVerifier{delay: time.Millisecond}
	login := reserveTestLogin(t, v)
	v.outage.Store(true)
	mailbox := func(i int) string { return fmt.Sprintf("m%d@example.com", i) }
	burst(50, func(i int) int { return login(t.Context(), mailbox(i), "guess") })
	v.outage.Store(false)
	require.Equal(t, http.StatusOK, login(t.Context(), "new@example.com", "pw"))

	// The failed check of the outage must not hide a later rejection.
	burst(50, func(i int) int { return login(t.Context(), mailbox(i), "guess") })
	assert.EqualValues(t, 50+1+maxFailedMailboxesPerAddress, v.calls.Load())
	assert.Equal(t, http.StatusUnauthorized, login(t.Context(), "other@example.com", "pw"))
	assert.Equal(t, http.StatusOK, login(t.Context(), "new@example.com", "pw"))
}

func TestAuthReleasesAttemptOnPanic(t *testing.T) {
	v := &dovecotVerifier{}
	login := reserveTestLogin(t, v)
	v.panics.Store(true)
	for i := range maxFailedMailboxesPerAddress + 5 {
		assert.Panics(t, func() { login(t.Context(), fmt.Sprintf("m%d@example.com", i), "pw") })
	}
	v.panics.Store(false)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	assert.Equal(t, http.StatusOK, login(ctx, "m0@example.com", "pw"))
	assert.Equal(t, http.StatusOK, login(ctx, "new@example.com", "pw"))
}

// A login that waits for others to finish must end with its client.
func TestAuthWaitEndsWithRequest(t *testing.T) {
	v := &dovecotVerifier{delay: 2 * time.Second}
	login := reserveTestLogin(t, v)
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Go(func() { login(t.Context(), "a@example.com", fmt.Sprintf("guess%d", i)) })
	}
	require.Eventually(t, func() bool { return v.open.Load() == 5 }, time.Second, time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	assert.Equal(t, http.StatusUnauthorized, login(ctx, "a@example.com", "pw"))
	assert.Less(t, time.Since(start), time.Second)
	wg.Wait()
	assert.EqualValues(t, 5, v.calls.Load())
}

func TestAddressWindowCountsDistinctRejections(t *testing.T) {
	const ip = "192.0.2.1"
	l, now := newTestLimiter()
	attemptLogin(l, ip, "first@example.org", loginRejected)
	*now = now.Add(30 * time.Second)
	for i := range maxFailedMailboxesPerAddress - 2 {
		attemptLogin(l, ip, fmt.Sprintf("m%d@example.org", i), loginRejected)
	}
	*now = now.Add(31 * time.Second)
	for i := range maxFailedMailboxesPerAddress {
		attemptLogin(l, ip, fmt.Sprintf("m%d@example.org", i), loginRejected)
	}
	assert.False(t, allowed(l, ip, "other@example.org"))
}

func TestAuthSlowVerdictsStartFailureWindow(t *testing.T) {
	l, now := newTestLimiter()
	const ip, user = "192.0.2.1", "m@example.org"
	settle, ok := l.reserve(t.Context(), ip, user)
	require.True(t, ok)
	*now = now.Add(25 * time.Second)
	settle(loginRejected)
	*now = now.Add(36 * time.Second)
	for range 2 {
		attemptLogin(l, ip, user, loginRejected)
	}
	assert.False(t, allowed(l, ip, user))
}

func TestAuthLateRejectionAfterSuccess(t *testing.T) {
	l, _ := newTestLimiter()
	const ip, user = "192.0.2.1", "m@example.org"
	settle, ok := l.reserve(t.Context(), ip, user)
	require.True(t, ok)
	attemptLogin(l, ip, user, loginAccepted)
	settle(loginRejected)
	for i := range maxFailedMailboxesPerAddress - 1 {
		attemptLogin(l, ip, fmt.Sprintf("m%d@example.org", i), loginRejected)
	}
	assert.True(t, allowed(l, ip, "other@example.org"))
}

func TestAuthCapacityPreservesRunningChecks(t *testing.T) {
	l, _ := newTestLimiter()
	const ip, user = "192.0.2.1", "m@example.org"
	both, ok := l.reserve(t.Context(), ip, user)
	require.True(t, ok)
	attemptLogin(l, ip, user, loginAccepted)
	// Fill the table with real reservations so all eviction queues and
	// running counters reflect the same checks.
	var pending []func(loginResult)
	for i := range (maxAuthAttempts - 2) / 2 {
		settle, ok := l.reserve(t.Context(), fmt.Sprintf("2001:db8:%x::1", i), user)
		require.True(t, ok)
		pending = append(pending, settle)
	}
	require.Len(t, l.attempts, maxAuthAttempts)
	assert.True(t, allowed(l, ip, user), "a known mailbox needs no room")
	assert.False(t, allowed(l, "192.0.2.2", "other@example.org"), "all entries are running")
	require.Len(t, l.attempts, maxAuthAttempts)
	both(loginAccepted)
	// With the pair running, only its address is available. Refusing
	// a two-key request must leave that address in the table.
	pair, ok := l.reserve(t.Context(), ip, user)
	require.True(t, ok)
	assert.False(t, allowed(l, "192.0.2.2", "other@example.org"))
	assert.Len(t, l.attempts, maxAuthAttempts)
	address, ok := l.reserve(t.Context(), ip, "other@example.org")
	assert.False(t, ok, "the only finished entry is the address we need")
	assert.Nil(t, address)
	pair(loginAccepted)
	for _, settle := range pending {
		settle(loginAccepted)
	}
}

func TestAuthCapacityReusesIdleHistory(t *testing.T) {
	l, _ := newTestLimiter()
	const ip = "192.0.2.1"
	for i := range maxAuthAttempts {
		l.cachedLogin(ip, fmt.Sprintf("m%d@example.org", i))
	}
	l.cachedLogin(ip, "m0@example.org")
	settle, ok := l.reserve(t.Context(), ip, "m1@example.org")
	require.True(t, ok)
	require.True(t, allowed(l, "192.0.2.2", "new@example.org"))
	assert.Contains(t, l.attempts, l.key(ip, "m0@example.org"))
	assert.Contains(t, l.attempts, l.key(ip, "m1@example.org"))
	assert.NotContains(t, l.attempts, l.key(ip, "m2@example.org"))
	settle(loginRejected)
	assert.LessOrEqual(t, len(l.attempts), maxAuthAttempts)
}

func TestAuthCachedLoginRecognizesWebmailAddress(t *testing.T) {
	l, _ := newTestLimiter()
	cache := newTestCache(t)
	const user = "user@example.org"
	id, version, err := (anyMailbox{}).ResolveMailboxIdentity(t.Context(), user)
	require.NoError(t, err)
	cache.Store(user, "pw", version, id)
	h := AuthMiddlewareWithOptions(&dovecotVerifier{}, anyMailbox{}, cache, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), AuthOptions{RateLimiter: l})
	login := func() int {
		r := httptest.NewRequest(http.MethodGet, "/dav/", nil)
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("Authorization", basicHeader(user, "pw"))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	require.Equal(t, http.StatusOK, login())
	cache.Forget(user)
	for i := range maxFailedMailboxesPerAddress {
		attemptLogin(l, "192.0.2.1", fmt.Sprintf("m%d@example.org", i), loginRejected)
	}
	assert.Equal(t, http.StatusOK, login())
}

type loginChange func()

func (change loginChange) Verify(context.Context, string, string) error {
	change()
	return nil
}

func TestAuthRechecksIdentityAfterSlowLogin(t *testing.T) {
	id := testListenerIdentity("user@example.org")
	for _, change := range []string{"removed", "reassigned", "disconnected"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			resolver := resolverFor(id)
			cache := newTestCache(t)
			limiter, _ := newTestLimiter()
			verify := loginChange(func() {
				switch change {
				case "removed":
					delete(resolver.identities, id.Username)
				case "reassigned":
					newID := id
					newID.TenantID = "another"
					resolver.identities[id.Username] = newID
				case "disconnected":
					cancel()
				}
			})
			h := AuthMiddlewareWithOptions(verify, resolver, cache, http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
				t.Error("stale login reached backend")
			}), AuthOptions{RateLimiter: limiter})
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/dav/", nil)
			r.Header.Set("Authorization", basicHeader(id.Username, "pw"))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			_, cached := cache.Lookup(id.Username, "pw", "")
			assert.False(t, cached)
			for _, attempt := range limiter.attempts {
				assert.Zero(t, attempt.running)
				assert.True(t, attempt.succeededAt.IsZero(), "a refused login must not establish trusted history")
			}
		})
	}
}

// Failed logins from many addresses can fill the table. That must not keep
// everyone else on the server from signing in.
func TestAuthFullOfFailuresStillAdmitsLogins(t *testing.T) {
	l, _ := newTestLimiter()
	for i := 0; len(l.attempts) < maxAuthAttempts; i++ {
		attemptLogin(l, fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff), "m@example.org", loginRejected)
	}
	const ip, user = "192.0.2.1", "user@example.org"
	require.True(t, allowed(l, ip, user))
	for range 3 {
		attemptLogin(l, ip, user, loginRejected)
	}
	assert.False(t, allowed(l, ip, user), "a new address is still limited")
	assert.LessOrEqual(t, len(l.attempts), maxAuthAttempts)
}

// A flood that fills the table must not free a locked mailbox for more
// guesses while entries that matter less can go.
func TestAuthFloodKeepsActiveLocks(t *testing.T) {
	l, _ := newTestLimiter()
	const ip, user = "192.0.2.1", "user@example.org"
	for range 3 {
		attemptLogin(l, ip, user, loginRejected)
	}
	require.False(t, allowed(l, ip, user))
	for i := range (maxAuthAttempts - len(l.attempts)) / 2 {
		attemptLogin(l, fmt.Sprintf("2001:db8:ffff:%x::1", i), "m@example.org", loginRejected)
	}
	require.Len(t, l.attempts, maxAuthAttempts)
	for i := range 2 * maxAuthAttempts {
		attemptLogin(l, fmt.Sprintf("2001:db8:%x:%x::1", i>>16, i&0xffff), "m@example.org", loginRejected)
	}
	assert.False(t, allowed(l, ip, user))
	assert.LessOrEqual(t, len(l.attempts), maxAuthAttempts)
}
