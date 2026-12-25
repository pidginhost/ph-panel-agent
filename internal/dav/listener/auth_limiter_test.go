package listener

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

func newTestLimiter() (*AuthRateLimiter, *time.Time) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := NewAuthRateLimiter(3, time.Minute, time.Minute)
	l.now = func() time.Time { return now }
	return l, &now
}

func allowed(l *AuthRateLimiter, ip, mailbox string) bool {
	settle, ok := l.reserve(context.Background(), ip, mailbox)
	if ok {
		settle(loginFailed)
	}
	return ok
}

// attemptLogin reports one finished check, unless the limiter refused it.
func attemptLogin(l *AuthRateLimiter, ip, mailbox string, result loginResult) {
	if settle, ok := l.reserve(context.Background(), ip, mailbox); ok {
		settle(result)
	}
}

func TestAuthRateLimiterLimitsMailboxesPerAddress(t *testing.T) {
	refuse := func(l *AuthRateLimiter, ip string, n int, result loginResult) {
		for i := range n {
			attemptLogin(l, ip, fmt.Sprintf("m%d@example.com", i), result)
		}
	}
	for _, tc := range []struct {
		name        string
		run         func(l *AuthRateLimiter, now *time.Time)
		ip, mailbox string
		want        bool
	}{
		{"below the limit", func(l *AuthRateLimiter, _ *time.Time) { refuse(l, "192.0.2.1", 19, loginRejected) }, "192.0.2.1", "new@example.com", true},
		{"at the limit", func(l *AuthRateLimiter, _ *time.Time) { refuse(l, "192.0.2.1", 20, loginRejected) }, "192.0.2.1", "new@example.com", false},
		{"other address", func(l *AuthRateLimiter, _ *time.Time) { refuse(l, "192.0.2.1", 20, loginRejected) }, "192.0.2.2", "new@example.com", true},
		{"same IPv6 network", func(l *AuthRateLimiter, _ *time.Time) { refuse(l, "2001:db8::1", 20, loginRejected) }, "2001:db8::2:1", "new@example.com", false},
		{"other IPv6 network", func(l *AuthRateLimiter, _ *time.Time) { refuse(l, "2001:db8::1", 20, loginRejected) }, "2001:db8:0:1::1", "new@example.com", true},
		{"mapped IPv4", func(l *AuthRateLimiter, _ *time.Time) { refuse(l, "::ffff:192.0.2.1", 20, loginRejected) }, "192.0.2.1", "new@example.com", false},
		{"one mailbox counts once", func(l *AuthRateLimiter, _ *time.Time) {
			for range 50 {
				attemptLogin(l, "192.0.2.1", "a@example.com", loginRejected)
			}
		}, "192.0.2.1", "new@example.com", true},
		{"auth service outage", func(l *AuthRateLimiter, _ *time.Time) { refuse(l, "192.0.2.1", 50, loginFailed) }, "192.0.2.1", "new@example.com", true},
		{"lock ends", func(l *AuthRateLimiter, now *time.Time) {
			refuse(l, "192.0.2.1", 20, loginRejected)
			*now = now.Add(2 * time.Minute)
		}, "192.0.2.1", "new@example.com", true},
		{"webmail address keeps its users", func(l *AuthRateLimiter, _ *time.Time) {
			attemptLogin(l, "192.0.2.1", "user@example.com", loginAccepted)
			refuse(l, "192.0.2.1", 20, loginRejected)
		}, "192.0.2.1", "user@example.com", true},
		{"changed passwords of webmail users", func(l *AuthRateLimiter, _ *time.Time) {
			for i := range 50 {
				attemptLogin(l, "192.0.2.1", fmt.Sprintf("m%d@example.com", i), loginAccepted)
			}
			refuse(l, "192.0.2.1", 50, loginRejected)
		}, "192.0.2.1", "new@example.com", true},
		{"known mailbox still has its own limit", func(l *AuthRateLimiter, _ *time.Time) {
			attemptLogin(l, "192.0.2.1", "user@example.com", loginAccepted)
			for range 3 {
				attemptLogin(l, "192.0.2.1", "user@example.com", loginRejected)
			}
		}, "192.0.2.1", "user@example.com", false},
		{"trust in a mailbox expires", func(l *AuthRateLimiter, now *time.Time) {
			attemptLogin(l, "192.0.2.1", "user@example.com", loginAccepted)
			*now = now.Add(31 * 24 * time.Hour)
			refuse(l, "192.0.2.1", 20, loginRejected)
		}, "192.0.2.1", "user@example.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, now := newTestLimiter()
			tc.run(l, now)
			assert.Equal(t, tc.want, allowed(l, tc.ip, tc.mailbox))
		})
	}
}

func TestAuthRateLimiterBoundsMemory(t *testing.T) {
	l, now := newTestLimiter()
	for i := range maxAuthAttempts + 1000 {
		attemptLogin(l, fmt.Sprintf("192.0.%d.%d", i>>8&255, i&255), fmt.Sprintf("m%d@example.com", i), loginRejected)
	}
	assert.LessOrEqual(t, len(l.attempts), maxAuthAttempts)
	*now = now.Add(3 * time.Minute)
	attemptLogin(l, "192.0.2.1", "a@example.com", loginRejected)
	assert.LessOrEqual(t, len(l.attempts), 2, "expired attempts must go")
}

// rejectingVerifier refuses a login the way the Dovecot verifier does.
type rejectingVerifier struct{ stubVerifier }

func (v *rejectingVerifier) Verify(ctx context.Context, user, pass string) error {
	if v.stubVerifier.Verify(ctx, user, pass) != nil {
		return ErrCredentialsRejected
	}
	return nil
}

// The whole path: one password tried on many mailboxes locks the address, a
// mailbox that logged in from it before keeps working, and an endless
// mailbox name is never stored.
func TestAuthMiddlewareLocksAddressTryingManyMailboxes(t *testing.T) {
	id := state.TenantIdentity{TenantID: "t1", Username: "user@example.com", HomeDir: t.TempDir(), UID: 1000, GID: 1000}
	limiter := NewAuthRateLimiter(5, time.Minute, time.Minute)
	verifier := &rejectingVerifier{stubVerifier{allow: map[string]string{id.Username: "pw"}}}
	h := AuthMiddlewareWithOptions(verifier, resolverFor(id), nil,
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }),
		AuthOptions{RateLimiter: limiter})
	login := func(mailbox, password string) int {
		r := httptest.NewRequest(http.MethodGet, "/dav/", nil)
		r.RemoteAddr = "192.0.2.1:4000"
		r.Header.Set("Authorization", basicHeader(mailbox, password))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	require.Equal(t, http.StatusOK, login(id.Username, "pw"))
	for i := range maxFailedMailboxesPerAddress {
		require.Equal(t, http.StatusUnauthorized, login(fmt.Sprintf("m%d@example.com", i), "guess"))
	}
	calls := verifier.calls
	assert.Equal(t, http.StatusUnauthorized, login("next@example.com", "guess"))
	assert.Equal(t, calls, verifier.calls, "a locked address must not reach the verifier")
	assert.Equal(t, http.StatusOK, login(id.Username, "pw"))

	stored := len(limiter.attempts)
	assert.Equal(t, http.StatusUnauthorized, login(strings.Repeat("a", 4000)+"@example.com", "guess"))
	assert.Len(t, limiter.attempts, stored)
}
