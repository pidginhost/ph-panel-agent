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
