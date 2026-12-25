package listener

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthCapacityKeepsLocksUntilLast(t *testing.T) {
	l := NewAuthRateLimiter(1, time.Minute, time.Minute)
	now := time.Now()
	l.now = func() time.Time { return now }
	// Lock both the mailbox entries and their address. Only the last
	// few addresses have too few failures to be locked.
	const group = maxFailedMailboxesPerAddress + 1
	for i := range maxAuthAttempts / group {
		ip := fmt.Sprintf("2001:db8:%x::1", i)
		for j := range maxFailedMailboxesPerAddress {
			attemptLogin(l, ip, fmt.Sprintf("m%d@example.org", j), loginRejected)
		}
	}
	for i := 0; len(l.attempts) < maxAuthAttempts; i++ {
		attemptLogin(l, fmt.Sprintf("2001:db8:ffff:%x::1", i), "m@example.org", loginRejected)
	}
	require.Len(t, l.attempts, maxAuthAttempts)
	locked := func() int {
		count := 0
		for _, a := range l.attempts {
			if a.lockedUntil.After(now) {
				count++
			}
		}
		return count
	}
	before := locked()
	require.LessOrEqual(t, before, maxAuthAttempts-2)
	settle, ok := l.reserve(t.Context(), "192.0.2.1", "new@example.org")
	require.True(t, ok)
	assert.Equal(t, before, locked())
	settle(loginAccepted)
}

func TestAuthCapacityProtectsBothKeys(t *testing.T) {
	l, _ := newTestLimiter()
	const ip = "192.0.2.1"
	for i := range maxAuthAttempts {
		l.cachedLogin(ip, fmt.Sprintf("m%d@example.org", i))
	}
	first, second := l.key(ip, "m0@example.org"), l.key(ip, "m1@example.org")
	require.True(t, l.makeRoom(2, first, second))
	assert.NotNil(t, l.attempts[first])
	assert.NotNil(t, l.attempts[second])
	assert.Len(t, l.attempts, maxAuthAttempts-2)
}
