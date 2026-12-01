package apps_test

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// redisACLFixture builds a real state.Store + Encryptor on a t.TempDir() bolt
// file so each test gets an isolated, fresh backing store. Mirrors sharedDBFixture.
func redisACLFixture(t *testing.T) (*state.Store, *state.Encryptor) {
	t.Helper()
	return sharedDBFixture(t) // identical harness — reuse it
}

// isAlnum reports whether all bytes in s are [A-Za-z0-9].
func isAlnum(s string) bool {
	return regexp.MustCompile(`^[A-Za-z0-9]+$`).MatchString(s)
}

// TestRedisACLEnsureCreatesAndPersists verifies that the first Ensure call:
//   - invokes ensureACL exactly once with the correct user, keyPattern, and a 32-char alnum password
//   - returns creds with User == "t_"+RedisTenantTag(tenant), 32-char alnum Password
//   - stores the value encrypted (raw bytes do NOT contain the cleartext password)
func TestRedisACLEnsureCreatesAndPersists(t *testing.T) {
	store, enc := redisACLFixture(t)

	genPassCalls := 0
	fakeGenPass := func() (string, error) {
		genPassCalls++
		return strings.Repeat("A", 32), nil
	}

	ensureACLCalls := 0
	var capturedCreds apps.RedisACLCreds
	var capturedKeyPattern string
	fakeEnsureACL := func(_ context.Context, creds apps.RedisACLCreds, keyPattern string) error {
		ensureACLCalls++
		capturedCreds = creds
		capturedKeyPattern = keyPattern
		return nil
	}

	tenant := "alice"
	tag := apps.RedisTenantTag(tenant)
	wantUser := "t_" + tag
	wantKeyPattern := "~ph_" + tag + "_*"

	mgr := apps.NewRedisACLManager(store, enc, fakeEnsureACL, apps.WithACLGenPassword(fakeGenPass))
	creds, err := mgr.Ensure(context.Background(), tenant)
	require.NoError(t, err)

	// genPass called exactly once
	assert.Equal(t, 1, genPassCalls)

	// ensureACL called exactly once
	assert.Equal(t, 1, ensureACLCalls)

	// Correct user and keyPattern passed to ensureACL
	assert.Equal(t, wantUser, capturedCreds.User)
	assert.Equal(t, wantKeyPattern, capturedKeyPattern)

	// Password is 32 alnum chars
	assert.Len(t, capturedCreds.Password, 32)
	assert.True(t, isAlnum(capturedCreds.Password), "password must be alphanumeric")

	// Returned creds are correct
	assert.Equal(t, wantUser, creds.User)
	assert.Len(t, creds.Password, 32)
	assert.True(t, isAlnum(creds.Password), "returned password must be alphanumeric")

	// The raw value stored in the bucket must NOT contain the cleartext password.
	raw, err := store.Get("redis_acl", tenant)
	require.NoError(t, err)
	require.NotEmpty(t, raw, "expected a stored blob")
	assert.False(t,
		strings.Contains(string(raw), creds.Password),
		"stored blob must not contain the cleartext password",
	)
}

// TestRedisACLEnsureIdempotentReassert verifies that a second Ensure call:
//   - does NOT call genPass again (password is reused from store)
//   - DOES call ensureACL again (idempotent re-assert)
//   - returns the exact same credentials as the first call
func TestRedisACLEnsureIdempotentReassert(t *testing.T) {
	store, enc := redisACLFixture(t)

	genPassCalls := 0
	fakeGenPass := func() (string, error) {
		genPassCalls++
		return strings.Repeat("B", 32), nil
	}

	ensureACLCalls := 0
	fakeEnsureACL := func(_ context.Context, _ apps.RedisACLCreds, _ string) error {
		ensureACLCalls++
		return nil
	}

	tenant := "bob"
	mgr := apps.NewRedisACLManager(store, enc, fakeEnsureACL, apps.WithACLGenPassword(fakeGenPass))

	first, err := mgr.Ensure(context.Background(), tenant)
	require.NoError(t, err)
	assert.Equal(t, 1, genPassCalls)
	assert.Equal(t, 1, ensureACLCalls)

	second, err := mgr.Ensure(context.Background(), tenant)
	require.NoError(t, err)

	// genPass must NOT be called again
	assert.Equal(t, 1, genPassCalls, "genPass must not be called on second Ensure")

	// ensureACL MUST be called again (idempotent re-assert)
	assert.Equal(t, 2, ensureACLCalls, "ensureACL must be called again on second Ensure")

	// Credentials must be identical
	assert.Equal(t, first, second)
}

// TestRedisACLEnsureFailureNotPersisted verifies that when ensureACL returns an
// error, Ensure returns the error and nothing is persisted in the store.
func TestRedisACLEnsureFailureNotPersisted(t *testing.T) {
	store, enc := redisACLFixture(t)

	fakeGenPass := func() (string, error) {
		return strings.Repeat("C", 32), nil
	}

	boom := errors.New("redis acl error")
	fakeEnsureACL := func(_ context.Context, _ apps.RedisACLCreds, _ string) error {
		return boom
	}

	tenant := "carol"
	mgr := apps.NewRedisACLManager(store, enc, fakeEnsureACL, apps.WithACLGenPassword(fakeGenPass))

	_, err := mgr.Ensure(context.Background(), tenant)
	require.Error(t, err)

	// Nothing must be persisted
	raw, err := store.Get("redis_acl", tenant)
	require.NoError(t, err)
	assert.Empty(t, raw, "nothing must be persisted when ensureACL fails")
}
