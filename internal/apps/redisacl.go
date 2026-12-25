package apps

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const (
	redisACLBucket      = "redis_acl"
	redisACLPasswordLen = 32
)

// RedisACLCreds are the per-tenant Redis ACL credentials.
type RedisACLCreds struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

// RedisACLOption is a functional option for NewRedisACLManager.
type RedisACLOption func(*RedisACLManager)

// WithACLGenPassword replaces the default crypto/rand alphanumeric password
// generator with fn. Intended for testing.
func WithACLGenPassword(fn func() (string, error)) RedisACLOption {
	return func(m *RedisACLManager) { m.genPass = fn }
}

// WithACLReset sets what runs before a tenant's first login is created. An
// error stops the login.
func WithACLReset(fn func(ctx context.Context, tenant string) error) RedisACLOption {
	return func(m *RedisACLManager) { m.reset = fn }
}

// RedisACLManager ensures a per-tenant Redis ACL user exists and returns its
// credentials, persisting them sealed (AES-256-GCM) in the state store so
// every install for the same tenant reuses the same credentials.
//
// Unlike SharedDBManager, Ensure re-calls ensureACL on every invocation —
// even when creds are already stored — to make the ACL idempotent and
// resilient to Redis restarts or config reloads that might drop ACL rules.
type RedisACLManager struct {
	store     *state.Store
	enc       *state.Encryptor
	ensureACL func(ctx context.Context, creds RedisACLCreds, keyPattern string) error
	genPass   func() (string, error)
	reset     func(ctx context.Context, tenant string) error
}

// NewRedisACLManager constructs a RedisACLManager. ensureACL is called on
// every Ensure invocation (idempotent re-assert); tests inject a fake.
func NewRedisACLManager(
	store *state.Store,
	enc *state.Encryptor,
	ensureACL func(context.Context, RedisACLCreds, string) error,
	opts ...RedisACLOption,
) *RedisACLManager {
	m := &RedisACLManager{
		store:     store,
		enc:       enc,
		ensureACL: ensureACL,
		genPass:   defaultACLGenPass,
	}
	for _, o := range opts {
		o(m)
	}
	return m
}

// Ensure returns the tenant's Redis ACL credentials. On first use it generates
// a 32-char alphanumeric password, calls ensureACL to create/update the ACL
// rule, and persists the credentials sealed under AES-256-GCM. On subsequent
// calls it loads the persisted credentials and calls ensureACL again (idempotent
// re-assert). The lock follows the Redis login across account reuse.
func (m *RedisACLManager) Ensure(ctx context.Context, tenant string) (RedisACLCreds, error) {
	if tenant == "" {
		return RedisACLCreds{}, fmt.Errorf("redisacl: tenant must not be empty")
	}

	tag := RedisTenantTag(tenant)
	unlock, err := redisLogins.Lock(ctx, tag)
	if err != nil {
		return RedisACLCreds{}, err
	}
	defer unlock()
	user := "t_" + tag
	keyPattern := "~ph_" + tag + "_*"

	raw, err := m.store.Get(redisACLBucket, tenant)
	if err != nil {
		return RedisACLCreds{}, fmt.Errorf("redisacl: load creds for %s: %w", tenant, err)
	}

	if len(raw) > 0 {
		// Creds already stored: decrypt and re-assert the ACL (idempotent).
		plain, err := m.enc.Open(raw)
		if err != nil {
			return RedisACLCreds{}, fmt.Errorf("redisacl: decrypt creds for %s: %w", tenant, err)
		}
		var creds RedisACLCreds
		if err := json.Unmarshal(plain, &creds); err != nil {
			return RedisACLCreds{}, fmt.Errorf("redisacl: decode creds for %s: %w", tenant, err)
		}
		if creds.User != user || creds.Password == "" {
			return RedisACLCreds{}, fmt.Errorf("redisacl: invalid stored credentials for %s", tenant)
		}
		if m.reset != nil {
			if err := requireRedisQuota(m.store, tenant); err != nil {
				return RedisACLCreds{}, err
			}
		}
		if err := m.ensureACL(ctx, creds, keyPattern); err != nil {
			return RedisACLCreds{}, fmt.Errorf("redisacl: re-assert ACL for %s: %w", tenant, err)
		}
		return creds, nil
	}

	// First use: clear leftovers, generate password, create ACL, then persist.
	if m.reset != nil {
		if err := m.reset(ctx, tenant); err != nil {
			return RedisACLCreds{}, fmt.Errorf("redisacl: prepare first login for %s: %w", tenant, err)
		}
	}
	pw, err := m.genPass()
	if err != nil {
		return RedisACLCreds{}, fmt.Errorf("redisacl: generate password for %s: %w", tenant, err)
	}
	creds := RedisACLCreds{
		User:     user,
		Password: pw,
	}

	if err := m.ensureACL(ctx, creds, keyPattern); err != nil {
		return RedisACLCreds{}, fmt.Errorf("redisacl: ensure ACL for %s: %w", tenant, err)
	}

	body, err := json.Marshal(creds) // #nosec G117 -- plaintext fed directly into Seal(); never written to disk or logged in cleartext
	if err != nil {
		return RedisACLCreds{}, fmt.Errorf("redisacl: marshal creds for %s: %w", tenant, err)
	}
	sealed, err := m.enc.Seal(body)
	if err != nil {
		return RedisACLCreds{}, fmt.Errorf("redisacl: seal creds for %s: %w", tenant, err)
	}
	if err := m.store.Set(redisACLBucket, tenant, sealed); err != nil {
		return RedisACLCreds{}, fmt.Errorf("redisacl: persist creds for %s: %w", tenant, err)
	}

	return creds, nil
}

// defaultACLGenPass generates a 32-character cryptographically random
// alphanumeric password using the same alphabet as defaultGenPass.
func defaultACLGenPass() (string, error) {
	n := big.NewInt(int64(len(alphanumChars)))
	b := make([]byte, redisACLPasswordLen)
	for i := range b {
		idx, err := rand.Int(rand.Reader, n)
		if err != nil {
			return "", fmt.Errorf("crypto/rand: %w", err)
		}
		b[i] = alphanumChars[idx.Int64()]
	}
	return string(b), nil
}
