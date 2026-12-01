package state

import (
	"fmt"
	"strconv"
)

// RedisQuotaBucket is the bbolt bucket where per-tenant Redis memory
// ceilings are stored. Keyed by Linux username — the same key the
// usage reporter derives from cgroup dir enumeration (tenant-<username>).
const RedisQuotaBucket = "redis_quota"

// PutRedisQuota stores the per-tenant Redis memory ceiling (bytes).
// A zero value is valid and means "no cap configured yet".
// An empty username is a caller error and is rejected.
func (s *Store) PutRedisQuota(username string, bytes uint64) error {
	if username == "" {
		return fmt.Errorf("redis quota: username must not be empty")
	}
	return s.Set(RedisQuotaBucket, username, []byte(strconv.FormatUint(bytes, 10)))
}

// GetRedisQuota returns the stored Redis memory ceiling for username.
// A missing key returns (0, false, nil) — not found is not an error.
// A present key that fails to parse returns an error.
func (s *Store) GetRedisQuota(username string) (uint64, bool, error) {
	if username == "" {
		return 0, false, fmt.Errorf("redis quota: username must not be empty")
	}
	raw, err := s.Get(RedisQuotaBucket, username)
	if err != nil {
		return 0, false, fmt.Errorf("read redis quota: %w", err)
	}
	if len(raw) == 0 {
		return 0, false, nil
	}
	v, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("parse redis quota for %q: %w", username, err)
	}
	return v, true, nil
}

// DeleteRedisQuota removes the Redis memory ceiling for username.
// Missing keys are not an error — the call is idempotent.
// An empty username is silently ignored (matches DeleteTenantIdentity behaviour).
func (s *Store) DeleteRedisQuota(username string) error {
	if username == "" {
		return nil
	}
	return s.Delete(RedisQuotaBucket, username)
}
