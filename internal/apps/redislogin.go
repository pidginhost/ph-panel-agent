package apps

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

// redisLoginRe matches the logins RedisACLManager creates.
var redisLoginRe = regexp.MustCompile(`^t_[0-9a-f]{8}$`)

// RedisTenantCommands returns the command part of a tenant login's ACL rule:
// everything except the dangerous, admin, scripting and ACL commands. INFO is
// granted again because the WordPress object cache plugin reads it. CONFIG GET
// must stay denied: it returns requirepass in plain text.
func RedisTenantCommands() []string {
	return []string{"+@all", "-@dangerous", "-@admin", "-@scripting", "-acl", "+info"}
}

// KeepRedisLoginsCurrent runs RefreshRedisLogins now and at every interval, so
// logins made by an older agent, or loaded again from an ACL file, get the
// current rule.
func KeepRedisLoginsCurrent(ctx context.Context, cfg RedisConfig, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := refreshRedisLogins(ctx, cfg); err != nil {
			slog.Warn("redis: tenant logins may still have an older access rule", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// RefreshRedisLogins applies the current command rule to every tenant login
// that exists in Redis. Passwords and key patterns are left alone.
func RefreshRedisLogins(cfg RedisConfig) error {
	return refreshRedisLogins(context.Background(), cfg)
}

func refreshRedisLogins(ctx context.Context, cfg RedisConfig) error {
	rc, err := dialRedisConn(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()

	stop := context.AfterFunc(ctx, func() { _ = rc.Close() })
	defer stop()

	// A stale SETUSER after DELUSER would recreate a deleted login.
	redisRules.Lock()
	defer redisRules.Unlock()
	users, err := rc.cmd("ACL", "USERS")
	if err != nil {
		return fmt.Errorf("redis ACL USERS: %w", err)
	}
	if users.Kind != '*' || users.IsNil {
		return errors.New("invalid redis ACL USERS reply")
	}
	for _, user := range users.Array {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !redisLoginRe.MatchString(user.Str) {
			continue
		}
		reply, err := rc.cmd(append([]string{"ACL", "SETUSER", user.Str}, RedisTenantCommands()...)...)
		if err != nil {
			return fmt.Errorf("redis ACL SETUSER %s: %w", user.Str, err)
		}
		if reply.Kind != '+' || reply.Str != "OK" {
			return errors.New("invalid redis ACL SETUSER reply")
		}
	}
	return nil
}

// The per-login lock covers state, ACL changes and scans. Refresh only
// needs to exclude deleting a login while it rewrites the command rules.
// No global lock is held during key cleanup or connection setup.
var (
	redisLogins state.TenantLocks
	redisRules  sync.RWMutex
)

// Only usernames go here. Older agents ignore this bucket.
const redisCleanupBucket = "redis_cleanup"

// RemoveRedisTenant retires local credentials and quota together. A server
// outage must not hold up deletion of the system account. Record pending
// work before contacting Redis so the agent can also recover after a crash.
func RemoveRedisTenant(ctx context.Context, store *state.Store, cfg RedisConfig, tenant string) error {
	tag := RedisTenantTag(tenant)
	unlock, err := redisLogins.Lock(ctx, tag)
	if err != nil {
		return err
	}
	defer unlock()

	err = store.Transact(func(tx *state.Tx) error {
		stored, err := tx.Get(redisACLBucket, tenant)
		if err != nil {
			return err
		}
		if err := tx.Delete(state.RedisQuotaBucket, tenant); err != nil {
			return err
		}
		if err := tx.Delete(redisACLBucket, tenant); err != nil {
			return err
		}
		if cfg.Enabled || len(stored) != 0 {
			return tx.Put(redisCleanupBucket, tenant, []byte{1})
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("retire redis login: %w", err)
	}
	if cfg.Enabled {
		cleanRemovedLogin(ctx, store, cfg, tenant)
	}
	return nil
}

// Caller holds the login lock. A retry must never delete a replacement
// login, including one created by an older agent during a rollback.
func cleanRemovedLogin(ctx context.Context, store *state.Store, cfg RedisConfig, tenant string) {
	stored, err := store.Get(redisACLBucket, tenant)
	if err == nil && len(stored) == 0 {
		err = clearRedisLogin(ctx, cfg, RedisTenantTag(tenant))
	}
	if err == nil {
		err = store.Delete(redisCleanupBucket, tenant)
	}
	if err != nil {
		slog.Warn("redis: removed account cleanup pending", "tenant", tenant, "error", err)
	}
}

// RetryRedisCleanup runs independently of ACL refresh so even a backlog
// of unreachable logins cannot delay applying new permissions.
func RetryRedisCleanup(ctx context.Context, store *state.Store, cfg RedisConfig, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		var tenants []string
		err := store.ForEach(redisCleanupBucket, func(key, _ []byte) error {
			tenants = append(tenants, string(key))
			return ctx.Err()
		})
		if err != nil && ctx.Err() == nil {
			slog.Warn("redis: list pending cleanup", "error", err)
		}
		for _, tenant := range tenants {
			unlock, err := redisLogins.Lock(ctx, RedisTenantTag(tenant))
			if err != nil {
				return
			}
			pending, err := store.Get(redisCleanupBucket, tenant)
			if err != nil {
				slog.Warn("redis: check pending cleanup", "tenant", tenant, "error", err)
			} else if len(pending) > 0 {
				cleanRemovedLogin(ctx, store, cfg, tenant)
			}
			unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func requireRedisQuota(store *state.Store, tenant string) error {
	quota, found, err := store.GetRedisQuota(tenant)
	if err != nil {
		return err
	}
	if !found || quota == 0 {
		return fmt.Errorf("tenant %s no longer has a Redis limit", tenant)
	}
	return nil
}

// ResetRedisTenant prepares the first login under RedisACLManager's lock.
// Old passwords, open sessions and keys must all be gone before reuse.
func ResetRedisTenant(ctx context.Context, store *state.Store, cfg RedisConfig, tenant string) error {
	if err := requireRedisQuota(store, tenant); err != nil {
		return err
	}
	if err := clearRedisLogin(ctx, cfg, RedisTenantTag(tenant)); err != nil {
		return err
	}
	if err := store.Delete(redisCleanupBucket, tenant); err != nil {
		return err
	}
	return requireRedisQuota(store, tenant)
}

func clearRedisLogin(ctx context.Context, cfg RedisConfig, tag string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, redisScanOpTimeout)
	defer cancel()
	rc, err := dialRedisConn(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = rc.Close() })
	defer stop()
	if err := ctx.Err(); err != nil {
		return err
	}

	disabled, err := deleteRedisLogin(rc, tag)
	if disabled {
		err = errors.Join(err, deleteRedisKeys(ctx, rc, tag))
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// Reset removes permissions even on installations without DELUSER. Only
// DELUSER disconnects existing clients before the login is granted again.
func deleteRedisLogin(rc *redisConn, tag string) (bool, error) {
	redisRules.RLock()
	defer redisRules.RUnlock()
	reply, err := rc.cmd("ACL", "SETUSER", "t_"+tag, "reset")
	if err != nil {
		return false, fmt.Errorf("redis disable login: %w", err)
	}
	if reply.Kind != '+' || reply.Str != "OK" {
		return false, errors.New("invalid redis ACL SETUSER reply")
	}
	reply, err = rc.cmd("ACL", "DELUSER", "t_"+tag)
	if err != nil {
		return true, fmt.Errorf("redis disconnect login: %w", err)
	}
	if reply.Kind != ':' || reply.Int != 1 {
		return true, errors.New("invalid redis ACL DELUSER reply")
	}
	return true, nil
}

// deleteKeysScript deletes the matching keys of one scan step and returns the
// next cursor. The names stay in the server: a tenant chooses them, and they
// can be too large for a reply.
const deleteKeysScript = `redis.call('SELECT', ARGV[1])
local step = redis.call('SCAN', ARGV[2], 'MATCH', ARGV[3], 'COUNT', 100)
for _, key in ipairs(step[2]) do redis.call('UNLINK', key) end
return step[1]`

// deleteRedisKeys deletes a tenant's keys in every database of the server,
// since a tenant login may SELECT any of them.
func deleteRedisKeys(ctx context.Context, rc *redisConn, tag string) error {
	for db, cursor := 0, "0"; ; {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("redis key cleanup: %w", err)
		}
		reply, err := rc.cmd("EVAL", deleteKeysScript, "0", strconv.Itoa(db), cursor, "ph_"+tag+"_*")
		if err != nil {
			if db > 0 && strings.Contains(err.Error(), "DB index is out of range") {
				return nil
			}
			return fmt.Errorf("redis delete keys in database %d: %w", db, err)
		}
		_, parseErr := strconv.ParseUint(reply.Str, 10, 64)
		if reply.Kind != '$' || parseErr != nil || (cursor != "0" && reply.Str == cursor) {
			return fmt.Errorf("invalid redis scan cursor in database %d", db)
		}
		if cursor = reply.Str; cursor == "0" {
			db++
		}
	}
}
