package apps

import (
	"context"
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
		if err := RefreshRedisLogins(cfg); err != nil {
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
	redisACLMu.Lock()
	defer redisACLMu.Unlock()

	rc, err := dialRedisConn(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()

	users, err := rc.cmd("ACL", "USERS")
	if err != nil {
		return fmt.Errorf("redis ACL USERS: %w", err)
	}
	for _, user := range users.Array {
		if !redisLoginRe.MatchString(user.Str) {
			continue
		}
		if _, err := rc.cmd(append([]string{"ACL", "SETUSER", user.Str}, RedisTenantCommands()...)...); err != nil {
			return fmt.Errorf("redis ACL SETUSER %s: %w", user.Str, err)
		}
	}
	return nil
}

// redisACLMu guards the tenant logins and their stored credentials, so that an
// install, an account removal and a refresh never work on the same login at
// once.
var redisACLMu sync.Mutex

// RemoveRedisTenant deletes a removed account's Redis login, its keys, its
// stored credentials and its Redis limit. It is safe to repeat. Only a login
// that could not be disabled is an error, and only for a tenant with stored
// credentials: an outage must not block removing an account that never used
// Redis. ResetRedisTenant clears whatever stays behind before the username
// gets a login again.
func RemoveRedisTenant(ctx context.Context, store *state.Store, cfg RedisConfig, tenant string) error {
	redisACLMu.Lock()
	defer redisACLMu.Unlock()

	stored, err := store.Get(redisACLBucket, tenant)
	if err != nil {
		return fmt.Errorf("load redis credentials: %w", err)
	}
	if cfg.Enabled {
		tag := RedisTenantTag(tenant)
		err := deleteRedisLogin(cfg, tag)
		if err != nil && len(stored) > 0 {
			return err
		}
		if err == nil {
			err = deleteRedisKeys(ctx, cfg, tag)
		}
		if err != nil {
			slog.Warn("redis: cleanup of a removed tenant is not complete", "tenant", tenant, "error", err)
		}
	}
	// Without its limit the tenant gets no new login, see ResetRedisTenant.
	if err := store.DeleteRedisQuota(tenant); err != nil {
		return fmt.Errorf("delete redis limit: %w", err)
	}
	if err := store.Delete(redisACLBucket, tenant); err != nil {
		return fmt.Errorf("delete redis credentials: %w", err)
	}
	return nil
}

// ResetRedisTenant prepares a tenant's first login: it deletes the login and
// the keys an earlier account with the same username may have left. It refuses
// a tenant without a Redis limit, because an install can outlive its account.
// RedisACLManager calls it, see WithACLReset.
func ResetRedisTenant(ctx context.Context, store *state.Store, cfg RedisConfig, tenant string) error {
	_, found, err := store.GetRedisQuota(tenant)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("tenant %s no longer has a Redis limit", tenant)
	}
	tag := RedisTenantTag(tenant)
	if err := deleteRedisLogin(cfg, tag); err != nil {
		return err
	}
	return deleteRedisKeys(ctx, cfg, tag)
}

// deleteRedisLogin disables a login, which needs no more than the permission
// that created it, and then deletes it.
func deleteRedisLogin(cfg RedisConfig, tag string) error {
	rc, err := dialRedisConn(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()

	if _, err := rc.cmd("ACL", "SETUSER", "t_"+tag, "reset"); err != nil {
		return fmt.Errorf("redis disable login: %w", err)
	}
	if _, err := rc.cmd("ACL", "DELUSER", "t_"+tag); err != nil {
		slog.Warn("redis: login disabled but not deleted", "login", "t_"+tag, "error", err)
	}
	return nil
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
func deleteRedisKeys(ctx context.Context, cfg RedisConfig, tag string) error {
	rc, err := dialRedisConn(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()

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
		if cursor = reply.Str; cursor == "0" {
			db++
		}
	}
}
