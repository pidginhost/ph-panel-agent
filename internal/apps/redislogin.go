package apps

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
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

// RemoveRedisTenant deletes a removed account's Redis login, its keys and its
// stored credentials, so a later account with the same username starts clean.
// It is safe to repeat. A Redis failure is returned only for a tenant that has
// credentials: an outage must not block removing an account that never used
// Redis.
func RemoveRedisTenant(ctx context.Context, store *state.Store, cfg RedisConfig, tenant string) error {
	stored, err := store.Get(redisACLBucket, tenant)
	if err != nil {
		return fmt.Errorf("load redis credentials: %w", err)
	}
	if cfg.Enabled {
		if err := removeRedisLoginAndKeys(ctx, cfg, RedisTenantTag(tenant)); err != nil {
			if len(stored) > 0 {
				return err
			}
			slog.Warn("redis: cleanup skipped for a tenant without credentials", "tenant", tenant, "error", err)
		}
	}
	if err := store.Delete(redisACLBucket, tenant); err != nil {
		return fmt.Errorf("delete redis credentials: %w", err)
	}
	return nil
}

func removeRedisLoginAndKeys(ctx context.Context, cfg RedisConfig, tag string) error {
	rc, err := dialRedisConn(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()

	// The login goes first so that nothing can add keys behind the scan. The
	// reset needs no more than the permission that created the login.
	if _, err := rc.cmd("ACL", "SETUSER", "t_"+tag, "reset"); err != nil {
		return fmt.Errorf("redis disable login: %w", err)
	}
	if _, err := rc.cmd("ACL", "DELUSER", "t_"+tag); err != nil {
		slog.Warn("redis: login disabled but not deleted", "login", "t_"+tag, "error", err)
	}

	// shortcut: only database 0, the one installs use; scan the others if an
	// install can ever select one.
	cursor := "0"
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("redis key cleanup: %w", err)
		}
		reply, err := rc.cmd("SCAN", cursor, "MATCH", "ph_"+tag+"_*", "COUNT", "500")
		if err != nil {
			return fmt.Errorf("redis SCAN: %w", err)
		}
		next, keys, err := parseScanReply(reply)
		if err != nil {
			return fmt.Errorf("redis SCAN reply: %w", err)
		}
		if len(keys) > 0 {
			if _, err := rc.cmd(append([]string{"UNLINK"}, keys...)...); err != nil {
				return fmt.Errorf("redis UNLINK: %w", err)
			}
		}
		if next == "0" {
			return nil
		}
		cursor = next
	}
}
