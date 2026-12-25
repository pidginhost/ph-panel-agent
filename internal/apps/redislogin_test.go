package apps_test

import (
	"bufio"
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/apps"
)

// recordRedis serves one reply per command line and records every line.
func recordRedis(t *testing.T, reply func(line string) string) (apps.RedisConfig, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var lines []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				for {
					args, err := readRESPCommand(br)
					if err != nil {
						return
					}
					line := strings.Join(args, " ")
					mu.Lock()
					lines = append(lines, line)
					mu.Unlock()
					if _, err := c.Write([]byte(reply(line))); err != nil {
						return
					}
				}
			}()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: addr.Port}, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), lines...)
	}
}

const tenantRule = "+@all -@dangerous -@admin -@scripting -acl +info"

func TestTenantRedisLoginCannotReadServerConfig(t *testing.T) {
	assert.Equal(t, tenantRule, strings.Join(apps.RedisTenantCommands(), " "))
}

func TestRefreshRedisLoginsRewritesOnlyTenantLogins(t *testing.T) {
	cfg, lines := recordRedis(t, func(line string) string {
		if line == "ACL USERS" {
			return respKeysArray([]string{"default", "phpanel", "t_0a1b2c3d", "t_admin", "t_deadbeef"})
		}
		return "+OK\r\n"
	})

	require.NoError(t, apps.RefreshRedisLogins(cfg))

	// Passwords and key patterns stay as they are, so running apps keep working.
	assert.Equal(t, []string{
		"ACL USERS",
		"ACL SETUSER t_0a1b2c3d " + tenantRule,
		"ACL SETUSER t_deadbeef " + tenantRule,
	}, lines())
}

func TestRefreshRedisLoginsReportsRefusal(t *testing.T) {
	cfg, _ := recordRedis(t, func(string) string { return "-NOPERM no permission\r\n" })

	require.ErrorContains(t, apps.RefreshRedisLogins(cfg), "ACL USERS")
}

func TestRemoveRedisTenant(t *testing.T) {
	tag := apps.RedisTenantTag("alice")
	reply := func(line string) string {
		switch {
		case strings.HasPrefix(line, "SCAN 0 "):
			return scanReply("7", []string{"ph_" + tag + "_1_a", "ph_" + tag + "_1_b"})
		case strings.HasPrefix(line, "SCAN 7 "):
			return scanReply("0", nil)
		case strings.HasPrefix(line, "UNLINK"), strings.HasPrefix(line, "ACL DELUSER"):
			return ":1\r\n"
		}
		return "+OK\r\n"
	}
	removed := []string{
		"ACL SETUSER t_" + tag + " reset",
		"ACL DELUSER t_" + tag,
		"SCAN 0 MATCH ph_" + tag + "_* COUNT 500",
		"UNLINK ph_" + tag + "_1_a ph_" + tag + "_1_b",
		"SCAN 7 MATCH ph_" + tag + "_* COUNT 500",
	}
	down := func(string) string { return "-LOADING not ready\r\n" }

	t.Run("removes login, keys and credentials", func(t *testing.T) {
		store, _ := redisACLFixture(t)
		require.NoError(t, store.Set("redis_acl", "alice", []byte("sealed")))
		require.NoError(t, store.Set("redis_acl", "bob", []byte("sealed")))
		cfg, lines := recordRedis(t, reply)

		require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, cfg, "alice"))

		assert.Equal(t, removed, lines())
		alice, err := store.Get("redis_acl", "alice")
		require.NoError(t, err)
		assert.Empty(t, alice)
		bob, err := store.Get("redis_acl", "bob")
		require.NoError(t, err)
		assert.NotEmpty(t, bob)
	})
	t.Run("an admin without DELUSER still closes the login", func(t *testing.T) {
		store, _ := redisACLFixture(t)
		cfg, lines := recordRedis(t, func(line string) string {
			if strings.HasPrefix(line, "ACL DELUSER") {
				return "-NOPERM no permission\r\n"
			}
			return reply(line)
		})

		require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, cfg, "alice"))
		assert.Equal(t, removed, lines())
	})
	t.Run("keeps credentials for a retry when Redis fails", func(t *testing.T) {
		store, _ := redisACLFixture(t)
		require.NoError(t, store.Set("redis_acl", "alice", []byte("sealed")))
		cfg, _ := recordRedis(t, down)

		require.Error(t, apps.RemoveRedisTenant(context.Background(), store, cfg, "alice"))
		alice, err := store.Get("redis_acl", "alice")
		require.NoError(t, err)
		assert.NotEmpty(t, alice)
	})
	t.Run("a Redis failure does not block a tenant that never used it", func(t *testing.T) {
		store, _ := redisACLFixture(t)
		cfg, _ := recordRedis(t, down)

		require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, cfg, "alice"))
	})
	t.Run("disabled Redis is not contacted", func(t *testing.T) {
		store, _ := redisACLFixture(t)
		require.NoError(t, store.Set("redis_acl", "alice", []byte("sealed")))

		require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, apps.RedisConfig{}, "alice"))
		alice, err := store.Get("redis_acl", "alice")
		require.NoError(t, err)
		assert.Empty(t, alice)
	})
}

// TestRedisLoginLifecycleWithLiveRedis runs against a disposable server, see
// AGENTS.md. PHPANEL_TEST_REDIS_PASSWORD is its requirepass.
func TestRedisLoginLifecycleWithLiveRedis(t *testing.T) {
	port, err := strconv.Atoi(os.Getenv("PHPANEL_TEST_REDIS_PORT"))
	if err != nil {
		t.Skip("PHPANEL_TEST_REDIS_PORT is not set")
	}
	admin := apps.RedisConfig{Enabled: true, Host: "127.0.0.1", Port: port, Password: os.Getenv("PHPANEL_TEST_REDIS_PASSWORD")}
	do := func(cfg apps.RedisConfig, line ...string) string {
		reply, err := apps.RedisDo(cfg, line...)
		if err != nil {
			return err.Error()
		}
		return reply
	}
	login := func(tenant, rule string) apps.RedisConfig {
		tag := apps.RedisTenantTag(tenant)
		args := append([]string{"ACL", "SETUSER", "t_" + tag, "on", ">pw-" + tenant, "resetkeys", "~ph_" + tag + "_*", "resetchannels"}, strings.Fields(rule)...)
		require.Equal(t, "OK", do(admin, args...))
		return apps.RedisConfig{Host: admin.Host, Port: port, ACLAdminUser: "t_" + tag, Password: "pw-" + tenant}
	}
	aliceKey, bobKey := "ph_"+apps.RedisTenantTag("alice")+"_1_k", "ph_"+apps.RedisTenantTag("bob")+"_1_k"

	// Logins as an older agent made them.
	alice := login("alice", tenantRule+" +config|get")
	bob := login("bob", tenantRule+" +config|get")
	require.NoError(t, apps.RefreshRedisLogins(admin))

	assert.Contains(t, do(alice, "CONFIG", "GET", "requirepass"), "NOPERM")
	assert.Contains(t, do(alice, "CONFIG", "GET", "*"), "NOPERM")
	assert.Contains(t, do(alice, "INFO", "server"), "redis_version")
	assert.Equal(t, "OK", do(alice, "SET", aliceKey, "a"))
	assert.Equal(t, "a", do(alice, "GET", aliceKey))
	assert.Equal(t, "OK", do(bob, "SET", bobKey, "b"))
	assert.Contains(t, do(alice, "GET", bobKey), "NOPERM")

	store, _ := redisACLFixture(t)
	require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, admin, "alice"))
	assert.Contains(t, do(alice, "PING"), "WRONGPASS")
	assert.Empty(t, do(admin, "GET", aliceKey))
	assert.Equal(t, "b", do(bob, "GET", bobKey))
	require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, admin, "alice"), "repeat must succeed")
}
