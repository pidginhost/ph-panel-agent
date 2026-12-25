package apps_test

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/state"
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

func TestRefreshRedisLoginsRejectsUnexpectedReply(t *testing.T) {
	cfg, _ := recordRedis(t, func(line string) string {
		if line == "ACL USERS" {
			return respKeysArray([]string{"t_deadbeef"})
		}
		return ":0\r\n"
	})
	require.Error(t, apps.RefreshRedisLogins(cfg))
}

func TestRefreshRedisLoginsReportsRefusal(t *testing.T) {
	cfg, _ := recordRedis(t, func(string) string { return "-NOPERM no permission\r\n" })

	require.ErrorContains(t, apps.RefreshRedisLogins(cfg), "ACL USERS")
}

// redisStub answers the cleanup commands of a server with two databases, the
// first of which takes two key scans. failing holds prefixes it refuses.
func redisStub(failing ...string) func(string) string {
	return func(line string) string {
		for _, prefix := range failing {
			if strings.HasPrefix(line, prefix) {
				return "-ERR refused\r\n"
			}
		}
		if strings.HasPrefix(line, "ACL DELUSER ") {
			return ":1\r\n"
		}
		fields := strings.Fields(line)
		if fields[0] != "EVAL" {
			return "+OK\r\n"
		}
		switch db, cursor := fields[len(fields)-3], fields[len(fields)-2]; {
		case db == "0" && cursor == "0":
			return "$1\r\n7\r\n"
		case db == "2":
			return "-ERR DB index is out of range script: 1f, on @user_script:1.\r\n"
		}
		return "$1\r\n0\r\n"
	}
}

// cleanupSteps shortens the recorded cleanup commands of tenant.
func cleanupSteps(t *testing.T, tenant string, lines []string) []string {
	t.Helper()
	tag := apps.RedisTenantTag(tenant)
	steps := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(line, "EVAL ") {
			fields := strings.Fields(line)
			require.Equal(t, "ph_"+tag+"_*", fields[len(fields)-1])
			line = "keys " + fields[len(fields)-3] + " " + fields[len(fields)-2]
		}
		steps = append(steps, strings.ReplaceAll(line, "t_"+tag, "login"))
	}
	return steps
}

var fullCleanup = []string{"ACL SETUSER login reset", "ACL DELUSER login", "keys 0 0", "keys 0 7", "keys 1 0", "keys 2 0"}

func TestRemoveRedisTenant(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stored   bool
		disabled bool
		failing  []string
		steps    []string
		pending  bool
	}{
		{name: "removes login, keys and credentials", stored: true, steps: fullCleanup},
		{name: "an admin without DELUSER still closes the login", stored: true, failing: []string{"ACL DELUSER"}, steps: fullCleanup, pending: true},
		{name: "leftover keys do not block removal", stored: true, failing: []string{"EVAL"}, steps: fullCleanup[:3], pending: true},
		{name: "an open login is tried again", stored: true, failing: []string{"ACL"}, steps: fullCleanup[:1], pending: true},
		{name: "a tenant that never used Redis is not blocked", failing: []string{"ACL"}, steps: fullCleanup[:1], pending: true},
		{name: "disabled Redis is not contacted", stored: true, disabled: true, steps: []string{}, pending: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := redisACLFixture(t)
			if tc.stored {
				require.NoError(t, store.Set("redis_acl", "alice", []byte("sealed")))
			}
			require.NoError(t, store.Set("redis_acl", "bob", []byte("sealed")))
			require.NoError(t, store.PutRedisQuota("alice", 1))
			cfg, lines := recordRedis(t, redisStub(tc.failing...))
			cfg.Enabled = !tc.disabled

			err := apps.RemoveRedisTenant(context.Background(), store, cfg, "alice")

			require.NoError(t, err)
			assert.Equal(t, tc.steps, cleanupSteps(t, "alice", lines()))
			alice, err := store.Get("redis_acl", "alice")
			require.NoError(t, err)
			assert.Empty(t, alice)
			_, quota, err := store.GetRedisQuota("alice")
			require.NoError(t, err)
			assert.False(t, quota)
			marker, err := store.Get("redis_cleanup", "alice")
			require.NoError(t, err)
			assert.Equal(t, tc.pending, len(marker) > 0)
			bob, err := store.Get("redis_acl", "bob")
			require.NoError(t, err)
			assert.NotEmpty(t, bob)
		})
	}
}

// Whatever an earlier account with the same username left in Redis is gone
// before the first login for the new one exists.
func TestFirstRedisLoginStartsClean(t *testing.T) {
	newManager := func(t *testing.T, failing ...string) (*apps.RedisACLManager, *state.Store, func() []string) {
		store, enc := redisACLFixture(t)
		cfg, lines := recordRedis(t, redisStub(failing...))
		return apps.NewRedisACLManager(store, enc, func(_ context.Context, creds apps.RedisACLCreds, _ string) error {
			_, err := apps.RedisDo(cfg, "CREATE", creds.User)
			return err
		}, apps.WithACLReset(func(ctx context.Context, tenant string) error {
			return apps.ResetRedisTenant(ctx, store, cfg, tenant)
		})), store, lines
	}
	created := append(append([]string{}, fullCleanup...), "CREATE login")

	t.Run("only the first login clears", func(t *testing.T) {
		m, store, lines := newManager(t)
		require.NoError(t, store.PutRedisQuota("alice", 1))
		_, err := m.Ensure(context.Background(), "alice")
		require.NoError(t, err)
		assert.Equal(t, created, cleanupSteps(t, "alice", lines()))

		_, err = m.Ensure(context.Background(), "alice")
		require.NoError(t, err)
		assert.Equal(t, append(created, "CREATE login"), cleanupSteps(t, "alice", lines()))
	})
	for _, failing := range []string{"ACL SETUSER", "EVAL"} {
		t.Run("no login when "+failing+" fails", func(t *testing.T) {
			m, store, lines := newManager(t, failing)
			require.NoError(t, store.PutRedisQuota("alice", 1))
			_, err := m.Ensure(context.Background(), "alice")
			require.Error(t, err)
			assert.NotContains(t, cleanupSteps(t, "alice", lines()), "CREATE login")
		})
	}
	t.Run("an install that outlives the account gets no login", func(t *testing.T) {
		m, store, lines := newManager(t)
		require.NoError(t, store.PutRedisQuota("alice", 1))
		require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, apps.RedisConfig{}, "alice"))

		_, err := m.Ensure(context.Background(), "alice")
		require.ErrorContains(t, err, "no longer has a Redis limit")
		assert.Empty(t, lines())
	})
}

// A removal waits for an install that is creating the login, then finds and
// deletes what it stored.
func TestRemoveRedisTenantWaitsForInstall(t *testing.T) {
	store, enc := redisACLFixture(t)
	creating, finish := make(chan struct{}), make(chan struct{})
	m := apps.NewRedisACLManager(store, enc, func(context.Context, apps.RedisACLCreds, string) error {
		close(creating)
		<-finish
		return nil
	})
	ensured, removed := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := m.Ensure(context.Background(), "alice")
		ensured <- err
	}()
	<-creating
	go func() {
		removed <- apps.RemoveRedisTenant(context.Background(), store, apps.RedisConfig{}, "alice")
	}()
	select {
	case err := <-removed:
		t.Errorf("removal ran during the install: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(finish)
	require.NoError(t, <-ensured)
	if !t.Failed() {
		require.NoError(t, <-removed)
	}
	raw, err := store.Get("redis_acl", "alice")
	require.NoError(t, err)
	assert.Empty(t, raw)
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
	// Databases other than 0 and a name far larger than a reply may be.
	fill := func(cfg apps.RedisConfig, key string) {
		conn, err := net.Dial("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(port)))
		require.NoError(t, err)
		defer func() { _ = conn.Close() }()
		require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))
		huge := key + strings.Repeat("x", 80<<20)
		_, err = fmt.Fprintf(conn, "AUTH %s %s\r\nSELECT 9\r\nSET %s 1\r\n*3\r\n$3\r\nSET\r\n$%d\r\n%s\r\n$1\r\n1\r\n",
			cfg.ACLAdminUser, cfg.Password, key, len(huge), huge)
		require.NoError(t, err)
		replies := bufio.NewReader(conn)
		for range 4 {
			line, err := replies.ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, "+OK\r\n", line)
		}
	}
	keyspace := func() string { return do(admin, "INFO", "keyspace") }
	fill(alice, aliceKey)
	require.Contains(t, keyspace(), "db9:keys=2")

	require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, admin, "alice"))
	assert.Contains(t, do(alice, "PING"), "WRONGPASS")
	assert.Empty(t, do(admin, "GET", aliceKey))
	assert.NotContains(t, keyspace(), "db9")
	assert.Equal(t, "b", do(bob, "GET", bobKey))

	// Left over from an earlier account when a new one takes the username.
	old := login("alice", tenantRule)
	fill(old, aliceKey)
	require.ErrorContains(t, apps.ResetRedisTenant(context.Background(), store, admin, "alice"), "no longer has a Redis limit")
	require.NoError(t, store.PutRedisQuota("alice", 1))
	require.NoError(t, apps.ResetRedisTenant(context.Background(), store, admin, "alice"))
	assert.Contains(t, do(old, "PING"), "WRONGPASS")
	assert.NotContains(t, keyspace(), "db9")
	assert.Equal(t, "b", do(bob, "GET", bobKey))
	require.NoError(t, apps.RemoveRedisTenant(context.Background(), store, admin, "alice"), "repeat must succeed")
}

func TestRedisScanDoesNotHoldOtherLogins(t *testing.T) {
	store, enc := redisACLFixture(t)
	started, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	stub := redisStub()
	cfg, _ := recordRedis(t, func(line string) string {
		if line == "ACL USERS" {
			return respKeysArray([]string{"t_" + apps.RedisTenantTag("alice"), "t_" + apps.RedisTenantTag("bob")})
		}
		if strings.HasPrefix(line, "EVAL ") && strings.Contains(line, apps.RedisTenantTag("alice")) {
			once.Do(func() { close(started); <-resume })
		}
		return stub(line)
	})
	removed := make(chan error, 1)
	go func() { removed <- apps.RemoveRedisTenant(t.Context(), store, cfg, "alice") }()
	defer func() {
		close(resume)
		assert.NoError(t, <-removed)
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("cleanup did not reach SCAN")
	}
	manager := apps.NewRedisACLManager(store, enc, func(context.Context, apps.RedisACLCreds, string) error { return nil })
	done := make(chan error, 3)
	go func() { _, err := manager.Ensure(t.Context(), "bob"); done <- err }()
	go func() { done <- apps.RefreshRedisLogins(cfg) }()
	go func() { done <- apps.RemoveRedisTenant(t.Context(), store, cfg, "carol") }()
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	for range 3 {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-timer.C:
			t.Fatal("a tenant scan blocked other Redis work")
		}
	}
}

func TestRedisResetRejectsIncompleteCleanup(t *testing.T) {
	for _, tc := range []struct {
		name, fail, answer string
		quota              uint64
	}{
		{name: "zero quota"},
		{name: "cannot end old connections", quota: 1, fail: "ACL DELUSER"},
		{name: "invalid cursor", quota: 1, answer: "+OK\r\n"},
		{name: "repeated cursor", quota: 1, answer: "$1\r\n7\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, _ := redisACLFixture(t)
			require.NoError(t, store.PutRedisQuota("alice", tc.quota))
			stub := redisStub()
			cfg, lines := recordRedis(t, func(line string) string {
				if tc.fail != "" && strings.HasPrefix(line, tc.fail) {
					return "-NOPERM denied\r\n"
				}
				if tc.answer != "" && strings.HasPrefix(line, "EVAL ") {
					return tc.answer
				}
				return stub(line)
			})
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := apps.ResetRedisTenant(ctx, store, cfg, "alice")
			require.Error(t, err)
			assert.NoError(t, ctx.Err())
			if tc.quota == 0 {
				assert.Empty(t, lines())
			}
		})
	}
}

func TestRedisRemovalRetriesAfterOutage(t *testing.T) {
	for _, reused := range []bool{false, true} {
		t.Run(fmt.Sprintf("reused=%t", reused), func(t *testing.T) {
			store, _ := redisACLFixture(t)
			require.NoError(t, store.PutRedisQuota("alice", 1))
			require.NoError(t, store.Set("redis_acl", "alice", []byte("sealed")))
			down := apps.RedisConfig{Enabled: true, Socket: t.TempDir() + "/missing"}
			require.NoError(t, apps.RemoveRedisTenant(t.Context(), store, down, "alice"))
			pending := func() bool {
				marker, err := store.Get("redis_cleanup", "alice")
				require.NoError(t, err)
				return len(marker) > 0
			}
			require.True(t, pending())
			if reused {
				// Rollback to an agent that knows nothing of pending cleanup.
				require.NoError(t, store.Set("redis_acl", "alice", []byte("replacement")))
			}
			cfg, lines := recordRedis(t, redisStub())
			ctx, stop := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				apps.RetryRedisCleanup(ctx, store, cfg, time.Hour)
			}()
			defer func() { stop(); <-done }()
			require.Eventually(t, func() bool {
				marker, err := store.Get("redis_cleanup", "alice")
				return err == nil && len(marker) == 0
			}, 5*time.Second, 10*time.Millisecond)
			if reused {
				assert.Empty(t, lines())
			} else {
				assert.Equal(t, fullCleanup, cleanupSteps(t, "alice", lines()))
			}
		})
	}
}

func TestRedisResetStopsDuringScan(t *testing.T) {
	store, _ := redisACLFixture(t)
	require.NoError(t, store.PutRedisQuota("alice", 1))
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	resume := make(chan struct{})
	defer close(resume)
	stub := redisStub()
	cfg, _ := recordRedis(t, func(line string) string {
		if strings.HasPrefix(line, "EVAL ") {
			stop()
			<-resume
		}
		return stub(line)
	})
	start := time.Now()
	err := apps.ResetRedisTenant(ctx, store, cfg, "alice")
	require.ErrorIs(t, err, context.Canceled)
	assert.Less(t, time.Since(start), 2*time.Second)
}
