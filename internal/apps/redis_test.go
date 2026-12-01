package apps_test

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

func TestRedisTenantTag(t *testing.T) {
	tag := apps.RedisTenantTag("dubify")
	require.Regexp(t, `^[0-9a-f]{8}$`, tag, "tag must be 8 lowercase hex chars")
	require.Equal(t, tag, apps.RedisTenantTag("dubify"), "deterministic")
	require.NotEqual(t, tag, apps.RedisTenantTag("other-tenant"), "different tenants differ")
}

func TestRedisKeyPrefix(t *testing.T) {
	tenant := "dubify"
	shop := apps.RedisKeyPrefix(tenant, "/home/dubify/public_html/shop")
	blog := apps.RedisKeyPrefix(tenant, "/home/dubify/public_html/blog")
	other := apps.RedisKeyPrefix("other-tenant", "/home/dubify/public_html/shop")

	// New format: ph_<tenantTag>_<installHash>_
	require.Regexp(t, `^ph_[0-9a-f]{8}_[0-9a-f]{8}_$`, shop)

	// Deterministic
	require.Equal(t, shop, apps.RedisKeyPrefix(tenant, "/home/dubify/public_html/shop"))

	// Same tenant, different docroots: same tenant tag, different install hash
	tenantTag := apps.RedisTenantTag(tenant)
	require.Contains(t, shop, "ph_"+tenantTag+"_", "shop prefix contains tenant tag")
	require.Contains(t, blog, "ph_"+tenantTag+"_", "blog prefix contains same tenant tag")
	require.NotEqual(t, shop, blog, "different docroots differ")

	// Different tenants differ in the first (tenant) group
	otherTenantTag := apps.RedisTenantTag("other-tenant")
	require.NotEqual(t, tenantTag, otherTenantTag, "different tenants have different tags")
	require.Contains(t, other, "ph_"+otherTenantTag+"_", "other-tenant prefix contains its own tag")
	require.NotEqual(t, shop, other, "different tenants produce different prefixes")
}

func TestDefaultRedisProbe_PongTrue(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = bufio.NewReader(c).ReadString('\n') // consume PING
		_, _ = c.Write([]byte("+PONG\r\n"))
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	require.True(t, apps.DefaultRedisProbe(apps.RedisConfig{Enabled: true, Host: host, Port: port}))
	require.False(t, apps.DefaultRedisProbe(apps.RedisConfig{Enabled: false, Host: host, Port: port}))
}

func TestDefaultRedisProbe_ErrFalse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = bufio.NewReader(c).ReadString('\n') // consume PING
		_, _ = c.Write([]byte("-ERR unknown\r\n"))
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	require.False(t, apps.DefaultRedisProbe(apps.RedisConfig{Enabled: true, Host: host, Port: port}))
}

func TestDefaultRedisProbe_ClosedPort(t *testing.T) {
	// Find a free port then close it — guaranteed to refuse connections.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	_ = ln.Close()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	require.False(t, apps.DefaultRedisProbe(apps.RedisConfig{Enabled: true, Host: host, Port: port}))
}

// ---------- RedisDo tests ----------

// startFakeRedis starts a TCP listener that serves exactly one connection using
// the provided handler. Returns the host, port, and a cleanup function.
func startFakeRedis(t *testing.T, handler func(c net.Conn)) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return // listener closed
		}
		defer func() { _ = c.Close() }()
		handler(c)
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func TestRedisDo_Pong(t *testing.T) {
	host, port := startFakeRedis(t, func(c net.Conn) {
		buf := make([]byte, 64)
		_, _ = c.Read(buf) // consume request (non-blocking single read)
		_, _ = c.Write([]byte("+PONG\r\n"))
	})
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}
	reply, err := apps.RedisDo(cfg, "PING")
	require.NoError(t, err)
	require.Equal(t, "PONG", reply)
}

func TestRedisDo_ErrorReply(t *testing.T) {
	host, port := startFakeRedis(t, func(c net.Conn) {
		buf := make([]byte, 64)
		_, _ = c.Read(buf) // consume request
		_, _ = c.Write([]byte("-ERR nope\r\n"))
	})
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}
	_, err := apps.RedisDo(cfg, "PING")
	require.Error(t, err)
	require.Contains(t, err.Error(), "nope")
}

func TestRedisDo_ACLSetuser_EncodesCorrectly(t *testing.T) {
	// Expected RESP for ["ACL", "SETUSER", "t_x"]:
	// *3\r\n$3\r\nACL\r\n$7\r\nSETUSER\r\n$3\r\nt_x\r\n
	const expectedRESP = "*3\r\n$3\r\nACL\r\n$7\r\nSETUSER\r\n$3\r\nt_x\r\n"
	received := make(chan string, 1)

	host, port := startFakeRedis(t, func(c net.Conn) {
		buf := make([]byte, 256)
		n, _ := c.Read(buf)
		received <- string(buf[:n])
		_, _ = c.Write([]byte("+OK\r\n"))
	})
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}
	reply, err := apps.RedisDo(cfg, "ACL", "SETUSER", "t_x")
	require.NoError(t, err)
	require.Equal(t, "OK", reply)
	require.Equal(t, expectedRESP, <-received)
}

func TestRedisDo_ClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	_ = ln.Close()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}
	_, err = apps.RedisDo(cfg, "PING")
	require.Error(t, err)
}

func TestRedisDo_WithPassword(t *testing.T) {
	// Server expects AUTH then PING; replies +OK then +PONG
	host, port := startFakeRedis(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		// Read AUTH request (RESP array: *2\r\n$4\r\nAUTH\r\n$<n>\r\n<pass>\r\n)
		var sb strings.Builder
		for {
			line, _ := br.ReadString('\n')
			sb.WriteString(line)
			if strings.TrimRight(line, "\r\n") == "secret" {
				break
			}
		}
		_, _ = c.Write([]byte("+OK\r\n"))
		// Read PING
		var pb strings.Builder
		for {
			line, _ := br.ReadString('\n')
			pb.WriteString(line)
			if strings.TrimRight(line, "\r\n") == "PING" {
				break
			}
		}
		_, _ = c.Write([]byte("+PONG\r\n"))
	})
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port, Password: "secret"}
	reply, err := apps.RedisDo(cfg, "PING")
	require.NoError(t, err)
	require.Equal(t, "PONG", reply)
}

func TestRedisDo_WithACLAdminUser(t *testing.T) {
	// Server expects AUTH <user> <pass> (RESP *3 array) then PING; replies +OK then +PONG.
	// AUTH frame is read with a bufio.Reader to avoid partial-frame flake under -race.
	const expectedAUTHFrame = "*3\r\n$4\r\nAUTH\r\n$9\r\nadminuser\r\n$9\r\nadminpass\r\n"
	authReceived := make(chan string, 1)
	host, port := startFakeRedis(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		// Collect exactly the AUTH frame by reading until we have consumed all
		// lines up to and including the password bulk-string body line.
		var sb strings.Builder
		for {
			line, _ := br.ReadString('\n')
			sb.WriteString(line)
			if strings.TrimRight(line, "\r\n") == "adminpass" {
				break
			}
		}
		authReceived <- sb.String()
		_, _ = c.Write([]byte("+OK\r\n"))
		// Read PING command
		for {
			line, _ := br.ReadString('\n')
			if strings.TrimRight(line, "\r\n") == "PING" {
				break
			}
		}
		_, _ = c.Write([]byte("+PONG\r\n"))
	})
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port, Password: "adminpass", ACLAdminUser: "adminuser"}
	reply, err := apps.RedisDo(cfg, "PING")
	require.NoError(t, err)
	require.Equal(t, "PONG", reply)
	// Verify AUTH was byte-exact RESP
	require.Equal(t, expectedAUTHFrame, <-authReceived)
}

// TestRedisDo_AuthFailureAbortsCommand guards the security invariant: when AUTH
// fails (server replies -ERR), the actual command must never be sent.
func TestRedisDo_AuthFailureAbortsCommand(t *testing.T) {
	extraBytesReceived := make(chan bool, 1)
	host, port := startFakeRedis(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		// Consume the AUTH frame (read until we see the password line).
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				break
			}
			if strings.TrimRight(line, "\r\n") == "secret" {
				break
			}
		}
		// Reply with AUTH failure.
		_, _ = c.Write([]byte("-ERR WRONGPASS\r\n"))
		// Now check whether the client sends any further bytes (the command).
		// Use a short deadline so we don't block forever; no bytes = timeout = correct.
		_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		extraBytesReceived <- n > 0
	})
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port, Password: "secret"}
	_, err := apps.RedisDo(cfg, "ACL", "SETUSER", "t_x")
	// AUTH failure must be surfaced as an error.
	require.Error(t, err)
	require.Contains(t, err.Error(), "WRONGPASS")
	// The command must NOT have been sent after AUTH failure.
	require.False(t, <-extraBytesReceived, "command must not be sent after AUTH failure")
}

// DefaultRedisProbe must still pass after refactor to use RedisDo internally.
func TestDefaultRedisProbe_UsesRedisDo_Pong(t *testing.T) {
	host, port := startFakeRedis(t, func(c net.Conn) {
		buf := make([]byte, 64)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("+PONG\r\n"))
	})
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}
	require.True(t, apps.DefaultRedisProbe(cfg))
}

func TestDefaultRedisProbe_Disabled_NoDial(t *testing.T) {
	// disabled → must return false immediately without dialing
	cfg := apps.RedisConfig{Enabled: false, Host: "127.0.0.1", Port: 1}
	require.False(t, apps.DefaultRedisProbe(cfg))
}
