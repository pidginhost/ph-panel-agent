package apps_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pidginhost/phpanel-server-agent/internal/apps"
)

// readRESPCommand reads one RESP array command ("*N\r\n$len\r\narg\r\n"...) from
// br and returns its arguments as a []string. It is the inverse of respArray and
// lets the mock server dispatch on the actual command bytes the client sends.
func readRESPCommand(br *bufio.Reader) ([]string, error) {
	header, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	header = strings.TrimRight(header, "\r\n")
	if len(header) == 0 || header[0] != '*' {
		return nil, fmt.Errorf("expected array header, got %q", header)
	}
	n, err := strconv.Atoi(header[1:])
	if err != nil {
		return nil, fmt.Errorf("bad array len %q: %w", header, err)
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		lenLine, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		lenLine = strings.TrimRight(lenLine, "\r\n")
		if len(lenLine) == 0 || lenLine[0] != '$' {
			return nil, fmt.Errorf("expected bulk header, got %q", lenLine)
		}
		l, err := strconv.Atoi(lenLine[1:])
		if err != nil {
			return nil, fmt.Errorf("bad bulk len %q: %w", lenLine, err)
		}
		body := make([]byte, l+2) // include trailing \r\n
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, err
		}
		args = append(args, string(body[:l]))
	}
	return args, nil
}

// respKeysArray encodes a slice of keys as a RESP array of bulk strings.
func respKeysArray(keys []string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(keys))
	for _, k := range keys {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(k), k)
	}
	return sb.String()
}

// scanReply encodes a 2-element SCAN reply: [cursor-bulk, array-of-key-bulks].
func scanReply(cursor string, keys []string) string {
	return "*2\r\n" +
		fmt.Sprintf("$%d\r\n%s\r\n", len(cursor), cursor) +
		respKeysArray(keys)
}

// scanScript drives a mock Redis server through a scripted SCAN session. It is
// fully data-driven so individual tests can shape cursor pages, per-key memory
// sizes, idle times, and nil (raced-deletion) MEMORY USAGE replies.
type scanScript struct {
	// password, if non-empty, requires the client to AUTH first; the server
	// replies +OK to AUTH. If expectAuthUser is non-empty the AUTH must be the
	// 3-arg form with that username.
	password       string
	expectAuthUser string
	// pages maps the incoming SCAN cursor to the (nextCursor, keys) reply. The
	// first SCAN always uses cursor "0".
	pages map[string]scanPage
	// memory maps a key to its MEMORY USAGE reply in bytes. A key absent from
	// the map (or present in nilMemory) is treated as a raced deletion → nil.
	memory map[string]int64
	// nilMemory is the set of keys whose MEMORY USAGE returns a null bulk.
	nilMemory map[string]bool
	// idle maps a key to its OBJECT IDLETIME reply in seconds.
	idle map[string]int64
}

type scanPage struct {
	next string
	keys []string
}

// authChecked is closed once the server has validated AUTH (used by tests that
// assert the AUTH frame). It may be nil.
func (s scanScript) serve(t *testing.T, c net.Conn) {
	t.Helper()
	br := bufio.NewReader(c)
	for {
		args, err := readRESPCommand(br)
		if err != nil {
			return // connection closed by client
		}
		if len(args) == 0 {
			return
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "AUTH":
			if s.expectAuthUser != "" {
				require.Len(t, args, 3, "expected 3-arg AUTH")
				require.Equal(t, s.expectAuthUser, args[1])
				require.Equal(t, s.password, args[2])
			} else {
				require.Len(t, args, 2, "expected 2-arg AUTH")
				require.Equal(t, s.password, args[1])
			}
			_, _ = c.Write([]byte("+OK\r\n"))
		case "SCAN":
			require.GreaterOrEqual(t, len(args), 2)
			cursor := args[1]
			page, ok := s.pages[cursor]
			require.Truef(t, ok, "no scripted page for cursor %q", cursor)
			_, _ = c.Write([]byte(scanReply(page.next, page.keys)))
		case "MEMORY":
			require.GreaterOrEqual(t, len(args), 3)
			key := args[2]
			if s.nilMemory[key] {
				_, _ = c.Write([]byte("$-1\r\n")) // null bulk → raced deletion
				continue
			}
			n, ok := s.memory[key]
			require.Truef(t, ok, "no scripted MEMORY USAGE for key %q", key)
			_, _ = fmt.Fprintf(c, ":%d\r\n", n)
		case "OBJECT":
			require.GreaterOrEqual(t, len(args), 3)
			key := args[2]
			n := s.idle[key]
			_, _ = fmt.Fprintf(c, ":%d\r\n", n)
		default:
			require.Failf(t, "unexpected command", "got %v", args)
			return
		}
	}
}

func startScanServer(t *testing.T, s scanScript) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		s.serve(t, c)
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

// TestRedisScanUsage_MultiCursor exercises a two-page SCAN (cursor 0 → 7 → 0)
// returning 3 keys total, asserting that bytes are summed, idle times captured,
// and Truncated stays false when maxKeys is unbounded.
func TestRedisScanUsage_MultiCursor(t *testing.T) {
	s := scanScript{
		pages: map[string]scanPage{
			"0": {next: "7", keys: []string{"ph_aa_k1", "ph_aa_k2"}},
			"7": {next: "0", keys: []string{"ph_aa_k3"}},
		},
		memory: map[string]int64{"ph_aa_k1": 100, "ph_aa_k2": 250, "ph_aa_k3": 33},
		idle:   map[string]int64{"ph_aa_k1": 5, "ph_aa_k2": 10, "ph_aa_k3": 0},
	}
	host, port := startScanServer(t, s)
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}

	usage, err := apps.RedisScanUsage(cfg, "ph_aa_*", 0)
	require.NoError(t, err)
	require.False(t, usage.Truncated)
	require.Equal(t, int64(100+250+33), usage.TotalBytes)
	require.Len(t, usage.Keys, 3)

	byKey := map[string]apps.RedisKeyStat{}
	for _, k := range usage.Keys {
		byKey[k.Key] = k
	}
	require.Equal(t, int64(100), byKey["ph_aa_k1"].Bytes)
	require.Equal(t, int64(5), byKey["ph_aa_k1"].IdleSeconds)
	require.Equal(t, int64(250), byKey["ph_aa_k2"].Bytes)
	require.Equal(t, int64(10), byKey["ph_aa_k2"].IdleSeconds)
	require.Equal(t, int64(33), byKey["ph_aa_k3"].Bytes)
	require.Equal(t, int64(0), byKey["ph_aa_k3"].IdleSeconds)
}

// TestRedisScanUsage_WithAuth verifies AUTH precedence: a 3-arg AUTH with the
// admin user is sent before any SCAN when both Password and ACLAdminUser are set.
func TestRedisScanUsage_WithAuth(t *testing.T) {
	s := scanScript{
		password:       "adminpass",
		expectAuthUser: "adminuser",
		pages: map[string]scanPage{
			"0": {next: "0", keys: []string{"ph_bb_k1"}},
		},
		memory: map[string]int64{"ph_bb_k1": 42},
		idle:   map[string]int64{"ph_bb_k1": 3},
	}
	host, port := startScanServer(t, s)
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port, Password: "adminpass", ACLAdminUser: "adminuser"}

	usage, err := apps.RedisScanUsage(cfg, "ph_bb_*", 0)
	require.NoError(t, err)
	require.Equal(t, int64(42), usage.TotalBytes)
	require.Len(t, usage.Keys, 1)
	require.Equal(t, int64(3), usage.Keys[0].IdleSeconds)
}

// TestRedisScanUsage_Truncated asserts that maxKeys caps the scan and flags
// Truncated, stopping mid-page without consuming further keys.
func TestRedisScanUsage_Truncated(t *testing.T) {
	s := scanScript{
		pages: map[string]scanPage{
			"0": {next: "7", keys: []string{"ph_cc_k1", "ph_cc_k2"}},
			"7": {next: "0", keys: []string{"ph_cc_k3"}},
		},
		memory: map[string]int64{"ph_cc_k1": 11, "ph_cc_k2": 22, "ph_cc_k3": 33},
		idle:   map[string]int64{},
	}
	host, port := startScanServer(t, s)
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}

	usage, err := apps.RedisScanUsage(cfg, "ph_cc_*", 2)
	require.NoError(t, err)
	require.True(t, usage.Truncated)
	require.Len(t, usage.Keys, 2)
	require.Equal(t, int64(11+22), usage.TotalBytes)
}

// TestRedisScanUsage_NilMemorySkipped verifies that a key whose MEMORY USAGE
// returns a null bulk (raced deletion) is skipped entirely: not counted, not
// appended, and not an error.
func TestRedisScanUsage_NilMemorySkipped(t *testing.T) {
	s := scanScript{
		pages: map[string]scanPage{
			"0": {next: "0", keys: []string{"ph_dd_k1", "ph_dd_gone", "ph_dd_k2"}},
		},
		memory:    map[string]int64{"ph_dd_k1": 70, "ph_dd_k2": 30},
		nilMemory: map[string]bool{"ph_dd_gone": true},
		idle:      map[string]int64{"ph_dd_k1": 1, "ph_dd_k2": 2},
	}
	host, port := startScanServer(t, s)
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}

	usage, err := apps.RedisScanUsage(cfg, "ph_dd_*", 0)
	require.NoError(t, err)
	require.Len(t, usage.Keys, 2, "deleted key must be skipped")
	require.Equal(t, int64(70+30), usage.TotalBytes)
	for _, k := range usage.Keys {
		require.NotEqual(t, "ph_dd_gone", k.Key)
	}
}

// TestRedisScanUsage_EmptyResult verifies a clean zero-key result when the
// tenant has no keys: a single SCAN returning cursor 0 and no keys.
func TestRedisScanUsage_EmptyResult(t *testing.T) {
	s := scanScript{
		pages: map[string]scanPage{
			"0": {next: "0", keys: nil},
		},
	}
	host, port := startScanServer(t, s)
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}

	usage, err := apps.RedisScanUsage(cfg, "ph_ee_*", 0)
	require.NoError(t, err)
	require.False(t, usage.Truncated)
	require.Equal(t, int64(0), usage.TotalBytes)
	require.Empty(t, usage.Keys)
}

// TestRedisScanUsage_DialError surfaces a wrapped error (not a panic) when the
// endpoint refuses connections.
func TestRedisScanUsage_DialError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	_ = ln.Close()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	cfg := apps.RedisConfig{Enabled: true, Host: host, Port: port}

	_, err = apps.RedisScanUsage(cfg, "ph_ff_*", 0)
	require.Error(t, err)
}
