package apps

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const redisProbeTimeout = 2 * time.Second

// Caps on server-declared RESP lengths, to bound allocation and prevent
// integer-overflow panics from a malformed or hostile Redis reply. A
// MEMORY USAGE/SCAN key reply never legitimately approaches these.
const (
	maxRESPBulkBytes = 64 << 20 // 64 MiB — generous ceiling for any single bulk string
	maxRESPArrayLen  = 1 << 20  // ~1M elements — SCAN COUNT pages are tiny; this is a safety bound
)

// redisScanOpTimeout is the per-command deadline for the scan loop. Unlike
// redisProbeTimeout (a single round-trip probe budget), a footprint scan issues
// many commands (SCAN + MEMORY USAGE + OBJECT IDLETIME per key) against a shared
// Redis, so a 2s total budget is far too tight. Instead the connection deadline
// is refreshed to now+redisScanOpTimeout before every command, giving each
// round-trip a generous-but-bounded window while still guaranteeing the loop
// cannot block forever on an unresponsive server.
const redisScanOpTimeout = 5 * time.Second

// redisScanMaxIterations bounds the SCAN cursor loop. A well-behaved server
// always terminates SCAN at cursor "0"; this safeguard ensures a buggy or
// malicious server cycling cursors indefinitely cannot hang the agent. With
// COUNT 500 this caps a single scan at ~500k visited keys before erroring.
const redisScanMaxIterations = 1000

// RedisConfig holds the connection parameters for a Redis instance used by
// installed applications on this node.
type RedisConfig struct {
	Enabled      bool
	Host         string
	Port         int
	Socket       string
	Password     string `koanf:"password"`
	ACLAdminUser string `koanf:"acl_admin_user"`
}

// RedisProbe is a function that checks whether a Redis endpoint is reachable
// and responding to PING. Returns true iff the instance is enabled and alive.
type RedisProbe func(cfg RedisConfig) bool

// respArray encodes args as a RESP (Redis Serialization Protocol) array of
// bulk strings: *<n>\r\n then for each arg $<len>\r\n<arg>\r\n.
func respArray(args []string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&sb, "$%d\r\n%s\r\n", len(a), a)
	}
	return []byte(sb.String())
}

// RedisDo dials the Redis endpoint described by cfg, optionally authenticates,
// sends args as a RESP array command, and returns the first reply value.
//
// Dial: unix socket when cfg.Socket is set, otherwise TCP cfg.Host:cfg.Port.
// The dial and the subsequent I/O share a single budget of ~2s (redisProbeTimeout),
// so the worst-case total latency is ~2s rather than up to ~4s.
//
// Auth: when cfg.Password is non-empty, an AUTH command is issued first.
// If cfg.ACLAdminUser is also non-empty, the three-argument form
// "AUTH <user> <password>" is used; otherwise the two-argument form
// "AUTH <password>" is used. An AUTH reply other than "+OK" is an error.
// The command is never sent if AUTH fails.
//
// Reply: "+<v>" → ("v", nil); "-<e>" → ("", error(e)); ":<n>" → ("n", nil);
// "$<n>" → (body, nil) where body is the bulk-string content (body bytes are
// consumed from the reader so the connection stays in sync).
func RedisDo(cfg RedisConfig, args ...string) (string, error) {
	network := "tcp"
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Socket != "" {
		network = "unix"
		addr = cfg.Socket
	}

	start := time.Now()
	conn, err := net.DialTimeout(network, addr, redisProbeTimeout)
	if err != nil {
		return "", fmt.Errorf("redis dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(start.Add(redisProbeTimeout)); err != nil {
		return "", fmt.Errorf("redis set deadline: %w", err)
	}

	br := bufio.NewReader(conn)

	// AUTH if password is set.
	if cfg.Password != "" {
		var authArgs []string
		if cfg.ACLAdminUser != "" {
			authArgs = []string{"AUTH", cfg.ACLAdminUser, cfg.Password}
		} else {
			authArgs = []string{"AUTH", cfg.Password}
		}
		if _, err := conn.Write(respArray(authArgs)); err != nil {
			return "", fmt.Errorf("redis AUTH write: %w", err)
		}
		authReply, err := readRedisLine(br)
		if err != nil {
			return "", fmt.Errorf("redis AUTH read: %w", err)
		}
		if authReply != "OK" {
			return "", fmt.Errorf("redis AUTH failed: %s", authReply)
		}
	}

	// Send the actual command.
	if _, err := conn.Write(respArray(args)); err != nil {
		return "", fmt.Errorf("redis write: %w", err)
	}

	return readRedisLine(br)
}

// validRESPLen rejects a declared RESP length that would cause an unsafe
// allocation before it reaches make(). Specifically it rejects:
//   - any n < 0 that is NOT the canonical null sentinel (-1), guarding against
//     integer-overflow values produced by near-MaxInt declared lengths; and
//   - any n exceeding the supplied cap, preventing unbounded allocation from a
//     malformed or hostile reply.
//
// The -1 (null bulk/array) sentinel must be handled by the caller BEFORE calling
// this; this function is called only for non-null lengths.
func validRESPLen(n, cap int, kind string) error {
	if n < 0 || n > cap {
		return fmt.Errorf("redis: %s length out of range: %d", kind, n)
	}
	return nil
}

// readRedisLine reads one RESP reply from r and returns the value.
// "+<v>" → ("v", nil); "-<e>" → ("", error); ":<n>" → ("n", nil);
// "$<n>" → (body, nil) where body is the full bulk-string content read from r
// (the trailing \r\n is consumed so the connection stays in sync).
// "$-1" (null bulk string) → ("", nil).
func readRedisLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("redis read: %w", err)
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return "", fmt.Errorf("redis empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return "", fmt.Errorf("%s", line[1:])
	case ':':
		return line[1:], nil
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return "", fmt.Errorf("redis bulk-string length: %w", err)
		}
		if n < 0 {
			// Null bulk string ($-1)
			return "", nil
		}
		if err := validRESPLen(n, maxRESPBulkBytes, "bulk"); err != nil {
			return "", err
		}
		body := make([]byte, n+2) // +2 for trailing \r\n
		if _, err := io.ReadFull(r, body); err != nil {
			return "", fmt.Errorf("redis bulk-string body: %w", err)
		}
		return string(body[:n]), nil
	default:
		return line, nil
	}
}

// DefaultRedisProbe dials the Redis endpoint described by cfg, sends a PING,
// and returns true iff the response is "PONG". When cfg.Socket is non-empty
// the connection is made over a Unix domain socket; otherwise a TCP connection
// is made to cfg.Host:cfg.Port. A 2-second deadline is applied for both the
// dial and the read. If cfg.Enabled is false, it returns false immediately
// without dialing.
func DefaultRedisProbe(cfg RedisConfig) bool {
	if !cfg.Enabled {
		return false
	}
	reply, err := RedisDo(cfg, "PING")
	return err == nil && reply == "PONG"
}

// RedisTenantTag returns a stable 8-character lowercase hex tag derived from
// the tenant username. The tag is the first 8 hex characters of
// SHA-256("redis-tenant\x00" + tenant). All installs for the same tenant
// share this tag, enabling a single ACL key-pattern (ph_<tag>_*) to cover
// all of that tenant's installs.
func RedisTenantTag(tenant string) string {
	sum := sha256.Sum256([]byte("redis-tenant\x00" + tenant))
	return hex.EncodeToString(sum[:])[:8]
}

// RedisKeyStat is the measured footprint of a single Redis key.
type RedisKeyStat struct {
	Key         string
	Bytes       int64
	IdleSeconds int64
}

// RedisUsage is a tenant's aggregate Redis footprint as measured by
// RedisScanUsage. Truncated is true when the scan stopped early because maxKeys
// was reached (the reported TotalBytes/Keys are then a lower bound).
type RedisUsage struct {
	TotalBytes int64
	Keys       []RedisKeyStat
	Truncated  bool
}

// redisReply is a parsed RESP value. Kind is one of '+' (status), '-' (error,
// surfaced as err so never stored here), ':' (integer), '$' (bulk string;
// IsNil set for a null bulk), or '*' (array; Array set, IsNil for a null array).
type redisReply struct {
	Kind  byte
	Str   string       // status, bulk body, or stringified integer
	Int   int64        // integer value when Kind == ':'
	Array []redisReply // elements when Kind == '*'
	IsNil bool         // null bulk ($-1) or null array (*-1)
}

// redisConn is a single persistent Redis connection used for a multi-command
// scan. It dials once (unix socket or TCP per cfg), AUTHs as the admin user, and
// reuses the connection for every subsequent command. The per-command deadline
// is refreshed by cmd before each request.
type redisConn struct {
	conn net.Conn
	br   *bufio.Reader
}

// dialRedisConn opens a persistent connection to the endpoint described by cfg
// and authenticates using the same precedence as RedisDo: when cfg.Password is
// set, a 3-arg "AUTH <user> <pass>" is sent if cfg.ACLAdminUser is also set,
// otherwise a 2-arg "AUTH <pass>"; a non-"OK" reply is an error; AUTH is skipped
// entirely when no password is configured. The caller must Close the result.
func dialRedisConn(cfg RedisConfig) (*redisConn, error) {
	network := "tcp"
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Socket != "" {
		network = "unix"
		addr = cfg.Socket
	}

	conn, err := net.DialTimeout(network, addr, redisScanOpTimeout)
	if err != nil {
		return nil, fmt.Errorf("redis dial %s: %w", addr, err)
	}

	rc := &redisConn{conn: conn, br: bufio.NewReader(conn)}

	if cfg.Password != "" {
		var authArgs []string
		if cfg.ACLAdminUser != "" {
			authArgs = []string{"AUTH", cfg.ACLAdminUser, cfg.Password}
		} else {
			authArgs = []string{"AUTH", cfg.Password}
		}
		reply, err := rc.cmd(authArgs...)
		if err != nil {
			_ = rc.Close()
			return nil, fmt.Errorf("redis AUTH: %w", err)
		}
		if reply.Str != "OK" {
			_ = rc.Close()
			return nil, fmt.Errorf("redis AUTH failed: %s", reply.Str)
		}
	}

	return rc, nil
}

// Close releases the underlying connection.
func (rc *redisConn) Close() error {
	return rc.conn.Close()
}

// cmd sends args as a RESP array command and returns the parsed reply. The
// connection deadline is refreshed to now+redisScanOpTimeout before the write,
// bounding each round-trip independently so a long scan never blocks forever.
// A RESP error reply ("-...") is surfaced as a Go error.
func (rc *redisConn) cmd(args ...string) (redisReply, error) {
	if len(args) == 0 {
		return redisReply{}, fmt.Errorf("redis cmd: no arguments provided")
	}
	if err := rc.conn.SetDeadline(time.Now().Add(redisScanOpTimeout)); err != nil {
		return redisReply{}, fmt.Errorf("redis set deadline: %w", err)
	}
	if _, err := rc.conn.Write(respArray(args)); err != nil {
		return redisReply{}, fmt.Errorf("redis write %s: %w", args[0], err)
	}
	return readRedisReply(rc.br)
}

// readRedisReply reads one full RESP reply (including nested arrays) from r.
// It handles status (+), error (-), integer (:), bulk string ($, with $-1 null)
// and array (*, with *-1 null, elements read recursively). A malformed header,
// bad length, or short read returns a wrapped error — it never panics.
func readRedisReply(r *bufio.Reader) (redisReply, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return redisReply{}, fmt.Errorf("redis read: %w", err)
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return redisReply{}, fmt.Errorf("redis empty reply")
	}
	switch line[0] {
	case '+':
		return redisReply{Kind: '+', Str: line[1:]}, nil
	case '-':
		return redisReply{}, fmt.Errorf("redis error reply: %s", line[1:])
	case ':':
		n, err := strconv.ParseInt(line[1:], 10, 64)
		if err != nil {
			return redisReply{}, fmt.Errorf("redis integer reply %q: %w", line, err)
		}
		return redisReply{Kind: ':', Int: n, Str: line[1:]}, nil
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return redisReply{}, fmt.Errorf("redis bulk-string length %q: %w", line, err)
		}
		if n < 0 {
			return redisReply{Kind: '$', IsNil: true}, nil
		}
		if err := validRESPLen(n, maxRESPBulkBytes, "bulk"); err != nil {
			return redisReply{}, err
		}
		body := make([]byte, n+2) // +2 for trailing \r\n
		if _, err := io.ReadFull(r, body); err != nil {
			return redisReply{}, fmt.Errorf("redis bulk-string body: %w", err)
		}
		return redisReply{Kind: '$', Str: string(body[:n])}, nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return redisReply{}, fmt.Errorf("redis array length %q: %w", line, err)
		}
		if n < 0 {
			return redisReply{Kind: '*', IsNil: true}, nil
		}
		if err := validRESPLen(n, maxRESPArrayLen, "array"); err != nil {
			return redisReply{}, err
		}
		elems := make([]redisReply, 0, n)
		for i := 0; i < n; i++ {
			elem, err := readRedisReply(r)
			if err != nil {
				return redisReply{}, fmt.Errorf("redis array element %d: %w", i, err)
			}
			elems = append(elems, elem)
		}
		return redisReply{Kind: '*', Array: elems}, nil
	default:
		return redisReply{}, fmt.Errorf("redis unknown reply type %q", line)
	}
}

// RedisScanUsage measures a single tenant's Redis footprint by iterating SCAN
// over matchPattern and summing MEMORY USAGE per key. matchPattern MUST be the
// tenant's own key glob (e.g. "ph_<tag>_*") supplied by the caller — this
// function never constructs it and only ever issues the read-only commands
// SCAN, MEMORY USAGE and OBJECT IDLETIME (no writes, no KEYS, no FLUSH).
//
// A key deleted mid-scan (MEMORY USAGE returns a null bulk) is skipped, not
// counted. OBJECT IDLETIME failures degrade to an idle time of 0 rather than
// failing the whole scan.
//
// maxKeys <= 0 means no cap (scan every matching key). When the cap is reached
// the scan stops early and Truncated is set; the returned TotalBytes/Keys are
// then a lower bound on the true footprint.
func RedisScanUsage(cfg RedisConfig, matchPattern string, maxKeys int) (RedisUsage, error) {
	rc, err := dialRedisConn(cfg)
	if err != nil {
		return RedisUsage{}, err
	}
	defer func() { _ = rc.Close() }()

	var usage RedisUsage
	cursor := "0"
	for iter := 0; ; iter++ {
		if iter >= redisScanMaxIterations {
			return RedisUsage{}, fmt.Errorf("redis SCAN exceeded %d iterations (cursor %q); aborting to avoid infinite loop", redisScanMaxIterations, cursor)
		}

		reply, err := rc.cmd("SCAN", cursor, "MATCH", matchPattern, "COUNT", "500")
		if err != nil {
			return RedisUsage{}, fmt.Errorf("redis SCAN: %w", err)
		}
		nextCursor, keys, err := parseScanReply(reply)
		if err != nil {
			return RedisUsage{}, fmt.Errorf("redis SCAN reply: %w", err)
		}

		for _, key := range keys {
			if maxKeys > 0 && len(usage.Keys) >= maxKeys {
				usage.Truncated = true
				return usage, nil
			}

			memReply, err := rc.cmd("MEMORY", "USAGE", key)
			if err != nil {
				return RedisUsage{}, fmt.Errorf("redis MEMORY USAGE: %w", err)
			}
			if memReply.IsNil || memReply.Kind != ':' {
				// Raced deletion (null bulk) or unexpected non-integer reply:
				// skip the key rather than recording a misleading 0-byte stat.
				continue
			}
			bytes := memReply.Int

			// OBJECT IDLETIME is best-effort: a key that vanished between
			// MEMORY USAGE and here (or any non-integer reply) yields idle 0.
			var idle int64
			if idleReply, err := rc.cmd("OBJECT", "IDLETIME", key); err == nil && idleReply.Kind == ':' {
				idle = idleReply.Int
			}

			usage.TotalBytes += bytes
			usage.Keys = append(usage.Keys, RedisKeyStat{Key: key, Bytes: bytes, IdleSeconds: idle})
		}

		cursor = nextCursor
		if cursor == "0" {
			break
		}
	}

	return usage, nil
}

// parseScanReply extracts the next cursor and the keys from a SCAN reply, which
// is a 2-element array: [bulk cursor, array-of-bulk keys]. Any structural
// deviation returns an error.
func parseScanReply(reply redisReply) (cursor string, keys []string, err error) {
	if reply.Kind != '*' || reply.IsNil {
		return "", nil, fmt.Errorf("expected 2-element array, got kind %q (nil=%v)", reply.Kind, reply.IsNil)
	}
	if len(reply.Array) != 2 {
		return "", nil, fmt.Errorf("expected 2 elements, got %d", len(reply.Array))
	}
	cur := reply.Array[0]
	if cur.Kind != '$' || cur.IsNil {
		return "", nil, fmt.Errorf("expected bulk cursor, got kind %q (nil=%v)", cur.Kind, cur.IsNil)
	}
	keyArr := reply.Array[1]
	if keyArr.Kind != '*' {
		return "", nil, fmt.Errorf("expected array of keys, got kind %q", keyArr.Kind)
	}
	keys = make([]string, 0, len(keyArr.Array))
	for i, k := range keyArr.Array {
		if k.Kind != '$' || k.IsNil {
			return "", nil, fmt.Errorf("expected bulk key at index %d, got kind %q (nil=%v)", i, k.Kind, k.IsNil)
		}
		keys = append(keys, k.Str)
	}
	return cur.Str, keys, nil
}

// RedisKeyPrefix returns a stable, per-installation Redis key namespace of
// the form "ph_<tenantTag>_<installHash>_". The tenant tag is derived from
// the tenant username (see RedisTenantTag); the install hash is the first 8
// hex characters of SHA-256(docroot). This structure allows a single ACL
// key-pattern to cover all installs for a given tenant (ph_<tenantTag>_*)
// while still isolating individual installs from one another.
func RedisKeyPrefix(tenant, docroot string) string {
	d := sha256.Sum256([]byte(docroot))
	return "ph_" + RedisTenantTag(tenant) + "_" + hex.EncodeToString(d[:])[:8] + "_"
}
