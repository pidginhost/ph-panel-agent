package listener

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultDovecotAuthSocket is the client socket of Dovecot's auth service
// under its default base_dir, the one doveadm auth test also uses. It is
// 0600 and owned by the dovecot user, so only root and Dovecot reach it.
const DefaultDovecotAuthSocket = "/run/dovecot/auth-client"

const (
	// dovecotAuthTimeout bounds one verification when the caller set no
	// deadline. Dovecot delays a failed attempt by auth_failure_delay (2s).
	dovecotAuthTimeout = 30 * time.Second
	// dovecotAuthMaxLine bounds one line read from the auth service.
	dovecotAuthMaxLine = 16 << 10
	// dovecotAuthService is the service name Dovecot logs the attempt
	// under and matches passdb protocol filters against.
	dovecotAuthService = "dav"
)

// dovecotAuthClientIDs numbers auth connections. On a listener that serves
// login processes Dovecot refuses a connection announcing the client PID of
// one still open, and the agent verifies concurrently, so each connection
// announces its own id whichever listener the socket is. The ids start above
// the kernel's largest pid (2^22), where no login process can hold the same
// one.
var dovecotAuthClientIDs atomic.Uint32

const dovecotAuthClientIDBase = 1 << 30

// ErrCredentialsRejected is returned when Dovecot refuses the mailbox
// password.
var ErrCredentialsRejected = errors.New("dav/listener: dovecot rejected the credentials")

// DovecotAuthVerifier checks a mailbox password with Dovecot's auth service,
// speaking the client side of Dovecot's auth protocol over its unix socket.
// The password goes only into that socket: a command line would put it in
// /proc/<pid>/cmdline, which every local user, other tenants included, can
// read.
type DovecotAuthVerifier struct {
	socket string
}

// NewDovecotAuthVerifier returns a verifier for the auth client socket at
// path, or DefaultDovecotAuthSocket when path is empty.
func NewDovecotAuthVerifier(path string) *DovecotAuthVerifier {
	if strings.TrimSpace(path) == "" {
		path = DefaultDovecotAuthSocket
	}
	return &DovecotAuthVerifier{socket: path}
}

// Verify authenticates username with password through PLAIN. It returns
// nil only on Dovecot's OK for this request; the error never carries the
// password.
func (v *DovecotAuthVerifier) Verify(ctx context.Context, username, password string) error {
	// PLAIN separates its fields with NUL, so a credential holding one
	// would authenticate as a different identity than the one checked.
	if username == "" || password == "" || strings.ContainsRune(username, 0) || strings.ContainsRune(password, 0) {
		return ErrCredentialsRejected
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", v.socket)
	if err != nil {
		return fmt.Errorf("dav/listener: connect to dovecot auth: %w", err)
	}
	defer conn.Close() //nolint:errcheck
	deadline := time.Now().Add(dovecotAuthTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("dav/listener: dovecot auth deadline: %w", err)
	}
	// A cancelled request must not wait for the auth service; closing the
	// connection ends a blocked read.
	stop := context.AfterFunc(ctx, func() { conn.Close() }) //nolint:errcheck // Closing interrupts I/O; Verify reports the resulting read or write error.
	defer stop()

	cpid := dovecotAuthClientIDBase + dovecotAuthClientIDs.Add(1)%dovecotAuthClientIDBase
	if _, err := fmt.Fprintf(conn, "VERSION\t1\t2\nCPID\t%d\n", cpid); err != nil {
		return fmt.Errorf("dav/listener: dovecot auth handshake: %w", err)
	}
	r := bufio.NewReaderSize(conn, dovecotAuthMaxLine)
	if err := readDovecotAuthHandshake(r); err != nil {
		return err
	}
	resp := base64.StdEncoding.EncodeToString([]byte("\x00" + username + "\x00" + password))
	// resp must be the last parameter; Dovecot ignores anything after it.
	if _, err := fmt.Fprintf(conn, "AUTH\t1\tPLAIN\tservice=%s\tsecured\tresp=%s\n", dovecotAuthService, resp); err != nil {
		return fmt.Errorf("dav/listener: dovecot auth request: %w", err)
	}
	fields, err := readDovecotAuthLine(r)
	if err != nil {
		return err
	}
	if len(fields) < 2 || fields[1] != "1" {
		return fmt.Errorf("dav/listener: dovecot auth answered another request")
	}
	switch fields[0] {
	case "OK":
		// The auth service leaves refusing a nologin passdb row (a
		// login-suspended mailbox) to its client, as Dovecot's own login
		// processes do. 2.3 sends the field bare, 2.4 as nologin=.
		for _, field := range fields[2:] {
			if key, _, _ := strings.Cut(field, "="); key == "nologin" {
				return ErrCredentialsRejected
			}
		}
		return nil
	case "FAIL":
		return ErrCredentialsRejected
	default:
		return errors.New("dav/listener: unexpected dovecot auth reply")
	}
}

// readDovecotAuthHandshake reads the server handshake through DONE and
// checks the protocol major version and that PLAIN is offered.
func readDovecotAuthHandshake(r *bufio.Reader) error {
	version, plain := false, false
	for {
		fields, err := readDovecotAuthLine(r)
		if err != nil {
			return err
		}
		switch fields[0] {
		case "VERSION":
			if len(fields) < 2 || fields[1] != "1" {
				return fmt.Errorf("dav/listener: unsupported dovecot auth protocol version")
			}
			version = true
		case "MECH":
			if len(fields) > 1 && strings.EqualFold(fields[1], "PLAIN") {
				plain = true
			}
		case "DONE":
			if !version {
				return fmt.Errorf("dav/listener: dovecot auth sent no protocol version")
			}
			if !plain {
				return fmt.Errorf("dav/listener: dovecot auth does not offer PLAIN")
			}
			return nil
		}
	}
}

func readDovecotAuthLine(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, fmt.Errorf("dav/listener: dovecot auth line exceeds %d bytes", dovecotAuthMaxLine)
	}
	if err != nil {
		return nil, fmt.Errorf("dav/listener: read dovecot auth: %w", err)
	}
	return strings.Split(strings.TrimRight(string(line), "\r\n"), "\t"), nil
}
