package runtime

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"time"
)

// readinessProbe asks the runtime behind a socket to answer without running
// application code. The agent itself holds the listening socket, so a
// connect succeeds as soon as the socket exists; only a reply proves that
// the runtime is accepting on the descriptor it was handed.
type readinessProbe func(conn net.Conn) error

// FastCGI record types (FastCGI specification, section 8).
const (
	fcgiVersion1          = 1
	fcgiGetValues         = 9
	fcgiGetValuesResult   = 10
	fcgiHeaderLen         = 8
	fcgiProbeVariableName = "FCGI_MPXS_CONNS"
	// fcgiProbeBodyLen is one name-value pair: two length bytes, the name and
	// an empty value.
	fcgiProbeBodyLen = 2 + len(fcgiProbeVariableName)
)

// fastCGIProbe sends a management FCGI_GET_VALUES record. php-fpm answers it
// with FCGI_GET_VALUES_RESULT from the worker's accept loop, before and
// without any request or script.
func fastCGIProbe(conn net.Conn) error {
	record := append([]byte{
		fcgiVersion1, fcgiGetValues, 0, 0, 0, byte(fcgiProbeBodyLen), 0, 0,
		byte(len(fcgiProbeVariableName)), 0,
	}, fcgiProbeVariableName...)
	if _, err := conn.Write(record); err != nil {
		return fmt.Errorf("send FastCGI probe: %w", err)
	}
	header := make([]byte, fcgiHeaderLen)
	if n, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("read FastCGI probe reply: %w", replyReadError(n, err))
	}
	if header[0] != fcgiVersion1 || header[1] != fcgiGetValuesResult || binary.BigEndian.Uint16(header[2:4]) != 0 {
		return fmt.Errorf("unexpected FastCGI reply: %w", errUnexpectedReply)
	}
	// The management record may be empty. Consume all advertised content
	// and padding before accepting it, bounded by the wire length fields.
	size := int64(binary.BigEndian.Uint16(header[4:6])) + int64(header[6])
	if _, err := io.CopyN(io.Discard, conn, size); err != nil {
		return fmt.Errorf("read FastCGI probe body: %w", replyReadError(len(header), err))
	}
	return nil
}

var httpStatusLine = regexp.MustCompile(`^HTTP/1\.[01] [1-5][0-9]{2}( [^\r\n]*)?\r\n$`)

// httpProbe sends a request line no HTTP server accepts. gunicorn and node
// reject it with a 400 status line from the HTTP parser, before any
// application handler is called.
func httpProbe(conn net.Conn) error {
	if _, err := conn.Write([]byte("PHPANEL-PROBE\r\n\r\n")); err != nil {
		return fmt.Errorf("send HTTP probe: %w", err)
	}
	// ReadSlice bounds the response and requires a complete line. Never
	// include application-controlled response bytes in an error.
	line, err := bufio.NewReader(conn).ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("read HTTP probe reply: %w", replyReadError(len(line), err))
	}
	if !httpStatusLine.Match(line) {
		return fmt.Errorf("unexpected HTTP probe reply: %w", errUnexpectedReply)
	}
	return nil
}

// A peer that closes mid-reply or exceeds the line limit sent a malformed
// answer. An empty close is retryable, and our own deadline can interrupt
// an otherwise valid reply.
func replyReadError(received int, err error) error {
	if received == 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: %w", errUnexpectedReply, err)
}

// probeFor picks the readiness probe for a pool: FastCGI for php-fpm pools,
// HTTP for every other unix-socket runtime.
func probeFor(version *VersionDef) readinessProbe {
	if version != nil && version.ConfigTemplate == phpFPMPoolTemplate {
		return fastCGIProbe
	}
	return httpProbe
}

// errUnexpectedReply means a process answered, but not as the pool's runtime.
var errUnexpectedReply = errors.New("not the runtime's protocol")

// errPoolNoAnswer means nothing answered before the timeout. A pool whose
// workers are all busy looks the same, so it is not proof the pool is dead.
var errPoolNoAnswer = errors.New("no answer")

// waitForPool waits until the runtime behind socketPath answers probe or
// timeout passes, then requires socketPath to still be the pool's listener.
// An attempt that ends early (the runtime closed the connection, for example
// while restarting) is retried; one that is still unanswered waits on, since
// the connection stays queued until the runtime accepts it.
func waitForPool(ctx context.Context, socketPath string, timeout time.Duration, probe readinessProbe, listener *poolListener) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		lastErr := probeOnce(waitCtx, socketPath, probe)
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("wait for socket %s: %w", socketPath, err)
		}
		if lastErr == nil {
			return listener.verify(socketPath)
		}
		if errors.Is(lastErr, errUnexpectedReply) {
			return fmt.Errorf("socket %s: %w", socketPath, lastErr)
		}
		retry := time.NewTimer(250 * time.Millisecond)
		select {
		case <-retry.C:
		case <-waitCtx.Done():
			retry.Stop()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("wait for socket %s: %w", socketPath, ctxErr)
			}
		}
		// Silence only protects the original listener. Check again before
		// dialing a retry or leaving the pool running after a timeout.
		if err := listener.verify(socketPath); err != nil {
			return err
		}
		if waitCtx.Err() != nil {
			return fmt.Errorf("socket %s not ready after %s: %w", socketPath, timeout, errors.Join(errPoolNoAnswer, lastErr))
		}
	}
}

func probeOnce(ctx context.Context, socketPath string, probe readinessProbe) (err error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
	}
	// Unblock the probe when the caller is canceled before the deadline.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	return probe(conn)
}
