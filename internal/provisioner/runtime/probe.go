package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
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
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("read FastCGI probe reply: %w", err)
	}
	if header[0] != fcgiVersion1 || header[1] != fcgiGetValuesResult {
		return fmt.Errorf("unexpected FastCGI reply: version %d type %d", header[0], header[1])
	}
	return nil
}

// httpProbe sends a request line no HTTP server accepts. gunicorn and node
// reject it with a 400 status line from the HTTP parser, before any
// application handler is called.
func httpProbe(conn net.Conn) error {
	if _, err := conn.Write([]byte("PHPANEL-PROBE\r\n\r\n")); err != nil {
		return fmt.Errorf("send HTTP probe: %w", err)
	}
	reply := make([]byte, len("HTTP/"))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fmt.Errorf("read HTTP probe reply: %w", err)
	}
	if !bytes.Equal(reply, []byte("HTTP/")) {
		return fmt.Errorf("unexpected HTTP probe reply %q", reply)
	}
	return nil
}

// probeFor picks the readiness probe for a pool: FastCGI for php-fpm pools,
// HTTP for every other unix-socket runtime.
func probeFor(version *VersionDef) readinessProbe {
	if version != nil && version.ConfigTemplate == phpFPMPoolTemplate {
		return fastCGIProbe
	}
	return httpProbe
}

// waitForPool waits until the runtime behind socketPath answers probe or
// timeout passes, then requires socketPath to still be the pool's listener.
// An attempt that ends early (the runtime closed the connection, for example
// while restarting) is retried; one that is still unanswered waits on, since
// the connection stays queued until the runtime accepts it.
func waitForPool(ctx context.Context, socketPath string, timeout time.Duration, probe readinessProbe, listener *poolListener) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var lastErr error
	for {
		lastErr = probeOnce(waitCtx, socketPath, probe)
		if lastErr == nil {
			return listener.verify(socketPath)
		}
		retry := time.NewTimer(250 * time.Millisecond)
		select {
		case <-retry.C:
		case <-waitCtx.Done():
			retry.Stop()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("wait for socket %s: %w", socketPath, ctxErr)
			}
			return fmt.Errorf("socket %s not ready after %s: %w", socketPath, timeout, lastErr)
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
