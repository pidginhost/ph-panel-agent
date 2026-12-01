// Package migration: fetch.go pulls one cPanel account archive onto this node
// over FTP with explicit TLS. A cPanel API token cannot stream a tarball out
// of the source, but it can mint an FTP account, so the panel mints a
// short-lived one, this node dials out and pulls, and the panel revokes the
// credential as soon as the fetch reports back. Nothing here listens: the node
// never accepts an inbound transfer, so there is no per-job system account and
// no shell on the destination.
package migration

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jlaffaye/ftp"
)

const (
	// fetchDialTimeout bounds the TCP connect to the source.
	fetchDialTimeout = 30 * time.Second
	// fetchControlTimeout bounds one read or write on the control connection.
	// The transfer itself legitimately runs for hours, but no command exchange
	// does, so a source that accepts the connection and then stops answering
	// fails the job instead of holding the RPC open for good.
	fetchControlTimeout = 2 * time.Minute
	// fetchDataIdleTimeout bounds one read or write on a data connection. It is
	// an idle bound, not a transfer budget: the deadline is refreshed before
	// every operation, so an archive that takes hours at any throughput is
	// untouched, while a source that keeps the socket alive and sends nothing
	// stops holding a goroutine and a file descriptor. TCP keepalive does not
	// cover this -- a hung ftpd still answers keepalives.
	fetchDataIdleTimeout = 10 * time.Minute
)

// ArchiveFetcher retrieves one remote archive into w. Implementations dial
// outward only; nothing in this design listens.
type ArchiveFetcher interface {
	Fetch(ctx context.Context, src FetchSource, w io.Writer) (int64, error)
}

// FetchSource is everything one fetch needs. Username and Password are the
// short-lived FTP credential the panel minted for this job with Ftp::add_ftp
// and revokes with Ftp::delete_ftp once the fetch reports back: they live in
// this struct for the duration of the call, and are never logged, never
// written to node disk and never placed in an error.
//
// The revoke MUST pass destroy=0. Ftp::add_ftp is called with homedir=/, which
// roots the credential at the source account's own home, and destroy=1 deletes
// the FTP account's home directory: a destroy=1 revoke erases the entire home
// of the live site being migrated, and nothing reports an error until the
// source account is gone.
type FetchSource struct {
	Host       string
	Port       int
	Username   string
	Password   string
	RemoteName string
	// InsecureSkipVerify turns off source certificate verification. It is a
	// per-job opt-out for a source whose certificate does not validate, and it
	// defaults to off: a migration carries an entire account, so the transport
	// fails closed unless the operator says otherwise.
	InsecureSkipVerify bool
}

func (src FetchSource) validate() error {
	switch {
	case src.Host == "":
		return errors.New("fetch source needs a host")
	case src.Port <= 0 || src.Port > 65535:
		return fmt.Errorf("fetch source port %d is out of range", src.Port)
	case src.RemoteName == "":
		return errors.New("fetch source needs a remote archive name")
	case src.Username == "":
		return errors.New("fetch source needs an ftp username")
	case src.Password == "":
		return errors.New("fetch source needs an ftp password")
	}
	// A line break in any of these would smuggle a second FTP command onto the
	// control connection. Refuse here rather than rely on the client library
	// noticing, and say which field is wrong without quoting its value.
	for field, value := range map[string]string{
		"ftp username":        src.Username,
		"ftp password":        src.Password,
		"remote archive name": src.RemoteName,
	} {
		if strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("%s contains a line break", field)
		}
	}
	return nil
}

// FTPSFetcher pulls an archive over FTP with explicit TLS (AUTH TLS), which is
// what the source offers: its inbound SSH and MySQL ports are filtered, and a
// token-authenticated HTTP download is refused by cPanel itself.
type FTPSFetcher struct {
	logger *slog.Logger
	// controlTimeout and dataIdleTimeout are fields rather than constants so a
	// test can shorten them and drive the stalled-source paths in
	// milliseconds instead of minutes.
	controlTimeout  time.Duration
	dataIdleTimeout time.Duration
}

func NewFTPSFetcher(logger *slog.Logger) *FTPSFetcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &FTPSFetcher{
		logger:          logger,
		controlTimeout:  fetchControlTimeout,
		dataIdleTimeout: fetchDataIdleTimeout,
	}
}

func (f *FTPSFetcher) Fetch(ctx context.Context, src FetchSource, w io.Writer) (int64, error) {
	if err := src.validate(); err != nil {
		return 0, err
	}
	addr := net.JoinHostPort(src.Host, strconv.Itoa(src.Port))

	// One config serves the control connection and every data connection, so
	// ServerName has to be set explicitly: a data connection is dialled by IP
	// and would otherwise have no name to verify the certificate against. The
	// session cache lets a data connection resume the control connection's TLS
	// session, which several FTP servers require before they accept it.
	tlsCfg := &tls.Config{
		ServerName:         src.Host,
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: tls.NewLRUClientSessionCache(4),
		// #nosec G402 -- explicit TLS is always required; verification is off only when the job asks for it, and the request field defaults to false
		InsecureSkipVerify: src.InsecureSkipVerify,
	}

	dialer := &net.Dialer{Timeout: fetchDialTimeout}
	isControl := true
	dial := func(network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if isControl {
			// The library upgrades this one itself once AUTH TLS is accepted.
			isControl = false
			return &timeoutConn{Conn: conn, ctx: ctx, timeout: f.controlTimeout}, nil
		}
		// PROT P is negotiated for every data connection, and taking over the
		// dial means taking over that wrap. The timeout wrapper goes under the
		// TLS layer so its deadlines land on the socket. The handshake is left
		// to the first read on purpose: proftpd and pure-ftpd stall when the
		// client handshakes before the transfer command has been acknowledged.
		return tls.Client(&timeoutConn{Conn: conn, ctx: ctx, timeout: f.dataIdleTimeout}, tlsCfg), nil
	}

	conn, err := ftp.Dial(addr,
		ftp.DialWithExplicitTLS(tlsCfg),
		ftp.DialWithDialFunc(dial),
		// Pin the safe passive behaviour rather than inherit it: a data
		// connection must go to the host the control connection is already
		// talking to. Trusting the address in the PASV reply would let a
		// hostile source point this agent's data channel at a third party.
		ftp.DialWithTrustPasvIP(false),
	)
	if err != nil {
		return 0, fmt.Errorf("dial ftps source %s: %w", addr, err)
	}
	defer func() {
		// Quit writes QUIT and closes without waiting for the goodbye, so it
		// cannot stall the caller.
		if err := conn.Quit(); err != nil {
			f.logger.Debug("ftps source did not accept quit", "source", addr, "error", err)
		}
	}()

	if err := conn.Login(src.Username, src.Password); err != nil {
		// This error reaches the panel, so it names the source and nothing
		// else. The TLS handshake is deferred to the first command, which
		// means a certificate the node does not trust also fails here.
		return 0, fmt.Errorf("ftps login at %s: %w", addr, err)
	}

	// SIZE is advisory: a source that does not answer it still transfers. When
	// it does answer, a short archive is caught even if the source went on to
	// report the transfer complete.
	expect := int64(-1)
	if size, err := conn.FileSize(src.RemoteName); err == nil {
		expect = size
	} else {
		f.logger.Debug("ftps source did not report an archive size",
			"source", addr, "archive", src.RemoteName, "error", err)
	}

	resp, err := conn.Retr(src.RemoteName)
	if err != nil {
		return 0, fmt.Errorf("ftps retrieve %q from %s: %w", src.RemoteName, addr, err)
	}
	// Cancellation reaches a read that is already blocked only through the data
	// connection's deadline; io.Copy has no other way to be interrupted. The
	// timeoutConn under this connection covers the other half by refusing to
	// start a read once ctx is done.
	stopCancelWatch := context.AfterFunc(ctx, func() { _ = resp.SetDeadline(time.Now()) })
	defer stopCancelWatch()

	n, copyErr := io.Copy(w, resp)
	// Close reads the transfer-complete reply off the control connection. A
	// source that dies mid-transfer closes the data connection cleanly, so
	// that reply is the only place a truncated archive shows up.
	closeErr := resp.Close()

	switch {
	case copyErr != nil:
		if ctxErr := ctx.Err(); ctxErr != nil {
			return n, fmt.Errorf("ftps read %q from %s: %w", src.RemoteName, addr, ctxErr)
		}
		return n, fmt.Errorf("ftps read %q from %s: %w", src.RemoteName, addr, copyErr)
	case closeErr != nil:
		return n, fmt.Errorf("ftps transfer of %q from %s did not complete: %w", src.RemoteName, addr, closeErr)
	case expect >= 0 && n != expect:
		return n, fmt.Errorf("ftps transfer of %q from %s delivered %d of %d bytes", src.RemoteName, addr, n, expect)
	}

	f.logger.Info("fetched cpanel archive from source",
		"source", addr, "archive", src.RemoteName, "bytes", n)
	return n, nil
}

// timeoutConn refreshes a deadline before every read and write so a stalled
// operation fails instead of blocking forever. Because the deadline is per
// operation rather than per connection, a long healthy transfer is untouched:
// only idleness trips it.
//
// It also refuses to start an operation once ctx is done. The context watch in
// Fetch unblocks whichever read is already in flight, and this check stops the
// next one from starting, so cancellation cannot be lost in the gap between
// two reads.
type timeoutConn struct {
	net.Conn
	ctx     context.Context
	timeout time.Duration
}

func (c *timeoutConn) Read(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.SetReadDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, fmt.Errorf("set read deadline: %w", err)
	}
	return c.Conn.Read(b)
}

func (c *timeoutConn) Write(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if err := c.SetWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, fmt.Errorf("set write deadline: %w", err)
	}
	return c.Conn.Write(b)
}
