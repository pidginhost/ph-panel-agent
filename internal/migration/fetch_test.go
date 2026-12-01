package migration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// ftpsFake speaks just enough of RFC 959 plus explicit TLS for the fetcher to
// run its real protocol path: greeting, AUTH TLS, login, FEAT, SIZE, EPSV and
// RETR. A stubbed client would prove nothing about the transport, which is the
// only thing this file is testing.
type ftpsFake struct {
	cert tls.Certificate
	user string
	pass string
	// files is keyed by the exact name the client sends to RETR.
	files map[string][]byte
	// truncateAt, when positive, stops RETR after that many bytes and answers
	// 426 on the control connection: a source that dies mid-transfer closes
	// the data connection cleanly, so only the control reply tells the client
	// the archive is short.
	truncateAt int
	// stall, when non-nil, holds RETR open after stallAt bytes until the
	// channel closes: a source that keeps the socket alive and sends nothing.
	stall   chan struct{}
	stallAt int
}

func (f *ftpsFake) start(t *testing.T) (host string, port int) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go f.serve(conn)
		}
	}()

	addr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)
	return "127.0.0.1", addr.Port
}

func (f *ftpsFake) tlsConfig() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{f.cert}, MinVersion: tls.VersionTLS12}
}

func (f *ftpsFake) serve(raw net.Conn) {
	defer func() { _ = raw.Close() }()

	ctrl := textproto.NewConn(raw)
	reply := func(format string, args ...any) bool {
		return ctrl.PrintfLine(format, args...) == nil
	}
	if !reply("220 phpanel migration test source") {
		return
	}

	var dataLn net.Listener
	defer func() {
		if dataLn != nil {
			_ = dataLn.Close()
		}
	}()

	for {
		line, err := ctrl.ReadLine()
		if err != nil {
			return
		}
		cmd, arg, _ := strings.Cut(line, " ")

		switch strings.ToUpper(cmd) {
		case "AUTH":
			if !reply("234 AUTH TLS ok") {
				return
			}
			upgraded := tls.Server(raw, f.tlsConfig())
			if err := upgraded.Handshake(); err != nil {
				return
			}
			raw = upgraded
			ctrl = textproto.NewConn(upgraded)

		case "USER":
			if arg != f.user {
				reply("530 rejected") //nolint:errcheck // the loop exits on the next read
				continue
			}
			if !reply("331 password required") {
				return
			}

		case "PASS":
			if arg != f.pass {
				reply("530 rejected") //nolint:errcheck // the loop exits on the next read
				continue
			}
			if !reply("230 logged in") {
				return
			}

		case "FEAT":
			if ctrl.PrintfLine("211-Features:") != nil ||
				ctrl.PrintfLine(" SIZE") != nil ||
				ctrl.PrintfLine("211 End") != nil {
				return
			}

		case "TYPE", "PBSZ", "PROT":
			if !reply("200 ok") {
				return
			}

		case "SIZE":
			body, ok := f.files[arg]
			if !ok {
				reply("550 no such file") //nolint:errcheck // the loop exits on the next read
				continue
			}
			if !reply("213 %d", len(body)) {
				return
			}

		case "EPSV":
			if dataLn != nil {
				_ = dataLn.Close()
			}
			listener, listenErr := net.Listen("tcp", "127.0.0.1:0")
			if listenErr != nil {
				reply("425 cannot open data connection") //nolint:errcheck // the loop exits on the next read
				continue
			}
			dataLn = listener
			addr, ok := listener.Addr().(*net.TCPAddr)
			if !ok {
				return
			}
			if !reply("229 Entering Extended Passive Mode (|||%d|)", addr.Port) {
				return
			}

		case "RETR":
			if !f.retr(reply, &dataLn, arg) {
				return
			}

		case "QUIT":
			reply("221 goodbye") //nolint:errcheck // closing anyway
			return

		default:
			if !reply("500 unknown command") {
				return
			}
		}
	}
}

func (f *ftpsFake) retr(reply func(string, ...any) bool, dataLn *net.Listener, name string) bool {
	body, ok := f.files[name]
	if !ok {
		return reply("550 no such file")
	}
	if *dataLn == nil {
		return reply("425 no data connection")
	}
	if !reply("150 opening binary mode data connection") {
		return false
	}

	conn, err := (*dataLn).Accept()
	_ = (*dataLn).Close()
	*dataLn = nil
	if err != nil {
		return reply("425 data connection failed")
	}

	// PROT P is always negotiated by the fetcher, so the data channel is TLS.
	data := tls.Server(conn, f.tlsConfig())
	if f.stall != nil {
		if f.stallAt > 0 && f.stallAt < len(body) {
			_, _ = data.Write(body[:f.stallAt])
		}
		<-f.stall
		_ = data.Close()
		return reply("426 transfer aborted")
	}

	out, truncated := body, false
	if f.truncateAt > 0 && f.truncateAt < len(body) {
		out, truncated = body[:f.truncateAt], true
	}
	_, writeErr := data.Write(out)
	_ = data.Close()

	if truncated || writeErr != nil {
		return reply("426 transfer aborted")
	}
	return reply("226 transfer complete")
}

func fakeSourceCert(t *testing.T) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "migration-test-source"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

const (
	testFTPUser = "migrate_9f3a@example.test"
	testFTPPass = "correct-horse-battery-staple"
)

func TestFetchWritesExactlySourceBytes(t *testing.T) {
	body := bytes.Repeat([]byte("phpanel cpanel archive payload\n"), 4096)
	fake := &ftpsFake{
		cert:  fakeSourceCert(t),
		user:  testFTPUser,
		pass:  testFTPPass,
		files: map[string][]byte{"backup-09.05.2026_10-00-00_example.tar.gz": body},
	}
	host, port := fake.start(t)

	// Debug level, because the credential must not reach any level.
	var logs bytes.Buffer
	fetcher := NewFTPSFetcher(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	var got bytes.Buffer
	n, err := fetcher.Fetch(context.Background(), FetchSource{
		Host:       host,
		Port:       port,
		Username:   testFTPUser,
		Password:   testFTPPass,
		RemoteName: "backup-09.05.2026_10-00-00_example.tar.gz",
		// The fake serves a self-signed certificate; the live source's is
		// publicly issued and is verified by the default path exercised in
		// TestFetchVerifiesSourceCertificateByDefault.
		InsecureSkipVerify: true,
	}, &got)

	require.NoError(t, err)
	require.Equal(t, int64(len(body)), n)
	require.Equal(t, body, got.Bytes())
	require.NotContains(t, logs.String(), testFTPPass, "the minted credential must not reach the node's log at any level")
	require.NotContains(t, logs.String(), testFTPUser)
}

func TestFetchSurfacesTruncatedTransfer(t *testing.T) {
	body := bytes.Repeat([]byte("a"), 200_000)
	fake := &ftpsFake{
		cert:       fakeSourceCert(t),
		user:       testFTPUser,
		pass:       testFTPPass,
		files:      map[string][]byte{"backup.tar.gz": body},
		truncateAt: 4096,
	}
	host, port := fake.start(t)

	var got bytes.Buffer
	n, err := NewFTPSFetcher(nil).Fetch(context.Background(), FetchSource{
		Host:               host,
		Port:               port,
		Username:           testFTPUser,
		Password:           testFTPPass,
		RemoteName:         "backup.tar.gz",
		InsecureSkipVerify: true,
	}, &got)

	require.Error(t, err, "a source that dies mid-transfer closes the data connection cleanly; only the control reply says the archive is short")
	require.Less(t, n, int64(len(body)))
}

func TestFetchErrorNeverCarriesCredential(t *testing.T) {
	fake := &ftpsFake{
		cert:  fakeSourceCert(t),
		user:  testFTPUser,
		pass:  testFTPPass,
		files: map[string][]byte{"backup.tar.gz": []byte("payload")},
	}
	host, port := fake.start(t)

	var got bytes.Buffer
	_, err := NewFTPSFetcher(nil).Fetch(context.Background(), FetchSource{
		Host:               host,
		Port:               port,
		Username:           testFTPUser,
		Password:           "wrong-" + testFTPPass,
		RemoteName:         "backup.tar.gz",
		InsecureSkipVerify: true,
	}, &got)

	require.Error(t, err)
	require.NotContains(t, err.Error(), "wrong-"+testFTPPass, "the minted credential must never reach an error the panel logs")
	require.NotContains(t, err.Error(), testFTPUser)
	require.Empty(t, got.Bytes())
}

func TestFetchVerifiesSourceCertificateByDefault(t *testing.T) {
	fake := &ftpsFake{
		cert:  fakeSourceCert(t),
		user:  testFTPUser,
		pass:  testFTPPass,
		files: map[string][]byte{"backup.tar.gz": []byte("payload")},
	}
	host, port := fake.start(t)

	var got bytes.Buffer
	n, err := NewFTPSFetcher(nil).Fetch(context.Background(), FetchSource{
		Host:       host,
		Port:       port,
		Username:   testFTPUser,
		Password:   testFTPPass,
		RemoteName: "backup.tar.gz",
	}, &got)

	require.Error(t, err, "InsecureSkipVerify defaults to false, so an untrusted source certificate must fail closed")
	var verifyErr *tls.CertificateVerificationError
	require.ErrorAs(t, err, &verifyErr)
	require.Zero(t, n)
	require.Empty(t, got.Bytes())
}

func TestFetchRejectsIncompleteSource(t *testing.T) {
	for name, src := range map[string]FetchSource{
		"no host":        {Port: 21, Username: "u", Password: "p", RemoteName: "a.tar.gz"},
		"no port":        {Host: "h", Username: "u", Password: "p", RemoteName: "a.tar.gz"},
		"port too large": {Host: "h", Port: 70000, Username: "u", Password: "p", RemoteName: "a.tar.gz"},
		"no username":    {Host: "h", Port: 21, Password: "p", RemoteName: "a.tar.gz"},
		"no password":    {Host: "h", Port: 21, Username: "u", RemoteName: "a.tar.gz"},
		"no remote name": {Host: "h", Port: 21, Username: "u", Password: "p"},
		"newline in credential": {
			Host: "h", Port: 21, Username: "u\r\nQUIT", Password: "p", RemoteName: "a.tar.gz",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var got bytes.Buffer
			n, err := NewFTPSFetcher(nil).Fetch(context.Background(), src, &got)
			require.Error(t, err)
			require.Zero(t, n)
			require.Empty(t, got.Bytes())
		})
	}
}

func TestFetchGivesUpOnASilentSource(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	// Accept the connection and then say nothing at all. A source that answers
	// the TCP handshake and stalls must fail the job rather than hold the RPC
	// open for good.
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close() //nolint:errcheck
		<-done
	}()

	addr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)

	fetcher := NewFTPSFetcher(nil)
	fetcher.controlTimeout = 200 * time.Millisecond

	var got bytes.Buffer
	start := time.Now()
	n, err := fetcher.Fetch(context.Background(), FetchSource{
		Host:               "127.0.0.1",
		Port:               addr.Port,
		Username:           testFTPUser,
		Password:           testFTPPass,
		RemoteName:         "backup.tar.gz",
		InsecureSkipVerify: true,
	}, &got)

	require.Error(t, err)
	require.Zero(t, n)
	require.Less(t, time.Since(start), 30*time.Second)
}

// countingWriter closes drained once it has taken want bytes, so a test can
// wait until the copy has consumed everything the source sent and is genuinely
// blocked in a read, rather than racing the copying goroutine on a buffer.
type countingWriter struct {
	want    int
	drained chan struct{}
	once    sync.Once

	mu sync.Mutex
	n  int
}

func (c *countingWriter) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.n += len(b)
	reached := c.n >= c.want
	c.mu.Unlock()
	if reached {
		c.once.Do(func() { close(c.drained) })
	}
	return len(b), nil
}

func TestFetchAbortsWhenTheContextIsCancelled(t *testing.T) {
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })

	const sent = 64 * 1024
	fake := &ftpsFake{
		cert:    fakeSourceCert(t),
		user:    testFTPUser,
		pass:    testFTPPass,
		files:   map[string][]byte{"backup.tar.gz": bytes.Repeat([]byte("a"), 4_000_000)},
		stall:   stall,
		stallAt: sent,
	}
	host, port := fake.start(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	w := &countingWriter{want: sent, drained: make(chan struct{})}
	errCh := make(chan error, 1)
	go func() {
		_, err := NewFTPSFetcher(nil).Fetch(ctx, FetchSource{
			Host:               host,
			Port:               port,
			Username:           testFTPUser,
			Password:           testFTPPass,
			RemoteName:         "backup.tar.gz",
			InsecureSkipVerify: true,
		}, w)
		errCh <- err
	}()

	select {
	case <-w.drained:
	case <-time.After(20 * time.Second):
		t.Fatal("the transfer never delivered the bytes the source sent")
	}

	// Everything the source sent has been consumed, so the copy is blocked in
	// a read the source will never answer. Only the deadline the context watch
	// sets can end that read; the idle timeout is ten minutes away.
	cancel()

	select {
	case err := <-errCh:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(20 * time.Second):
		t.Fatal("cancelling the context did not stop the fetch")
	}
}

func TestFetchGivesUpOnAStalledTransfer(t *testing.T) {
	stall := make(chan struct{})
	t.Cleanup(func() { close(stall) })

	fake := &ftpsFake{
		cert:  fakeSourceCert(t),
		user:  testFTPUser,
		pass:  testFTPPass,
		files: map[string][]byte{"backup.tar.gz": bytes.Repeat([]byte("a"), 4_000_000)},
		// Accept the data connection and then send nothing at all. TCP
		// keepalive never notices this: the socket is alive, the ftpd is not.
		stall: stall,
	}
	host, port := fake.start(t)

	fetcher := NewFTPSFetcher(nil)
	fetcher.dataIdleTimeout = 200 * time.Millisecond
	// A source stalled badly enough to abandon its data connection has usually
	// stopped answering on the control connection too, so the transfer-complete
	// read after the aborted copy costs the control timeout as well. Both are
	// bounded; shorten both so the test does not pay the real ones.
	fetcher.controlTimeout = 500 * time.Millisecond

	var got bytes.Buffer
	start := time.Now()
	_, err := fetcher.Fetch(context.Background(), FetchSource{
		Host:               host,
		Port:               port,
		Username:           testFTPUser,
		Password:           testFTPPass,
		RemoteName:         "backup.tar.gz",
		InsecureSkipVerify: true,
	}, &got)

	require.Error(t, err, "an idle data connection must not hold the fetch open")
	require.NotErrorIs(t, err, context.Canceled, "this is the idle bound, not cancellation")
	require.Less(t, time.Since(start), 30*time.Second)
}

func TestTimeoutConnRefusesToStartOnceTheContextIsDone(t *testing.T) {
	// The context watch only unblocks a read that is already in flight. This
	// guard is the other half: it stops the next read from starting, so a
	// cancellation that lands between two reads is not lost.
	server, client := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	t.Cleanup(func() { _ = client.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	conn := &timeoutConn{Conn: client, ctx: ctx, timeout: time.Hour}
	cancel()

	_, err := conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, context.Canceled)

	_, err = conn.Write([]byte("x"))
	require.ErrorIs(t, err, context.Canceled)
}

// stubFetcher stands in for the transport so the StageArchive tests exercise
// the slot lifecycle and its failure cleanup without a source to dial.
type stubFetcher struct {
	body []byte
	err  error
	seen FetchSource
}

func (s *stubFetcher) Fetch(_ context.Context, src FetchSource, w io.Writer) (int64, error) {
	s.seen = src
	n, writeErr := w.Write(s.body)
	if writeErr != nil {
		return int64(n), writeErr
	}
	return int64(n), s.err
}

func TestStageArchiveRejectsEmptyTenant(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Fetcher: &stubFetcher{body: []byte("payload")}})

	_, err := svc.StageArchive(context.Background(), &agentv1.StageArchiveRequest{
		SourceHost:  "cpanel.example.test",
		SourcePort:  21,
		FtpUsername: testFTPUser,
		FtpPassword: testFTPPass,
		RemoteName:  "backup.tar.gz",
	})

	require.Error(t, err, "an empty tenant would make ApplyData's slot/tenant guard vacuous")
	require.Contains(t, err.Error(), "tenant")

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries, "a rejected request must leave no slot behind")
}

func TestStageArchiveStoresFetchedArchive(t *testing.T) {
	body := bytes.Repeat([]byte("cpmove"), 1024)
	fetcher := &stubFetcher{body: body}

	var logs bytes.Buffer
	svc := NewService(Deps{
		StagingRoot: t.TempDir(),
		Logger:      slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Fetcher:     fetcher,
	})

	before := time.Now()
	resp, err := svc.StageArchive(context.Background(), &agentv1.StageArchiveRequest{
		TenantId:           "tenant-7",
		SourceHost:         "cluster6.example.test",
		SourcePort:         21,
		FtpUsername:        testFTPUser,
		FtpPassword:        testFTPPass,
		RemoteName:         "backup-09.05.2026_10-00-00_example.tar.gz",
		InsecureSkipVerify: true,
	})
	require.NoError(t, err)

	require.NotEmpty(t, resp.GetStagingId())
	require.Equal(t, uint64(len(body)), resp.GetArchiveBytes())
	require.True(t, resp.GetExpiresAt().AsTime().After(before), "a slot must expire in the future")

	require.Equal(t, FetchSource{
		Host:               "cluster6.example.test",
		Port:               21,
		Username:           testFTPUser,
		Password:           testFTPPass,
		RemoteName:         "backup-09.05.2026_10-00-00_example.tar.gz",
		InsecureSkipVerify: true,
	}, fetcher.seen)

	slot, err := svc.staging.Get(resp.GetStagingId())
	require.NoError(t, err)
	require.Equal(t, "tenant-7", slot.TenantID)
	require.Equal(t, "cluster6.example.test", slot.SourceHost)

	staged, err := os.ReadFile(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, body, staged)

	info, err := os.Stat(slot.ArchivePath())
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm(),
		"a staged archive holds another account's whole home; it must not be group or world readable")

	status, err := svc.GetStagingStatus(context.Background(), &agentv1.GetStagingStatusRequest{StagingId: resp.GetStagingId()})
	require.NoError(t, err)
	require.True(t, status.GetArchivePresent())
	require.Equal(t, uint64(len(body)), status.GetArchiveBytes())

	require.NotContains(t, logs.String(), testFTPPass, "the minted credential must not reach the node's log at any level")
	require.NotContains(t, logs.String(), testFTPUser)
}

func TestStageArchiveDiscardsPartialArchiveOnFailure(t *testing.T) {
	root := t.TempDir()
	fetcher := &stubFetcher{body: []byte("half an archive"), err: errors.New("source closed the data connection")}
	svc := NewService(Deps{StagingRoot: root, Fetcher: fetcher})

	resp, err := svc.StageArchive(context.Background(), &agentv1.StageArchiveRequest{
		TenantId:    "tenant-7",
		SourceHost:  "cluster6.example.test",
		SourcePort:  21,
		FtpUsername: testFTPUser,
		FtpPassword: testFTPPass,
		RemoteName:  "backup.tar.gz",
	})

	require.Error(t, err)
	require.Nil(t, resp)
	require.NotContains(t, err.Error(), testFTPPass)

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries,
		"a half-written archive is not a resumable state; the retry must start from an empty slot")
}

// negativeFetcher reports a byte count no writer could have produced. The
// response field is unsigned, so a count below zero would arrive at the panel
// as an enormous archive rather than as the failure it is.
type negativeFetcher struct{}

func (negativeFetcher) Fetch(context.Context, FetchSource, io.Writer) (int64, error) {
	return -1, nil
}

func TestStageArchiveRejectsNegativeFetchCount(t *testing.T) {
	root := t.TempDir()
	svc := NewService(Deps{StagingRoot: root, Fetcher: negativeFetcher{}})

	resp, err := svc.StageArchive(context.Background(), &agentv1.StageArchiveRequest{
		TenantId:    "tenant-7",
		SourceHost:  "cluster6.example.test",
		SourcePort:  21,
		FtpUsername: testFTPUser,
		FtpPassword: testFTPPass,
		RemoteName:  "backup.tar.gz",
	})

	require.Error(t, err)
	require.Nil(t, resp)

	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.Empty(t, entries)
}
