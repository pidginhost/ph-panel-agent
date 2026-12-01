package draftimap

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewProductionDialer_DefaultsAreApplied(t *testing.T) {
	d, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return []byte("pw"), nil }),
		TLSServerName: "mail.example.com",
	})
	require.NoError(t, err)
	assert.Equal(t, "localhost", d.cfg.Host)
	assert.Equal(t, 993, d.cfg.Port)
	assert.Equal(t, defaultMasterUsername, d.cfg.MasterUser)
	assert.Equal(t, defaultIMAPTimeout, d.cfg.Timeout)
}

func TestNewProductionDialer_RejectsBadConfig(t *testing.T) {
	provider := MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return []byte("pw"), nil })
	cases := []struct {
		name string
		cfg  ProductionDialerConfig
	}{
		{"nil provider", ProductionDialerConfig{}},
		{"port out of range", ProductionDialerConfig{Provider: provider, Port: 99999}},
		{"timeout too short", ProductionDialerConfig{Provider: provider, Timeout: 100 * time.Millisecond}},
		{"timeout too long", ProductionDialerConfig{Provider: provider, Timeout: 5 * time.Minute}},
		{"master user contains separator", ProductionDialerConfig{Provider: provider, MasterUser: "bad*user", TLSServerName: "x"}},
		{"localhost without explicit server name", ProductionDialerConfig{Provider: provider, Host: "localhost"}},
		{"IP address without explicit server name", ProductionDialerConfig{Provider: provider, Host: "127.0.0.1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewProductionDialer(tc.cfg)
			assert.Error(t, err)
		})
	}
}

func TestNewProductionDialer_FailsOnMissingRootCA(t *testing.T) {
	_, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return []byte("pw"), nil }),
		TLSServerName: "mail.example.com",
		RootCAFile:    filepath.Join(t.TempDir(), "absent.pem"),
	})
	assert.Error(t, err)
}

func TestDial_RejectsStarBearingMailbox(t *testing.T) {
	d, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return []byte("pw"), nil }),
		TLSServerName: "mail.example.com",
	})
	require.NoError(t, err)
	_, err = d.Dial(context.Background(), "alice*admin@example.com")
	assert.ErrorIs(t, err, ErrBadInput)
}

func TestDial_PropagatesProviderError(t *testing.T) {
	provErr := errors.New("state read failed")
	d, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return nil, provErr }),
		TLSServerName: "mail.example.com",
	})
	require.NoError(t, err)
	_, err = d.Dial(context.Background(), "alice@example.com")
	require.Error(t, err)
	assert.ErrorIs(t, err, provErr)
	assert.NotContains(t, err.Error(), "secret")
}

func TestDial_EmptyPasswordReturnsBadCredential(t *testing.T) {
	d, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return nil, nil }),
		TLSServerName: "mail.example.com",
	})
	require.NoError(t, err)
	_, err = d.Dial(context.Background(), "alice@example.com")
	assert.ErrorIs(t, err, ErrBadMasterCredential)
}

func TestDial_TCPDialFailureWrappedWithoutPassword(t *testing.T) {
	const sentinelPassword = "supersecret-master-password"
	d, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return []byte(sentinelPassword), nil }),
		TLSServerName: "mail.example.com",
		dialer: func(_ context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("dial blocked")
		},
	})
	require.NoError(t, err)
	_, err = d.Dial(context.Background(), "alice@example.com")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), sentinelPassword)
}

func TestDial_CustomDialerIsWrappedWithTLSAndCreatesDrafts(t *testing.T) {
	const (
		serverName = "mail.example.com"
		mailbox    = "alice@example.com"
		password   = "master-secret"
	)
	testDialer, caFile := startTestIMAPTLSServer(t, serverName, map[string]string{
		mailbox + "*" + defaultMasterUsername: password,
	})
	const (
		host = "127.0.0.1"
		port = 1993
	)
	expectedAddr := net.JoinHostPort(host, "1993")

	var dialedAddr string
	d, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return []byte(password), nil }),
		Host:          host,
		Port:          port,
		TLSServerName: serverName,
		RootCAFile:    caFile,
		dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedAddr = addr
			return testDialer(ctx, network, addr)
		},
	})
	require.NoError(t, err)

	sess, err := d.Dial(context.Background(), mailbox)
	require.NoError(t, err)
	defer func() { require.NoError(t, sess.Close()) }()
	assert.Equal(t, expectedAddr, dialedAddr)

	uv, err := sess.UIDValidity(context.Background(), MailboxDrafts)
	require.NoError(t, err)
	assert.NotZero(t, uv)

	body := []byte("Subject: hello\r\n\r\nbody")
	uid, err := sess.Append(context.Background(), MailboxDrafts, body)
	require.NoError(t, err)
	assert.NotZero(t, uid)

	got, err := sess.Fetch(context.Background(), MailboxDrafts, uid)
	require.NoError(t, err)
	assert.Equal(t, body, got)
}

func TestProductionSession_MissingUIDReturnsErrNotFound(t *testing.T) {
	const (
		serverName = "mail.example.com"
		mailbox    = "alice@example.com"
		password   = "master-secret"
	)
	testDialer, caFile := startTestIMAPTLSServer(t, serverName, map[string]string{
		mailbox + "*" + defaultMasterUsername: password,
	})

	d, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return []byte(password), nil }),
		Host:          "127.0.0.1",
		Port:          1993,
		TLSServerName: serverName,
		RootCAFile:    caFile,
		dialer:        testDialer,
	})
	require.NoError(t, err)
	sess, err := d.Dial(context.Background(), mailbox)
	require.NoError(t, err)
	defer func() { require.NoError(t, sess.Close()) }()

	assert.ErrorIs(t, sess.MarkDeleted(context.Background(), MailboxDrafts, 4242), ErrNotFound)
	assert.ErrorIs(t, sess.Expunge(context.Background(), MailboxDrafts, 4242), ErrNotFound)
}

func TestIsLoginAuthFailure_Classifications(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"AUTHENTICATIONFAILED Invalid credentials", true},
		{"authentication failed", true},
		{"Login failed", true},
		{"Invalid credentials supplied", true},
		{"network error", false},
		{"i/o timeout", false},
	}
	for _, c := range cases {
		got := isLoginAuthFailure(errors.New(c.in))
		assert.Equal(t, c.want, got, "input=%q", c.in)
	}
	assert.False(t, isLoginAuthFailure(nil))
}

func TestIsNoSuchMailbox_Classifications(t *testing.T) {
	assert.True(t, isNoSuchMailbox(errors.New("[NONEXISTENT] Mailbox doesn't exist")))
	assert.True(t, isNoSuchMailbox(errors.New("Mailbox doesn't exist")))
	assert.True(t, isNoSuchMailbox(errors.New("no such mailbox: Drafts")))
	assert.True(t, isNoSuchMailbox(errors.New("Mailbox does not exist")))
	assert.False(t, isNoSuchMailbox(errors.New("permission denied")))
	assert.False(t, isNoSuchMailbox(nil))
}

func TestIsMailboxAlreadyExists_Classifications(t *testing.T) {
	assert.True(t, isMailboxAlreadyExists(errors.New("[ALREADYEXISTS] Mailbox already exists")))
	assert.True(t, isMailboxAlreadyExists(errors.New("mailbox exists")))
	assert.False(t, isMailboxAlreadyExists(errors.New("permission denied")))
	assert.False(t, isMailboxAlreadyExists(nil))
}

func TestRequiresExplicitServerName(t *testing.T) {
	assert.True(t, requiresExplicitServerName("localhost"))
	assert.True(t, requiresExplicitServerName("LOCALHOST"))
	assert.True(t, requiresExplicitServerName("127.0.0.1"))
	assert.True(t, requiresExplicitServerName("::1"))
	assert.False(t, requiresExplicitServerName("mail.example.com"))
	assert.False(t, requiresExplicitServerName(""))
}

func TestZeroBytes_OverwritesSlice(t *testing.T) {
	b := []byte("password")
	zeroBytes(b)
	for i, c := range b {
		assert.Zerof(t, c, "byte %d not zero", i)
	}
}

func TestMasterPasswordProviderFunc_NilSafe(t *testing.T) {
	var fn MasterPasswordProviderFunc
	_, err := fn.LoadPassword(context.Background())
	assert.Error(t, err)
}

// TestDial_RedactsPasswordInDialError exercises the regex-style
// guarantee that the dial error never includes the master password.
// Belt-and-braces alongside TestDial_TCPDialFailureWrappedWithoutPassword.
func TestDial_RedactsPasswordInDialError(t *testing.T) {
	const sentinel = "VeryLongSentinelTokenThatCouldBeAPassword12345"
	d, err := NewProductionDialer(ProductionDialerConfig{
		Provider:      MasterPasswordProviderFunc(func(context.Context) ([]byte, error) { return []byte(sentinel), nil }),
		TLSServerName: "mail.example.com",
		dialer: func(_ context.Context, _, addr string) (net.Conn, error) {
			return nil, errors.New("simulated failure dialing " + addr)
		},
	})
	require.NoError(t, err)
	_, err = d.Dial(context.Background(), "alice@example.com")
	require.Error(t, err)
	assert.False(t, strings.Contains(err.Error(), sentinel), "error must not embed master password: %s", err)
}

func startTestIMAPTLSServer(t *testing.T, serverName string, users map[string]string) (dialer func(context.Context, string, string) (net.Conn, error), caFile string) {
	t.Helper()
	cert, caPEM := testTLSCertificate(t, serverName)
	memServer := imapmemserver.New()
	for username, password := range users {
		memServer.AddUser(imapmemserver.NewUser(username, password))
	}
	server := imapserver.New(&imapserver.Options{
		NewSession: func(*imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			return memServer.NewSession(), nil, nil
		},
		Caps: imap.CapSet{
			imap.CapIMAP4rev1: {},
			imap.CapUIDPlus:   {},
		},
	})
	ln := newPipeListener()
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	done := make(chan error, 1)
	go func() { done <- server.Serve(tlsLn) }()
	t.Cleanup(func() {
		require.NoError(t, server.Close())
		require.NoError(t, <-done)
	})

	caFile = filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile, caPEM, 0o600))
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return ln.Dial(ctx)
	}, caFile
}

func testTLSCertificate(t *testing.T, serverName string) (tls.Certificate, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: serverName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{serverName},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return cert, certPEM
}

type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns: make(chan net.Conn),
		done:  make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() {
		close(l.done)
	})
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return pipeAddr("imap-test")
}

func (l *pipeListener) Dial(ctx context.Context) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	select {
	case l.conns <- serverConn:
		return clientConn, nil
	case <-l.done:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	}
}

type pipeAddr string

func (p pipeAddr) Network() string { return "pipe" }
func (p pipeAddr) String() string  { return string(p) }
