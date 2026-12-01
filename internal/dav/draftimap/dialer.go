package draftimap

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
)

// MasterPasswordProvider is the narrow surface the production
// Dialer needs from the master credential provisioner. The provider
// returns the Dovecot master user's plaintext password on each call
// so a rotation via `phpanel-agent-tool rotate-dovecot-master`
// becomes effective on the next IMAP session without restarting the
// agent.
//
// The returned slice MUST NOT be logged or wrapped into an error
// message; the dialer's error paths use sentinel values that carry
// no credential material.
type MasterPasswordProvider interface {
	LoadPassword(ctx context.Context) ([]byte, error)
}

// MasterPasswordProviderFunc adapts a function to the
// MasterPasswordProvider interface.
type MasterPasswordProviderFunc func(ctx context.Context) ([]byte, error)

// LoadPassword implements MasterPasswordProvider.
func (f MasterPasswordProviderFunc) LoadPassword(ctx context.Context) ([]byte, error) {
	if f == nil {
		return nil, errors.New("draftimap: nil master password provider")
	}
	return f(ctx)
}

// ErrBadMasterCredential is returned by Dial when Dovecot rejects
// the master user LOGIN. Distinct sentinel so the HTTP handler can
// surface `500 Internal Server Error` with a redacted body and not
// retry — the credential is wrong, not the network.
var ErrBadMasterCredential = errors.New("draftimap: dovecot rejected master credential")

// ErrDraftsFolderUnreachable is returned by Dial when the tenant's
// Drafts folder cannot be selected after one CREATE attempt. The
// caller logs and returns a 5xx; the wrapper does not retry.
var ErrDraftsFolderUnreachable = errors.New("draftimap: Drafts folder unreachable")

const (
	defaultIMAPPort       = 993
	defaultIMAPTimeout    = 10 * time.Second
	defaultMasterUsername = "phpanel-webmail"
)

// ProductionDialerConfig is the wiring bundle for the production
// Dialer. Construct via NewProductionDialer.
type ProductionDialerConfig struct {
	// Provider returns the master password on each Dial. Required.
	Provider MasterPasswordProvider

	// Host is the IMAP server host. Default localhost.
	Host string
	// Port is the IMAPS port. Default 993.
	Port int
	// MasterUser is the Dovecot master-user name. Default
	// "phpanel-webmail".
	MasterUser string
	// Timeout is the per-call dial + login budget. Default 10s.
	Timeout time.Duration

	// TLSServerName overrides the SNI/cert-name used for TLS.
	// Required when Host is "localhost" or an IP address and the
	// certificate uses a DNS SAN.
	TLSServerName string
	// RootCAFile contains the PEM bundle the dialer trusts. When
	// empty the system pool is used.
	RootCAFile string

	// dialer is the underlying TCP dialer; tests override it to
	// route to an in-memory listener. The ProductionDialer still
	// wraps the returned connection in TLS.
	dialer func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProductionDialer implements Dialer against a real Dovecot
// instance. The dialer holds no per-tenant state; the Wrapper looks
// up `state.TenantIdentity` and the manager keys per-tenant
// Wrappers.
type ProductionDialer struct {
	cfg    ProductionDialerConfig
	tlsCfg *tls.Config

	// mu guards the cached root CA pool so re-reading the cert
	// bundle on every Dial does not stat the file repeatedly.
	mu               sync.Mutex
	rootCAs          *x509.CertPool
	loadedRootBundle string // path the cached pool was built from
}

// NewProductionDialer builds the production Dialer. The returned
// value is safe for concurrent use.
func NewProductionDialer(cfg ProductionDialerConfig) (*ProductionDialer, error) {
	if cfg.Provider == nil {
		return nil, errors.New("draftimap: master password provider is required")
	}
	if cfg.Host == "" {
		cfg.Host = "localhost"
	}
	if cfg.Port == 0 {
		cfg.Port = defaultIMAPPort
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("draftimap: invalid imap port %d", cfg.Port)
	}
	if cfg.MasterUser == "" {
		cfg.MasterUser = defaultMasterUsername
	}
	if strings.ContainsAny(cfg.MasterUser, "\x00\r\n\t */\\:") {
		return nil, fmt.Errorf("draftimap: invalid master username")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultIMAPTimeout
	}
	if cfg.Timeout < time.Second || cfg.Timeout > time.Minute {
		return nil, fmt.Errorf("draftimap: timeout %s out of [1s, 1m]", cfg.Timeout)
	}
	if requiresExplicitServerName(cfg.Host) && cfg.TLSServerName == "" {
		return nil, fmt.Errorf("draftimap: TLSServerName is required when host is %q", cfg.Host)
	}

	d := &ProductionDialer{cfg: cfg}
	if err := d.refreshTLSConfig(); err != nil {
		return nil, err
	}
	return d, nil
}

// Dial implements draftimap.Dialer. The dialer never embeds the
// master password in any returned error.
func (d *ProductionDialer) Dial(ctx context.Context, mailbox string) (Session, error) {
	canonical, err := canonicalMailbox(mailbox)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadInput, err)
	}
	if strings.ContainsAny(canonical, "*") {
		// Defence in depth — canonicalMailbox already rejects `*`
		// but a future regression must fail closed because `*` is
		// the master-user separator in the LOGIN command body.
		return nil, fmt.Errorf("%w: mailbox must not contain '*'", ErrBadInput)
	}

	password, err := d.cfg.Provider.LoadPassword(ctx)
	if err != nil {
		return nil, fmt.Errorf("draftimap: load master password: %w", err)
	}
	if len(password) == 0 {
		return nil, ErrBadMasterCredential
	}
	defer zeroBytes(password)

	dialCtx, cancel := context.WithTimeout(ctx, d.cfg.Timeout)
	defer cancel()

	tlsCfg, err := d.tlsConfigForDial()
	if err != nil {
		return nil, err
	}

	conn, err := d.dial(dialCtx, "tcp", d.address(), tlsCfg)
	if err != nil {
		return nil, fmt.Errorf("draftimap: dial %s: %w", d.address(), err)
	}

	client := imapclient.New(conn, &imapclient.Options{})
	loginUser := canonical + "*" + d.cfg.MasterUser
	if err := client.Login(loginUser, string(password)).Wait(); err != nil {
		_ = client.Close()
		// Map auth failures to the sentinel without surfacing the
		// upstream error string (which can include `AUTHENTICATIONFAILED`
		// or similar but never the password itself).
		if isLoginAuthFailure(err) {
			return nil, ErrBadMasterCredential
		}
		return nil, fmt.Errorf("draftimap: login: %w", err)
	}

	folder := MailboxDrafts
	if err := selectOrCreateFolder(dialCtx, client, folder); err != nil {
		_ = client.Logout().Wait()
		_ = client.Close()
		return nil, err
	}

	return &productionSession{client: client, folder: folder}, nil
}

func (d *ProductionDialer) address() string {
	return net.JoinHostPort(d.cfg.Host, fmt.Sprintf("%d", d.cfg.Port))
}

func (d *ProductionDialer) tlsConfigForDial() (*tls.Config, error) {
	if d.cfg.RootCAFile == "" || d.rootCAs != nil && d.loadedRootBundle == d.cfg.RootCAFile {
		return d.tlsCfg.Clone(), nil
	}
	if err := d.refreshTLSConfig(); err != nil {
		return nil, err
	}
	return d.tlsCfg.Clone(), nil
}

func (d *ProductionDialer) refreshTLSConfig() error {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"imap"},
		ServerName: d.cfg.TLSServerName,
	}
	if tlsCfg.ServerName == "" {
		tlsCfg.ServerName = d.cfg.Host
	}
	if d.cfg.RootCAFile != "" {
		d.mu.Lock()
		defer d.mu.Unlock()
		pemBytes, err := os.ReadFile(d.cfg.RootCAFile)
		if err != nil {
			return fmt.Errorf("draftimap: read root CA %s: %w", d.cfg.RootCAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fmt.Errorf("draftimap: no certificates parsed from %s", d.cfg.RootCAFile)
		}
		d.rootCAs = pool
		d.loadedRootBundle = d.cfg.RootCAFile
		tlsCfg.RootCAs = pool
	}
	d.tlsCfg = tlsCfg
	return nil
}

func (d *ProductionDialer) dial(ctx context.Context, network, addr string, tlsCfg *tls.Config) (net.Conn, error) {
	dialer := d.cfg.dialer
	if dialer == nil {
		nd := &net.Dialer{}
		dialer = nd.DialContext
	}
	conn, err := dialer(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tlsConn := tls.Client(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

// productionSession implements Session against a single imapclient
// connection. Per-call dialing means every Save/Get/Delete/Index
// owns its own connection and Close() returns it to nowhere — the
// IMAP server tears down on Logout.
type productionSession struct {
	client *imapclient.Client
	folder string
	closed bool
	mu     sync.Mutex
}

func (s *productionSession) UIDValidity(_ context.Context, folder string) (uint32, error) {
	// SELECT was already issued during Dial; UIDVALIDITY is on the
	// mailbox status object. Re-SELECT only if the caller asked for
	// a different folder (the wrapper never does today).
	if folder != s.folder {
		if _, err := s.client.Select(folder, nil).Wait(); err != nil {
			return 0, fmt.Errorf("draftimap: select %s: %w", folder, err)
		}
		s.folder = folder
	}
	// imap.SelectData carries UIDValidity. Re-fetch via STATUS to
	// avoid relying on a cached value the client may have dropped.
	data, err := s.client.Status(folder, &imap.StatusOptions{UIDValidity: true}).Wait()
	if err != nil {
		return 0, fmt.Errorf("draftimap: status %s: %w", folder, err)
	}
	if data.UIDValidity == 0 {
		return 0, fmt.Errorf("draftimap: status %s did not return UIDValidity", folder)
	}
	return data.UIDValidity, nil
}

func (s *productionSession) Append(_ context.Context, folder string, body []byte) (uint32, error) {
	if folder != s.folder {
		if _, err := s.client.Select(folder, nil).Wait(); err != nil {
			return 0, fmt.Errorf("draftimap: select %s: %w", folder, err)
		}
		s.folder = folder
	}
	cmd := s.client.Append(folder, int64(len(body)), nil)
	if _, err := cmd.Write(body); err != nil {
		_ = cmd.Close()
		return 0, fmt.Errorf("draftimap: append write: %w", err)
	}
	if err := cmd.Close(); err != nil {
		return 0, fmt.Errorf("draftimap: append close: %w", err)
	}
	appendData, err := cmd.Wait()
	if err != nil {
		return 0, fmt.Errorf("draftimap: append wait: %w", err)
	}
	if appendData == nil || appendData.UID == 0 {
		return 0, fmt.Errorf("draftimap: append: server did not return UIDPLUS")
	}
	return uint32(appendData.UID), nil
}

func (s *productionSession) Fetch(_ context.Context, folder string, uid uint32) ([]byte, error) {
	if folder != s.folder {
		if _, err := s.client.Select(folder, nil).Wait(); err != nil {
			return nil, fmt.Errorf("draftimap: select %s: %w", folder, err)
		}
		s.folder = folder
	}
	seq := imap.UIDSetNum(imap.UID(uid))
	options := &imap.FetchOptions{
		BodySection: []*imap.FetchItemBodySection{{}},
	}
	fetchCmd := s.client.Fetch(seq, options)
	messages, err := fetchCmd.Collect()
	if err != nil {
		return nil, fmt.Errorf("draftimap: fetch: %w", err)
	}
	if len(messages) == 0 {
		return nil, ErrNotFound
	}
	for _, b := range messages[0].BodySection {
		return b.Bytes, nil
	}
	return nil, ErrNotFound
}

func (s *productionSession) MarkDeleted(_ context.Context, folder string, uid uint32) error {
	if folder != s.folder {
		if _, err := s.client.Select(folder, nil).Wait(); err != nil {
			return fmt.Errorf("draftimap: select %s: %w", folder, err)
		}
		s.folder = folder
	}
	seq := imap.UIDSetNum(imap.UID(uid))
	storeCmd := s.client.Store(seq, &imap.StoreFlags{
		Op:    imap.StoreFlagsAdd,
		Flags: []imap.Flag{imap.FlagDeleted},
	}, nil)
	messages, err := storeCmd.Collect()
	if err != nil {
		return fmt.Errorf("draftimap: store \\Deleted: %w", err)
	}
	if len(messages) == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *productionSession) Expunge(_ context.Context, folder string, uid uint32) error {
	if folder != s.folder {
		if _, err := s.client.Select(folder, nil).Wait(); err != nil {
			return fmt.Errorf("draftimap: select %s: %w", folder, err)
		}
		s.folder = folder
	}
	seq := imap.UIDSetNum(imap.UID(uid))
	expungeCmd := s.client.UIDExpunge(seq)
	expunged, err := expungeCmd.Collect()
	if err != nil {
		return fmt.Errorf("draftimap: UID EXPUNGE: %w", err)
	}
	if len(expunged) == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *productionSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	_ = s.client.Logout().Wait()
	return s.client.Close()
}

// selectOrCreateFolder selects the Drafts folder. If the folder is
// missing the dialer issues one CREATE + SELECT; any second failure
// is treated as ErrDraftsFolderUnreachable.
func selectOrCreateFolder(ctx context.Context, client *imapclient.Client, folder string) error {
	_, err := client.Select(folder, nil).Wait()
	if err == nil {
		return nil
	}
	if !isNoSuchMailbox(err) {
		return fmt.Errorf("draftimap: select %s: %w", folder, err)
	}
	if err := client.Create(folder, nil).Wait(); err != nil && !isMailboxAlreadyExists(err) {
		return fmt.Errorf("draftimap: create %s: %w", folder, err)
	}
	if _, err := client.Select(folder, nil).Wait(); err != nil {
		return fmt.Errorf("%w: %v", ErrDraftsFolderUnreachable, err)
	}
	_ = ctx // reserved for a future per-step context budget
	return nil
}

// isLoginAuthFailure classifies an IMAP LOGIN error as a credential
// rejection. emersion/go-imap surfaces these as `imap.Error` with a
// `Type` of NO; the response code may be AUTHENTICATIONFAILED.
func isLoginAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"authenticationfailed",
		"authentication failed",
		"login failed",
		"invalid credentials",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// isNoSuchMailbox detects the IMAP error a Dovecot server returns
// when SELECT references a missing folder. The wrapper exists so a
// fresh tenant whose Drafts folder Dovecot has not auto-created
// yet still succeeds on the first save.
func isNoSuchMailbox(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"no such mailbox",
		"mailbox doesn't exist",
		"mailbox does not exist",
		"nonexistent",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

func isMailboxAlreadyExists(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"alreadyexists",
		"already exists",
		"mailbox exists",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// requiresExplicitServerName returns true when the configured host
// is a numeric IP or the unqualified "localhost", both of which need
// an explicit TLSServerName so verification can match the cert SAN.
func requiresExplicitServerName(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if net.ParseIP(host) != nil {
		return true
	}
	return false
}

// zeroBytes overwrites s in place so the plaintext master password
// does not linger in the goroutine's heap snapshot longer than the
// Dial call.
func zeroBytes(s []byte) {
	for i := range s {
		s[i] = 0
	}
}
