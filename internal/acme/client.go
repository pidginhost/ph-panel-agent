package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	legoacme "github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
	"github.com/miekg/dns"
	"golang.org/x/net/idna"
	"golang.org/x/sys/unix"

	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const (
	accountBucket = "certs"
	accountKey    = "acme-account"
)

// lego stores recursive DNS-01 resolvers in a package-global default
// client. Keep its configuration and the issuance that consumes it in one
// critical section so clients with different resolver lists cannot race
// while a DNS-01 challenge is using that state.
var legoDNS01ResolverMu sync.Mutex

// Account holds the ACME account credentials.
type Account struct {
	Email           string
	RegistrationURI string
	PrivateKey      crypto.Signer
}

// legoUser implements lego's registration.User interface.
type legoUser struct {
	email string
	reg   *legoacme.ExtendedAccount
	key   crypto.Signer
}

func (u *legoUser) GetEmail() string                           { return u.email }
func (u *legoUser) GetRegistration() *legoacme.ExtendedAccount { return u.reg }
func (u *legoUser) GetPrivateKey() crypto.Signer               { return u.key }

// persistedAccount is the JSON-serializable form stored in bbolt.
type persistedAccount struct {
	Email           string `json:"email"`
	RegistrationURI string `json:"registration_uri"`
	PrivateKeyPEM   []byte `json:"private_key_pem"`
}

// AccountStore handles encrypted persistence of the ACME account in bbolt.
type AccountStore struct {
	store *state.Store
	enc   *state.Encryptor
}

// NewAccountStore returns an AccountStore.
func NewAccountStore(store *state.Store, enc *state.Encryptor) *AccountStore {
	return &AccountStore{store: store, enc: enc}
}

// Load returns the persisted account, or nil if none exists.
func (s *AccountStore) Load() (*Account, error) {
	data, err := s.store.Get(accountBucket, accountKey)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, nil
	}
	plaintext, err := s.enc.Open(data)
	if err != nil {
		return nil, fmt.Errorf("decrypt account: %w", err)
	}
	var pa persistedAccount
	if err := json.Unmarshal(plaintext, &pa); err != nil {
		return nil, fmt.Errorf("unmarshal account: %w", err)
	}
	block, _ := pem.Decode(pa.PrivateKeyPEM)
	if block == nil {
		return nil, fmt.Errorf("decode account key PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse account key: %w", err)
	}
	return &Account{
		Email:           pa.Email,
		RegistrationURI: pa.RegistrationURI,
		PrivateKey:      key,
	}, nil
}

// Save persists the account encrypted in bbolt.
func (s *AccountStore) Save(acc *Account) error {
	ecKey, ok := acc.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return fmt.Errorf("account key must be ECDSA")
	}
	keyDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		return fmt.Errorf("marshal account key: %w", err)
	}
	pa := persistedAccount{
		Email:           acc.Email,
		RegistrationURI: acc.RegistrationURI,
		PrivateKeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	}
	plaintext, err := json.Marshal(&pa)
	if err != nil {
		return fmt.Errorf("marshal account: %w", err)
	}
	ciphertext, err := s.enc.Seal(plaintext)
	if err != nil {
		return fmt.Errorf("encrypt account: %w", err)
	}
	return s.store.Set(accountBucket, accountKey, ciphertext)
}

// DiscardAccount deletes the sealed ACME account inside tx, for a state key
// reset after the data key that sealed it was lost. The next issuance
// registers a new account.
func DiscardAccount(tx *state.Tx) error {
	return tx.Delete(accountBucket, accountKey)
}

// CertIssuer abstracts ACME certificate issuance for testing.
type CertIssuer interface {
	Issue(ctx context.Context, domains []string, challengeType string, solver challenge.Provider) (cert, key []byte, err error)
}

// MockIssuer is a test double for CertIssuer.
type MockIssuer struct {
	CertPEM []byte
	KeyPEM  []byte
	Err     error
}

// Issue returns the pre-configured cert/key or error.
func (m *MockIssuer) Issue(_ context.Context, _ []string, _ string, _ challenge.Provider) ([]byte, []byte, error) {
	return m.CertPEM, m.KeyPEM, m.Err
}

// ErrNoAccountEmail reports an issuance attempted while no ACME account
// email is configured, locally or by the panel.
var ErrNoAccountEmail = errors.New("no ACME account email configured")

// Client wraps lego to provide ACME certificate issuance.
type Client struct {
	accountStore *AccountStore
	email        string
	// emailSource, when set, replaces email and is read on every use, so
	// an address the panel pushes later applies without a restart.
	emailSource     func() string
	caDir           string
	customDirectory bool
	// caRoots, when set, replaces the system roots for connections to the
	// CA, so a custom directory can use a private test CA.
	caRoots *x509.CertPool
	// recursiveNameservers is what lego resolves DNS-01 pre-checks
	// through. When recursiveNameserversConfigured is false, empty leaves
	// lego on the system resolver for compatibility with the old no-option
	// SetDNS01Provider call. Explicitly configuring an empty list disables
	// DNS-01 rather than falling back to that unsafe resolver path.
	recursiveNameservers           []string
	recursiveNameserversConfigured bool
	resolverMu                     sync.RWMutex
	// publishers, when set, is the DNS cluster's publisher set that local
	// Knot challenges must reach before validation.
	publishers publisherAddrs
	mu         sync.Mutex
}

// NewClient creates an ACME client. provider is "letsencrypt", "letsencrypt-staging", or "zerossl".
// "custom" needs NewCustomClient; given here it leaves the directory empty,
// so issuance fails instead of reaching a public CA.
func NewClient(accountStore *AccountStore, email, provider string) *Client {
	caDir := lego.DirectoryURLLetsEncrypt
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "letsencrypt-staging":
		caDir = lego.DirectoryURLLetsEncryptStaging
	case "zerossl":
		caDir = "https://acme.zerossl.com/v2/DV90"
	case "custom":
		caDir = ""
	}
	return &Client{
		accountStore: accountStore,
		email:        email,
		caDir:        caDir,
	}
}

// NewCustomClient creates an ACME client for the directory at dirURL.
// roots, when non-nil, is the only trust store for that CA.
func NewCustomClient(accountStore *AccountStore, email, dirURL string, roots *x509.CertPool) *Client {
	return &Client{
		accountStore:    accountStore,
		email:           email,
		caDir:           dirURL,
		customDirectory: true,
		caRoots:         roots,
	}
}

// LoadCARoots reads a PEM bundle of CA certificates.
func LoadCARoots(path string) (*x509.CertPool, error) {
	// Verify the opened object, not an earlier path lookup. Nonblocking open
	// prevents a bundle replaced with a FIFO from hanging startup.
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0) // #nosec G304 -- operator-configured ssl.acme.ca_bundle path
	if err != nil {
		return nil, fmt.Errorf("open CA bundle: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat CA bundle: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("CA bundle must be a regular file")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read CA bundle: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("CA bundle %s holds no PEM certificates", path)
	}
	return pool, nil
}

// legoConfig builds the lego configuration for this client's CA.
func (c *Client) legoConfig(user registration.User) *lego.Config {
	cfg := c.baseConfig(user)
	base := cfg.HTTPClient.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	cfg.HTTPClient.Transport = throttleTransport{base: base, client: c, email: user.GetEmail()}
	return cfg
}

func (c *Client) baseConfig(user registration.User) *lego.Config {
	if !c.customDirectory {
		cfg := lego.NewConfig(user)
		cfg.CADirURL = c.caDir
		return cfg
	}
	// lego.NewConfig reads LEGO_CA_* and can panic before its transport can
	// be replaced. Custom providers use only the configured roots and the
	// requested hostname, while retaining lego's request limits and timeouts.
	return &lego.Config{
		CADirURL: c.caDir,
		User:     user,
		Certificate: lego.CertificateConfig{
			Timeout:             30 * time.Second,
			OverallRequestLimit: certificate.DefaultOverallRequestLimit,
		},
		HTTPClient: &http.Client{
			Timeout: 2 * time.Minute,
			Transport: &http.Transport{
				Proxy:                 http.ProxyFromEnvironment,
				DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
				TLSHandshakeTimeout:   30 * time.Second,
				ResponseHeaderTimeout: 30 * time.Second,
				TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.caRoots},
			},
		},
	}
}

// WithEmailSource makes the client read its account email from source on
// every issuance instead of the fixed address given to NewClient. Call it
// before the client is shared.
func (c *Client) WithEmailSource(source func() string) *Client {
	c.emailSource = source
	return c
}

// Email returns the account email the next issuance uses.
func (c *Client) Email() string {
	if c.emailSource != nil {
		return c.emailSource()
	}
	return c.email
}

// Ready reports whether an account email is configured. Issue refuses with
// ErrNoAccountEmail until it is.
func (c *Client) Ready() bool {
	return c.Email() != ""
}

// WithRecursiveNameservers points lego's DNS-01 pre-check at explicit
// resolvers instead of the system one.
//
// lego's default pre-check discovers the zone's authoritative nameserver,
// then dials its hostname through the system resolver. That lookup reads
// /etc/hosts, where hostnamectl maps the machine's own FQDN to 127.0.1.1.
// A zone whose apex NS RRset names the host itself therefore sent the check
// to 127.0.1.1:53, which nothing listens on -- Knot binds the routable
// address. The options below instead require the expected TXT record at
// an explicit recursive resolver and skip the unsafe hostname dial.
//
// Entries may omit the port; :53 is assumed. Blank entries are dropped. An
// explicit list with no usable entries disables DNS-01, allowing callers to
// fail closed when upstream resolver discovery fails. Concurrent calls are
// safe and affect subsequent issuances, not one already in progress.
func (c *Client) WithRecursiveNameservers(servers []string) *Client {
	c.resolverMu.Lock()
	defer c.resolverMu.Unlock()

	c.recursiveNameservers = normalizeResolverAddrs(servers)
	c.recursiveNameserversConfigured = true
	return c
}

// normalizeResolverAddrs trims blanks and fills in the DNS port, which
// lego requires in host:port form.
func normalizeResolverAddrs(servers []string) []string {
	var out []string
	for _, raw := range servers {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
		}
		out = append(out, addr)
	}
	return out
}

// dns01Options returns the lego DNS-01 options for this client.
func (c *Client) dns01Options() []dns01.ChallengeOption {
	servers, _ := c.recursiveNameserverConfig()
	return dns01OptionsFor(context.Background(), servers, nil)
}

func (c *Client) recursiveNameserverConfig() ([]string, bool) {
	c.resolverMu.RLock()
	defer c.resolverMu.RUnlock()

	return append([]string(nil), c.recursiveNameservers...), c.recursiveNameserversConfigured
}

// dns01OptionsFor registers exactly one lego pre-check: a second
// WrapPreCheck would replace the first. publishers is nil except for local
// Knot challenges; without it and without servers lego keeps its default
// check, wrapped only when stop can end. Every check ends the wait once
// stop ends (stopWithAgent).
func dns01OptionsFor(stop context.Context, servers []string, publishers func() (uint64, []netip.Addr, bool, error)) []dns01.ChallengeOption {
	var check dns01.WrapPreCheckFunc
	switch {
	case publishers != nil:
		check = newDNS01PreCheck(servers, publishers, lookupTXTRecursive, exchangeDNS, time.Now)
	case len(servers) > 0:
		check = recursiveTXTPreCheck(servers, lookupTXTRecursive)
	case stop.Done() == nil:
		return nil
	default:
		check = func(ctx context.Context, _, fqdn, value string, legoCheck dns01.PreCheckFunc) (bool, error) {
			return legoCheck(ctx, fqdn, value)
		}
	}
	check = stopWithAgent(stop, check)
	if len(servers) == 0 {
		// lego's default check stays in force and the wrapper calls it.
		return []dns01.ChallengeOption{dns01.WrapPreCheck(check)}
	}
	return []dns01.ChallengeOption{
		dns01.DisableAuthoritativeNssPropagationRequirement(),
		dns01.DisableRecursiveNSsPropagationRequirement(),
		dns01.WrapPreCheck(check),
	}
}

// stopWithAgent ends a DNS-01 wait when stop (the agent's shutdown) ends.
// lego's wait loop ignores contexts, and Issue detaches lego's context from
// the caller, so the check itself cancels a round in flight and answers
// true with the cause: lego then stops polling, runs the challenge cleanup
// on its own bounded context and fails the order.
func stopWithAgent(stop context.Context, check dns01.WrapPreCheckFunc) dns01.WrapPreCheckFunc {
	return func(ctx context.Context, domain, fqdn, value string, legoCheck dns01.PreCheckFunc) (bool, error) {
		if stop.Err() != nil {
			return true, fmt.Errorf("DNS-01 wait for %s stopped: %w", fqdn, context.Cause(stop))
		}
		round, cancel := context.WithCancelCause(ctx)
		defer cancel(nil)
		unwatch := context.AfterFunc(stop, func() { cancel(context.Cause(stop)) })
		defer unwatch()
		ok, err := check(round, domain, fqdn, value, legoCheck)
		if stop.Err() != nil {
			return true, fmt.Errorf("DNS-01 wait for %s stopped: %w", fqdn, context.Cause(stop))
		}
		return ok, err
	}
}

// txtLookup resolves a TXT record through one resolver.
type txtLookup func(ctx context.Context, server, fqdn string) ([]string, error)

type dnsExchange func(ctx context.Context, network string, msg *dns.Msg, server string) (*dns.Msg, error)

type txtLookupResult struct {
	server  string
	records []string
	err     error
}

// recursiveTXTPreCheck replaces lego's propagation check.
//
// The query must request recursion: a resolver told not to recurse can only
// answer from its cache, so a challenge record written moments ago comes
// back SERVFAIL. Both 8.8.8.8 and 1.1.1.1 behave that way. lego v4 queried
// with RD=0. lego v5 recurses, but requires every resolver to return the
// record and stops at the first failure.
//
// The recursive resolvers are independent upstreams, so one positive answer
// is sufficient evidence that the record exists. Requiring every resolver
// would let one stale or unavailable entry block issuance indefinitely.
// Resolver failures remain retryable, but are returned so lego includes the
// last failure when its propagation timeout expires.
func recursiveTXTPreCheck(servers []string, lookup txtLookup) dns01.WrapPreCheckFunc {
	configurationErr := validateResolverAddrs(servers)

	return func(ctx context.Context, _, fqdn, value string, _ dns01.PreCheckFunc) (bool, error) {
		if configurationErr != nil {
			return true, fmt.Errorf("invalid recursive nameserver configuration: %w", configurationErr)
		}
		if len(servers) == 0 {
			return true, errors.New("no recursive nameservers configured")
		}

		ctx, cancel := context.WithTimeout(ctx, dnsPreCheckTimeout)
		defer cancel()

		results := make(chan txtLookupResult, len(servers))
		for _, server := range servers {
			go func() {
				records, err := lookup(ctx, server, fqdn)
				results <- txtLookupResult{server: server, records: records, err: err}
			}()
		}

		var failures []error
		for range servers {
			select {
			case result := <-results:
				if result.err != nil {
					failures = append(failures, fmt.Errorf("resolver %s: %w", result.server, result.err))
					continue
				}
				if slices.Contains(result.records, value) {
					return true, nil
				}
				failures = append(failures,
					fmt.Errorf("resolver %s did not return the expected TXT record for %s", result.server, fqdn))
			case <-ctx.Done():
				failures = append(failures, fmt.Errorf("probe deadline: %w", ctx.Err()))
				return false, fmt.Errorf("recursive TXT pre-check for %s: %w", fqdn, errors.Join(failures...))
			}
		}

		return false, fmt.Errorf("recursive TXT pre-check for %s: %w", fqdn, errors.Join(failures...))
	}
}

// dnsPreCheckTimeout bounds one propagation probe. lego invokes pre-checks
// synchronously and sleeps for its polling interval only after each returns,
// so slow probes cannot overlap or accumulate.
const dnsPreCheckTimeout = 5 * time.Second

// lookupTXTRecursive asks one resolver for a TXT set with recursion
// enabled, which is the whole point: the record has just been written and
// is not in any cache yet.
func lookupTXTRecursive(ctx context.Context, server, fqdn string) ([]string, error) {
	return lookupTXTRecursiveWithExchange(ctx, server, fqdn, exchangeDNS)
}

func lookupTXTRecursiveWithExchange(
	ctx context.Context,
	server string,
	fqdn string,
	exchange dnsExchange,
) ([]string, error) {
	msg := newRecursiveTXTQuery(fqdn)

	reply, err := exchange(ctx, "udp", msg, server)
	if err != nil {
		return nil, fmt.Errorf("exchange recursive TXT query over UDP: %w", err)
	}
	if reply != nil && reply.Truncated {
		reply, err = exchange(ctx, "tcp", msg, server)
		if err != nil {
			return nil, fmt.Errorf("exchange truncated recursive TXT query over TCP: %w", err)
		}
	}
	if reply == nil {
		return nil, fmt.Errorf("resolver %s returned an empty response for %s", server, fqdn)
	}
	if reply.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("resolver %s: %s for %s", server, dns.RcodeToString[reply.Rcode], fqdn)
	}

	return txtValues(reply), nil
}

func newRecursiveTXTQuery(fqdn string) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(fqdn), dns.TypeTXT)
	msg.SetEdns0(4096, false)
	msg.RecursionDesired = true
	return msg
}

func exchangeDNS(ctx context.Context, network string, msg *dns.Msg, server string) (*dns.Msg, error) {
	client := &dns.Client{Net: network, Timeout: dnsPreCheckTimeout}
	reply, _, err := client.ExchangeContext(ctx, msg, server)
	return reply, err
}

func txtValues(reply *dns.Msg) []string {
	var out []string
	for _, rr := range reply.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out
}

func validateResolverAddrs(servers []string) error {
	for _, server := range servers {
		host, port, err := net.SplitHostPort(server)
		if err != nil {
			return fmt.Errorf("%q: %w", server, err)
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return fmt.Errorf("%q: host must be an IP address: %w", server, err)
		}
		portNumber, err := strconv.ParseUint(port, 10, 16)
		if err != nil || portNumber == 0 {
			return fmt.Errorf("%q: port must be an integer from 1 to 65535", server)
		}
	}
	return nil
}

func lockLegoDNS01Resolver() func() {
	legoDNS01ResolverMu.Lock()
	return legoDNS01ResolverMu.Unlock
}

// useLegoDNS01Resolvers points lego's default DNS client, which follows
// challenge CNAMEs, at servers. Callers hold lockLegoDNS01Resolver.
func useLegoDNS01Resolvers(servers []string) {
	opts := dns01.NewOptions()
	opts.RecursiveNameservers = servers
	dns01.SetDefaultClient(dns01.NewClient(opts))
}

// Issue obtains a certificate for the given domains using the provided solver.
func (c *Client) Issue(ctx context.Context, domains []string, challengeType string, solver challenge.Provider) ([]byte, []byte, error) {
	if err := validateIssueDomains(domains); err != nil {
		return nil, nil, fmt.Errorf("validate certificate domains: %w", err)
	}
	email := c.Email()
	if email == "" {
		return nil, nil, ErrNoAccountEmail
	}

	// An issuance requested after shutdown contacts no CA.
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("issue certificate: %w", context.Cause(ctx))
	}
	// lego's CA requests run to their end once started: the DNS-01 wait is
	// the only long step, and it stops with the caller (stopWithAgent).
	// Callers do not count an issuance their shutdown cut short as a CA
	// failure.
	stop := ctx
	ctx = context.WithoutCancel(ctx)

	var dnsOptions []dns01.ChallengeOption
	var servers []string
	if challengeType == "dns-01" {
		var configured bool
		servers, configured = c.recursiveNameserverConfig()
		if configured && len(servers) == 0 {
			return nil, nil, fmt.Errorf("configure DNS-01: no usable recursive nameservers")
		}
		if err := validateResolverAddrs(servers); err != nil {
			return nil, nil, fmt.Errorf("configure DNS-01: invalid recursive nameserver: %w", err)
		}
		dnsOptions = dns01OptionsFor(stop, servers, c.publishersFor(solver))
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if challengeType == "dns-01" {
		unlock := lockLegoDNS01Resolver()
		defer unlock()
		if len(servers) > 0 {
			useLegoDNS01Resolvers(servers)
		}
	}

	if err := c.checkThrottle(email); err != nil {
		return nil, nil, err
	}
	user, err := c.getOrCreateUser(ctx, email)
	if err != nil {
		return nil, nil, fmt.Errorf("ACME account: %w", err)
	}

	cfg := c.legoConfig(user)

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("create lego client: %w", err)
	}

	switch challengeType {
	case "http-01":
		if err := client.Challenge.SetHTTP01Provider(solver); err != nil {
			return nil, nil, fmt.Errorf("set HTTP-01 provider: %w", err)
		}
	case "dns-01":
		if err := client.Challenge.SetDNS01Provider(solver, dnsOptions...); err != nil {
			return nil, nil, fmt.Errorf("set DNS-01 provider: %w", err)
		}
	default:
		return nil, nil, fmt.Errorf("unsupported challenge type %q", challengeType)
	}

	req := certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
		KeyType: certcrypto.EC256,
		// lego v4 put the first domain in the CSR common name by default.
		EnableCommonName: true,
	}
	certs, err := client.Certificate.Obtain(ctx, req)
	if err != nil {
		return nil, nil, fmt.Errorf("obtain certificate: %w", err)
	}

	return certs.Certificate, certs.PrivateKey, nil
}

// MaxOrderNames bounds SAN orders for the default Let's Encrypt profile.
const MaxOrderNames = 100

func validateIssueDomains(domains []string) error {
	if len(domains) > MaxOrderNames {
		return fmt.Errorf("certificate order exceeds %d identifiers", MaxOrderNames)
	}
	if len(domains) == 0 {
		return fmt.Errorf("at least one certificate domain is required")
	}

	for _, domain := range domains {
		if label, ok := asciiOnlyPunycodeLabel(domain); ok {
			return fmt.Errorf("domain %q contains ascii-only punycode label %q", domain, label)
		}
		if _, err := idna.ToASCII(domain); err != nil {
			return fmt.Errorf("normalize domain %q with IDNA: %w", domain, err)
		}
	}

	return nil
}

func asciiOnlyPunycodeLabel(domain string) (string, bool) {
	for _, label := range strings.FieldsFunc(domain, isIDNADot) {
		if len(label) <= len("xn--") || !strings.EqualFold(label[:len("xn--")], "xn--") {
			continue
		}

		// A Punycode payload that decodes to only basic code points is the
		// basic string followed by the delimiter and no encoded tail.
		if strings.HasSuffix(label[len("xn--"):], "-") {
			return label, true
		}
	}

	return "", false
}

func isIDNADot(r rune) bool {
	switch r {
	case '.', '\u3002', '\uFF0E', '\uFF61':
		return true
	default:
		return false
	}
}

// getOrCreateUser returns the persisted account when it was registered for
// email, and otherwise registers a new account for email and persists it in
// place of the old one, so a changed address reaches the CA.
func (c *Client) getOrCreateUser(ctx context.Context, email string) (*legoUser, error) {
	acc, err := c.accountStore.Load()
	if err != nil {
		return nil, err
	}

	if acc != nil && acc.Email == email {
		return &legoUser{
			email: acc.Email,
			reg:   &legoacme.ExtendedAccount{Location: acc.RegistrationURI},
			key:   acc.PrivateKey,
		}, nil
	}

	// Generate new account key
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate account key: %w", err)
	}

	user := &legoUser{email: email, key: key}

	cfg := c.legoConfig(user)
	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("create registration client: %w", err)
	}

	reg, err := client.Registration.Register(ctx, registration.RegisterOptions{
		TermsOfServiceAgreed: true,
	})
	if err != nil {
		return nil, fmt.Errorf("register account: %w", err)
	}
	user.reg = reg

	if err := c.accountStore.Save(&Account{
		Email:           email,
		RegistrationURI: reg.Location,
		PrivateKey:      key,
	}); err != nil {
		slog.Error("ACME account registered at CA but failed to persist locally — re-registration will occur on next attempt",
			"email", email, "uri", reg.Location, "error", err)
		return nil, fmt.Errorf("persist account: %w", err)
	}

	return user, nil
}
