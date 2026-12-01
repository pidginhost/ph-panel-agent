// Package csmapi serves CSMService: the panel's view of the node-local CSM
// firewall. It calls CSM's web API on loopback with the agent-local admin
// token and trusts only the certificate CSM serves from its own files, so
// neither the token nor the API is exposed beyond the node.
package csmapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

const (
	rpcTimeout       = 20 * time.Second
	requestTimeout   = 10 * time.Second
	maxResponseBytes = 8 << 20
	maxCertBytes     = 64 << 10
	maxTokenBytes    = 4 << 10
	maxConfigBytes   = 1 << 20
	maxErrorText     = 200

	// defaultStatePath is CSM's state_path default; with no tls_cert set,
	// CSM serves the self-signed webui.crt it generates there.
	defaultStatePath = "/var/lib/csm/state"
)

// CSM's own config locations (cmd/csm in the CSM repo): the preferred main
// config, its legacy location, and the conf.d directory.
var (
	csmMainConfigs = []string{"/etc/csm/csm.yaml", "/opt/csm/csm.yaml"}
	csmConfDir     = "/etc/csm/conf.d"
)

// Options configures the service.
type Options struct {
	// Enabled is true when provisioners.security.csm selects CSM.
	Enabled bool
	// Port is CSM's loopback web UI port.
	Port int
	// TokenPath holds the agent-local admin token.
	TokenPath string
	// CertPath returns the file holding CSM's web UI certificate. Nil
	// resolves it from CSM's config the way CSM does.
	CertPath func() (string, error)
}

// Service implements agentv1.CSMServiceServer.
type Service struct {
	agentv1.UnimplementedCSMServiceServer
	opts Options
}

// NewService returns a CSMService backed by CSM's loopback web API.
func NewService(opts Options) *Service {
	if opts.CertPath == nil {
		opts.CertPath = func() (string, error) { return webUICertPath(csmMainConfigs, csmConfDir) }
	}
	return &Service{opts: opts}
}

// ListCSMBlocks returns every active address and subnet block.
func (s *Service) ListCSMBlocks(ctx context.Context, _ *agentv1.ListCSMBlocksRequest) (*agentv1.ListCSMBlocksResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	c, err := s.connect()
	if err != nil {
		return nil, err
	}
	var st struct {
		Automation struct {
			FirewallEnabled bool `json:"firewall_enabled"`
			FirewallManaged bool `json:"firewall_managed"`
		} `json:"automation"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/status", nil, &st); err != nil {
		return nil, err
	}
	blocks, err := c.blocks(ctx)
	if err != nil {
		return nil, err
	}
	// A firewall that is configured on but has no live nftables engine
	// enforces nothing, so it counts as off.
	resp := &agentv1.ListCSMBlocksResponse{
		FirewallEnabled: st.Automation.FirewallEnabled && st.Automation.FirewallManaged,
	}
	for _, b := range blocks {
		resp.Blocks = append(resp.Blocks, b.proto())
	}
	return resp, nil
}

// CheckCSMBlock returns the blocks covering one address. It is computed from
// the block lists rather than CSM's check route, so it reports every
// covering subnet and behaves the same on every CSM version.
func (s *Service) CheckCSMBlock(ctx context.Context, req *agentv1.CheckCSMBlockRequest) (*agentv1.CheckCSMBlockResponse, error) {
	addr, err := parseAddr(req.GetIp())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	c, err := s.connect()
	if err != nil {
		return nil, err
	}
	covering, err := c.covering(ctx, addr)
	if err != nil {
		return nil, err
	}
	resp := &agentv1.CheckCSMBlockResponse{}
	for _, b := range covering {
		resp.Covering = append(resp.Covering, b.proto())
	}
	return resp, nil
}

// UnbanCSMIP lifts every block covering the address. CSM's unban lifts the
// address and one covering subnet per call, so the agent repeats it once per
// covering subnet, then confirms from the lists that nothing still covers
// the address.
func (s *Service) UnbanCSMIP(ctx context.Context, req *agentv1.UnbanCSMIPRequest) (*agentv1.UnbanCSMIPResponse, error) {
	addr, err := parseAddr(req.GetIp())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	c, err := s.connect()
	if err != nil {
		return nil, err
	}
	// CSM 4.3.0 sweeps expired subnet rows too. Count those rows in the
	// finite request budget, or one can consume the call needed for a live
	// covering block. Every POST still names only the requested address.
	before, err := c.coveringAll(ctx, addr, true)
	if err != nil {
		return nil, err
	}
	calls := 0
	for _, b := range before {
		if b.Subnet {
			calls++
		}
	}
	calls = max(calls, 1)
	started := time.Now()

	var lifted []string
	for range calls {
		var resp struct {
			OK            bool   `json:"ok"`
			SubnetRemoved string `json:"subnet_removed"`
		}
		if err := c.do(ctx, http.MethodPost, "/api/v1/firewall/unban", map[string]string{"ip": addr.String()}, &resp); err != nil {
			return nil, err
		}
		if !resp.OK {
			return nil, status.Error(codes.Unavailable, "CSM did not confirm the unban")
		}
		if resp.SubnetRemoved == "" {
			break
		}
		lifted = append(lifted, resp.SubnetRemoved)
	}

	after, err := c.covering(ctx, addr)
	if err != nil {
		return nil, err
	}
	if len(after) > 0 {
		kept := make([]string, 0, len(after))
		for _, b := range after {
			kept = append(kept, b.Address)
		}
		return nil, status.Errorf(codes.Internal, "CSM still blocks %s after the unban: %s", addr, strings.Join(kept, ", "))
	}

	var removed []block
	for _, b := range before {
		// Expired rows count toward the request budget, but only a CSM
		// acknowledgement proves that such a row was actually removed.
		if b.ExpiresAt.IsZero() || started.Before(b.ExpiresAt) || slices.Contains(lifted, b.Address) {
			removed = append(removed, b)
		}
	}
	for _, cidr := range lifted {
		if !containsAddress(before, cidr) {
			removed = append(removed, block{Address: cidr, Subnet: true})
		}
	}
	resp := &agentv1.UnbanCSMIPResponse{}
	for _, b := range removed {
		resp.Removed = append(resp.Removed, b.proto())
	}
	return resp, nil
}

// parseAddr accepts one IP address, never a CIDR, zone or port. An
// IPv4-mapped IPv6 address is treated as the IPv4 address CSM stores.
func parseAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, status.Error(codes.InvalidArgument, "ip must be a single IPv4 or IPv6 address")
	}
	return addr.Unmap(), nil
}

type block struct {
	Address   string
	Subnet    bool
	Reason    string
	Source    string
	BlockedAt time.Time
	ExpiresAt time.Time
}

func (b block) covers(addr netip.Addr) bool {
	if b.Subnet {
		prefix, err := netip.ParsePrefix(b.Address)
		return err == nil && prefix.Masked().Contains(addr)
	}
	blocked, err := netip.ParseAddr(b.Address)
	return err == nil && blocked.WithZone("").Unmap() == addr
}

func (b block) proto() *agentv1.CSMBlock {
	out := &agentv1.CSMBlock{Address: b.Address, Subnet: b.Subnet, Reason: b.Reason, Source: b.Source}
	if !b.BlockedAt.IsZero() {
		out.BlockedAt = timestamppb.New(b.BlockedAt)
	}
	if !b.ExpiresAt.IsZero() {
		out.ExpiresAt = timestamppb.New(b.ExpiresAt)
	}
	return out
}

func containsAddress(blocks []block, address string) bool {
	for _, b := range blocks {
		if b.Address == address {
			return true
		}
	}
	return false
}

type client struct {
	http  *http.Client
	base  string
	token string
}

// connect prepares a client for one RPC. The token and certificate are read
// on every call, so a CSM certificate renewal or a fresh token needs no
// agent restart.
func (s *Service) connect() (*client, error) {
	if !s.opts.Enabled {
		return nil, status.Error(codes.FailedPrecondition, "CSM is not enabled on this node")
	}
	token, err := readBounded(s.opts.TokenPath, maxTokenBytes)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "read the CSM API token: %v", err)
	}
	tokenText := strings.TrimSpace(string(token))
	if tokenText == "" {
		return nil, status.Error(codes.Unavailable, "the CSM API token file is empty")
	}
	certPath, err := s.opts.CertPath()
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "locate CSM's web UI certificate: %v", err)
	}
	certPEM, err := readBounded(certPath, maxCertBytes)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "read CSM's web UI certificate: %v", err)
	}
	tlsConfig, err := pinnedTLSConfig(certPEM)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "CSM's web UI certificate %s: %v", certPath, err)
	}
	return &client{
		http: &http.Client{
			Timeout: requestTimeout,
			// Proxy stays nil: the admin token never leaves the node.
			Transport: &http.Transport{
				TLSClientConfig:     tlsConfig,
				TLSHandshakeTimeout: requestTimeout,
				DisableKeepAlives:   true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		base:  "https://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(s.opts.Port)),
		token: tokenText,
	}, nil
}

// pinnedTLSConfig trusts exactly the leaf certificate in certPEM. CSM's port
// is unprivileged, so while CSM is down another local process could bind it;
// without the pin it would receive the admin token.
func pinnedTLSConfig(certPEM []byte) (*tls.Config, error) {
	var leaf *x509.Certificate
	for rest := certPEM; leaf == nil; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no PEM certificate")
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		leaf = cert
	}
	name, err := verifyName(leaf)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		ServerName: name,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || !cs.PeerCertificates[0].Equal(leaf) {
				return errors.New("CSM presented a certificate other than the one in its files")
			}
			return nil
		},
	}, nil
}

// verifyName picks a name the certificate is valid for. CSM's generated
// certificate names 127.0.0.1; an operator certificate may name only hosts.
func verifyName(cert *x509.Certificate) (string, error) {
	for _, ip := range cert.IPAddresses {
		if ip.Equal(net.IPv4(127, 0, 0, 1)) {
			return "127.0.0.1", nil
		}
	}
	for _, name := range cert.DNSNames {
		if name == "localhost" {
			return name, nil
		}
	}
	for _, name := range cert.DNSNames {
		if !strings.HasPrefix(name, "*.") {
			return name, nil
		}
	}
	for _, name := range cert.DNSNames {
		candidate := "phpanel." + strings.TrimPrefix(name, "*.")
		if err := cert.VerifyHostname(candidate); err == nil {
			return candidate, nil
		}
	}
	if len(cert.IPAddresses) > 0 {
		return cert.IPAddresses[0].String(), nil
	}
	return "", errors.New("names neither 127.0.0.1 nor a host")
}

// blocks returns CSM's active address blocks followed by its subnet blocks.
func (c *client) blocks(ctx context.Context) ([]block, error) {
	return c.blocksAll(ctx, false)
}

func (c *client) blocksAll(ctx context.Context, includeExpired bool) ([]block, error) {
	type entry struct {
		IP        string    `json:"ip"`
		CIDR      string    `json:"cidr"`
		Reason    string    `json:"reason"`
		Source    string    `json:"source"`
		BlockedAt time.Time `json:"blocked_at"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	type list struct {
		Items []entry `json:"items"`
	}
	var ips, subnets list
	if err := c.do(ctx, http.MethodGet, "/api/v1/blocked-ips", nil, &ips); err != nil {
		return nil, err
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/firewall/subnets", nil, &subnets); err != nil {
		return nil, err
	}
	now := time.Now()
	var out []block
	add := func(address string, subnet bool, e entry) {
		// CSM drops expired address blocks from its list but not expired
		// subnet blocks; neither is enforced.
		if address == "" || !includeExpired && !e.ExpiresAt.IsZero() && !now.Before(e.ExpiresAt) {
			return
		}
		out = append(out, block{
			Address: address, Subnet: subnet, Reason: e.Reason, Source: e.Source,
			BlockedAt: e.BlockedAt, ExpiresAt: e.ExpiresAt,
		})
	}
	for _, e := range ips.Items {
		add(e.IP, false, e)
	}
	for _, e := range subnets.Items {
		add(e.CIDR, true, e)
	}
	return out, nil
}

func (c *client) covering(ctx context.Context, addr netip.Addr) ([]block, error) {
	return c.coveringAll(ctx, addr, false)
}

func (c *client) coveringAll(ctx context.Context, addr netip.Addr, includeExpired bool) ([]block, error) {
	all, err := c.blocksAll(ctx, includeExpired)
	if err != nil {
		return nil, err
	}
	var out []block
	for _, b := range all {
		if b.covers(addr) {
			out = append(out, b)
		}
	}
	return out, nil
}

// do sends one API request and decodes the JSON answer into out.
func (c *client) do(ctx context.Context, method, path string, body, out any) error {
	var reqBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return status.Errorf(codes.Internal, "encode CSM request: %v", err)
		}
		reqBody = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reqBody)
	if err != nil {
		return status.Errorf(codes.Internal, "build CSM request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return status.FromContextError(ctxErr).Err()
		}
		return status.Errorf(codes.Unavailable, "CSM API %s: %v", path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return status.Errorf(codes.Unavailable, "read CSM API %s: %v", path, err)
	}
	if len(data) > maxResponseBytes {
		return status.Errorf(codes.Unavailable, "CSM API %s answered more than %d bytes", path, maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return statusError(path, resp.StatusCode, data)
	}
	if err := json.Unmarshal(data, out); err != nil {
		return status.Errorf(codes.Unavailable, "CSM API %s returned an unexpected answer: %v", path, err)
	}
	return nil
}

// statusError maps a CSM error answer. A rejected token usually means CSM
// has not restarted with the agent's fragment yet, or predates 4.3.0.
func statusError(path string, code int, body []byte) error {
	var answer struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &answer)
	text := strings.ToValidUTF8(answer.Error, "")
	text = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, text)
	if len(text) > maxErrorText {
		text = text[:maxErrorText]
	}
	msg := fmt.Sprintf("CSM API %s: HTTP %d", path, code)
	if text != "" {
		msg += ": " + text
	}
	switch code {
	case http.StatusBadRequest:
		return status.Error(codes.InvalidArgument, msg)
	case http.StatusTooManyRequests:
		return status.Error(codes.ResourceExhausted, msg)
	case http.StatusUnauthorized, http.StatusForbidden:
		return status.Error(codes.Unavailable, msg+" (CSM rejected the agent token)")
	default:
		return status.Error(codes.Unavailable, msg)
	}
}

// webUICertPath returns the certificate file CSM's web UI serves: the last
// webui.tls_cert set across the main config and conf.d fragments, which CSM
// merges in that order, else webui.crt in the effective state_path.
func webUICertPath(mainConfigs []string, confDir string) (string, error) {
	var files []string
	for _, path := range mainConfigs {
		_, err := os.Stat(path)
		if err == nil {
			files = append(files, path)
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
	}
	entries, err := os.ReadDir(confDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) {
			files = append(files, filepath.Join(confDir, name))
		}
	}

	statePath, certPath := "", ""
	for _, path := range files {
		data, err := readBounded(path, maxConfigBytes)
		if err != nil {
			return "", err
		}
		// Decode mappings before reading the two scalars, so explicit empty
		// and null values override earlier files just as CSM's merge does.
		// yaml.v3 also resolves aliases and YAML merge keys within this file.
		var node yaml.Node
		if err := yaml.Unmarshal(data, &node); err != nil {
			return "", fmt.Errorf("parse %s: invalid CSM configuration", path)
		}
		if len(node.Content) == 0 {
			continue
		}
		var doc map[string]any
		if err := node.Decode(&doc); err != nil {
			return "", fmt.Errorf("parse %s: invalid CSM configuration", path)
		}
		if doc == nil {
			statePath, certPath = "", ""
			continue
		}
		if value, present := doc["state_path"]; present {
			statePath, err = configString(value)
			if err != nil {
				return "", fmt.Errorf("parse %s state_path: %w", path, err)
			}
		}
		if value, present := doc["webui"]; present {
			if value == nil {
				certPath = ""
				continue
			}
			webui, ok := value.(map[string]any)
			if !ok {
				return "", fmt.Errorf("parse %s: webui must be a mapping", path)
			}
			if value, present := webui["tls_cert"]; present {
				certPath, err = configString(value)
				if err != nil {
					return "", fmt.Errorf("parse %s webui.tls_cert: %w", path, err)
				}
			}
		}
	}
	if statePath == "" {
		statePath = defaultStatePath
	}
	if certPath == "" {
		certPath = filepath.Join(statePath, "webui.crt")
	}
	if !filepath.IsAbs(certPath) {
		return "", fmt.Errorf("certificate path %q is not absolute", certPath)
	}
	return certPath, nil
}

func configString(value any) (string, error) {
	if value == nil {
		return "", nil
	}
	text, ok := value.(string)
	if !ok {
		return "", errors.New("expected a string")
	}
	return text, nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	// Nonblocking open prevents a FIFO from bypassing the RPC timeout.
	// Follow symlinks as CSM does, then verify the opened object itself.
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0) // #nosec G304 -- root-owned CSM and agent files at fixed or CSM-configured paths
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}
