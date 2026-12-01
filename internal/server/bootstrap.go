package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/identity"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// BootstrapDeps holds configuration and dependencies for the bootstrap service.
type BootstrapDeps struct {
	Token             string
	CoreCAFingerprint string
	CertsDir          string
	ConfigPath        string // path to agent.yaml -- scrub secrets after finalize
	AgentKey          *ecdsa.PrivateKey
	Hostname          string
	OS                string
	Store             *state.Store
	CertStore         *CertStore
	OnFinalize        func() // signal to main
}

// bootstrapService implements the BootstrapServiceServer gRPC interface.
// It uses sync.Mutex + finalized bool (NOT sync.Once) so that failed finalize
// attempts can be retried.
//
// Both RPCs authenticate the caller as the panel (verifyBootstrapPeer). The
// Finalize request carries no token, so Finalize is accepted only after an
// Initiate on this connection checked it; a reconnect or restart in between
// requires a fresh Initiate. Failed Finalize calls remain retryable on the
// connection that proved the token.
type bootstrapService struct {
	agentv1.UnimplementedBootstrapServiceServer
	deps      BootstrapDeps
	mu        sync.Mutex
	finalized bool
}

// NewBootstrapService creates a new BootstrapServiceServer.
func NewBootstrapService(deps BootstrapDeps) agentv1.BootstrapServiceServer {
	return &bootstrapService{deps: deps}
}

// Initiate validates the bootstrap token, authenticates the caller as the
// panel against the pinned CA, and returns a CSR for the agent's key.
func (s *bootstrapService) Initiate(ctx context.Context, req *agentv1.BootstrapInitiateRequest) (*agentv1.BootstrapInitiateResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkNotRegistered(); err != nil {
		return nil, err
	}
	if err := s.checkToken(req.GetToken()); err != nil {
		return nil, err
	}
	if err := s.verifyBootstrapPeer(ctx); err != nil {
		return nil, err
	}
	session := bootstrapSessionFromContext(ctx)
	if session == nil {
		return nil, status.Error(codes.Internal, "bootstrap connection state is unavailable")
	}

	csr, err := identity.CreateCSR(s.deps.AgentKey, s.deps.Hostname)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "create CSR: %v", err)
	}

	session.initiatedFor.Store(s)
	return &agentv1.BootstrapInitiateResponse{
		Csr:      csr,
		Hostname: s.deps.Hostname,
		Os:       s.deps.OS,
	}, nil
}

// Finalize completes the bootstrap flow. It is retry-safe: a failed attempt
// does not set finalized=true, so the caller can retry. Once successful, further
// calls return FailedPrecondition.
func (s *bootstrapService) Finalize(ctx context.Context, req *agentv1.BootstrapFinalizeRequest) (*agentv1.BootstrapFinalizeResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.checkNotRegistered(); err != nil {
		return nil, err
	}
	if err := s.verifyBootstrapPeer(ctx); err != nil {
		return nil, err
	}
	if session := bootstrapSessionFromContext(ctx); session == nil || session.initiatedFor.Load() != s {
		return nil, status.Error(codes.FailedPrecondition, "bootstrap initiate has not succeeded on this connection")
	}

	if err := s.doFinalize(req); err != nil {
		return nil, err // Do NOT set finalized -- allow retry
	}

	s.finalized = true
	return &agentv1.BootstrapFinalizeResponse{}, nil
}

// checkNotRegistered refuses both RPCs once the agent holds its CA-signed
// identity: after a successful Finalize in this process, or when the agent
// started in registered mode and rebuilt this service with finalized=false.
// The panel treats FailedPrecondition as "already bootstrapped".
func (s *bootstrapService) checkNotRegistered() error {
	if s.finalized || (s.deps.CertStore != nil && s.deps.CertStore.Mode() == ModeRegistered) {
		return status.Error(codes.FailedPrecondition, "already finalized")
	}
	return nil
}

// checkToken compares the request token with the configured one in constant
// time. An unconfigured token fails closed: an empty request token must not
// match it.
func (s *bootstrapService) checkToken(token string) error {
	if s.deps.Token == "" {
		return status.Error(codes.Internal, "bootstrap token is not configured")
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(s.deps.Token)) != 1 {
		return status.Error(codes.Unauthenticated, "invalid bootstrap token")
	}
	return nil
}

// checkPinnedCA reports whether cert is the CA whose SHA-256 fingerprint the
// operator pinned in bootstrap.core_ca_fingerprint.
func (s *bootstrapService) checkPinnedCA(cert *x509.Certificate) error {
	if s.deps.CoreCAFingerprint == "" {
		return status.Error(codes.Internal, "bootstrap CA fingerprint is not configured")
	}
	fp := sha256.Sum256(cert.Raw)
	got := fmt.Sprintf("sha256:%x", fp)
	if got != s.deps.CoreCAFingerprint {
		return status.Errorf(codes.Unauthenticated, "CA fingerprint mismatch: expected %s, got %s", s.deps.CoreCAFingerprint, got)
	}
	return nil
}

// verifyBootstrapPeer authenticates the caller of a BootstrapService RPC as
// the panel. Bootstrap-mode TLS requests a client certificate but verifies
// nothing, because before Finalize the agent holds only the CA fingerprint,
// not the CA. So the check happens here: the last certificate the peer
// presented must be the pinned CA, the leaf must chain to it with client-auth
// usage, and the leaf must carry the panel identity. Presenting the CA alone
// proves nothing since it is public; the TLS handshake has already proven the
// peer holds the leaf's private key.
func (s *bootstrapService) verifyBootstrapPeer(ctx context.Context) error {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "no peer info")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return status.Error(codes.Unauthenticated, "no TLS info")
	}
	certs := tlsInfo.State.PeerCertificates
	if len(certs) == 0 {
		return status.Error(codes.Unauthenticated, "core must present a client certificate")
	}

	caCert := certs[len(certs)-1]
	if !caCert.IsCA {
		return status.Error(codes.Unauthenticated, "last certificate in peer chain is not a CA")
	}
	if err := s.checkPinnedCA(caCert); err != nil {
		return err
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	intermediates := x509.NewCertPool()
	if len(certs) > 2 {
		for _, c := range certs[1 : len(certs)-1] {
			intermediates.AddCert(c)
		}
	}
	leaf := certs[0]
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		slog.Warn("bootstrap: rejected peer whose certificate does not chain to the pinned CA",
			"peer", peerAddr(p), "peer_cn", leaf.Subject.CommonName, "error", err)
		return status.Error(codes.Unauthenticated, "client certificate is not signed by the pinned CA")
	}
	if err := checkPanelIdentity(leaf); err != nil {
		slog.Warn("bootstrap: rejected peer that is not the panel",
			"peer", peerAddr(p), "peer_cn", leaf.Subject.CommonName, "reason", err.Error())
		return status.Error(codes.Unauthenticated, "client certificate is not the panel identity")
	}
	return nil
}

// parseSingleCertPEM decodes data as exactly one PEM CERTIFICATE block.
// Anything after the block other than whitespace is refused, so the bytes
// the agent persists are exactly the certificate it verified.
func parseSingleCertPEM(data []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("PEM block type %q, want CERTIFICATE", block.Type)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("data after the first certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

// verifySignedCert checks the certificate the panel issued: it chains to the
// pinned CA for both server and client use, it is for this agent's own key,
// and its CN is the agent_id the panel sent. The panel stamps the node id as CN
// and the agent later uses agent_id as its renewal CSR CN, so the two must agree.
func (s *bootstrapService) verifySignedCert(signed, caCert *x509.Certificate, agentID string) error {
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	// Verify treats multiple KeyUsages as alternatives. Check separately:
	// the agent must receive panel calls AND dial the control channel.
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := signed.Verify(x509.VerifyOptions{
			Roots:     roots,
			KeyUsages: []x509.ExtKeyUsage{usage},
		}); err != nil {
			return status.Errorf(codes.InvalidArgument, "signed certificate does not chain to the CA for usage %d: %v", usage, err)
		}
	}
	if s.deps.AgentKey == nil {
		return status.Error(codes.Internal, "agent key is not loaded")
	}
	if !s.deps.AgentKey.PublicKey.Equal(signed.PublicKey) {
		return status.Error(codes.InvalidArgument, "signed certificate is not for this agent's key")
	}
	if agentID == "" {
		return status.Error(codes.InvalidArgument, "agent_id is required")
	}
	if signed.Subject.CommonName != agentID {
		return status.Error(codes.InvalidArgument, "agent_id does not match the signed certificate CN")
	}
	return nil
}

// doFinalize performs the actual finalize work: verify the CA against the
// pin and the signed certificate against the CA and the agent key, then write
// the CA, store agent_id, publish the agent certificate last, swap the CertStore,
// and scrub bootstrap config.
// Nothing is written until every check has passed.
func (s *bootstrapService) doFinalize(req *agentv1.BootstrapFinalizeRequest) error {
	caCert, err := parseSingleCertPEM(req.GetCaCert())
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid CA certificate PEM: %v", err)
	}
	if err := s.checkPinnedCA(caCert); err != nil {
		return err
	}

	signed, err := parseSingleCertPEM(req.GetSignedCert())
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid signed certificate PEM: %v", err)
	}
	if err := s.verifySignedCert(signed, caCert, req.GetAgentId()); err != nil {
		return err
	}

	// Validate the persisted key before publishing any registration files.
	// Loading the pair after the writes could leave a failed Finalize looking
	// registered on restart, even though the key cannot serve that identity.
	keyPath := filepath.Join(s.deps.CertsDir, "agent-key.pem")
	keyPEM, err := os.ReadFile(keyPath) // #nosec G304 -- agent-managed key path from bootstrap configuration
	if err != nil {
		return status.Errorf(codes.Internal, "read agent key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signed.Raw})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return status.Errorf(codes.Internal, "load TLS key pair: %v", err)
	}

	// Ensure certs directory exists.
	if err := os.MkdirAll(s.deps.CertsDir, 0700); err != nil {
		return status.Errorf(codes.Internal, "create certs directory: %v", err)
	}

	// Write CA certificate. On a registered restart every certificate in
	// this file becomes a trusted client CA, so it holds only the pinned one.
	caPath := filepath.Join(s.deps.CertsDir, "ca-cert.pem")
	if _, err := provisioner.WriteFileIfChanged(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}), 0600); err != nil {
		return status.Errorf(codes.Internal, "write CA certificate: %v", err)
	}

	// Store agent_id in bbolt.
	if err := s.deps.Store.Set("identity", "agent_id", []byte(req.GetAgentId())); err != nil {
		return status.Errorf(codes.Internal, "store agent_id: %v", err)
	}

	// Startup recognizes registration by the key/cert/CA file set. Publish
	// the certificate atomically and last, after agent_id is durable. Failed
	// earlier steps leave bootstrap retryable, including across restarts.
	certPath := filepath.Join(s.deps.CertsDir, "agent-cert.pem")
	if _, err := provisioner.WriteFileIfChanged(certPath, certPEM, 0600); err != nil {
		return status.Errorf(codes.Internal, "write agent certificate: %v", err)
	}

	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	s.deps.CertStore.Swap(tlsCert, caPool)

	// Scrub bootstrap secrets from config file.
	if s.deps.ConfigPath != "" {
		if err := scrubBootstrapConfig(s.deps.ConfigPath); err != nil {
			// Log but don't fail -- certs are already written and CertStore
			// is already swapped. The agent is functional.
			slog.Warn("failed to scrub bootstrap config", "error", err)
		}
	}

	// Notify main that bootstrap is complete.
	if s.deps.OnFinalize != nil {
		s.deps.OnFinalize()
	}

	return nil
}

// scrubBootstrapConfig removes the bootstrap: section and its indented
// sub-keys from the YAML config file.
func scrubBootstrapConfig(configPath string) error {
	data, err := os.ReadFile(configPath) // #nosec G304 -- configPath is the agent's own config, supplied via CLI flag
	if err != nil {
		return err
	}

	lines := strings.Split(string(data), "\n")
	var out []string
	inBootstrap := false

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "bootstrap:" {
			inBootstrap = true
			continue
		}
		if inBootstrap {
			if len(trimmed) == 0 || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				continue
			}
			inBootstrap = false
		}
		out = append(out, line)
	}

	// Replace by rename so a crash cannot leave the agent's config truncated.
	_, err = provisioner.ReplaceSystemFile(configPath, []byte(strings.Join(out, "\n")), 0o600)
	return err
}
