package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync"
)

// Mode represents the TLS authentication mode of the agent.
type Mode int

const (
	ModeBootstrap  Mode = iota // Self-signed cert, no client auth required
	ModeRegistered             // Core-signed cert, full mTLS
)

// CertStore is a thread-safe certificate holder that enables hot-swapping TLS
// certs without server restart. In Bootstrap mode it serves a self-signed cert
// and only requests (but does not require) client certificates. After
// registration, Swap transitions to Registered mode with full mTLS.
type CertStore struct {
	mu     sync.RWMutex
	cert   tls.Certificate
	caPool *x509.CertPool
	mode   Mode
}

// NewCertStore creates a CertStore in Bootstrap mode with the given self-signed
// certificate.
func NewCertStore(selfSigned tls.Certificate) *CertStore {
	return &CertStore{cert: selfSigned, mode: ModeBootstrap}
}

// Mode returns the current TLS authentication mode.
func (cs *CertStore) Mode() Mode {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.mode
}

// GetCertificate implements the tls.Config.GetCertificate callback.
func (cs *CertStore) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return &cs.cert, nil
}

// GetConfigForClient returns a per-connection TLS config. In Registered mode
// it enforces mutual TLS; in Bootstrap mode it only requests a client cert.
//
// The cert and CA pool are snapshotted together under a single RLock so the
// returned config is internally consistent: a Swap that lands between the
// snapshot and the actual TLS handshake cannot split client-CA verification
// (using the old pool) from server-cert presentation (using the new cert).
// Long-lived TLS handshakes already started against an older snapshot keep
// using that snapshot; only new GetConfigForClient calls observe the swap.
func (cs *CertStore) GetConfigForClient(_ *tls.ClientHelloInfo) *tls.Config {
	cs.mu.RLock()
	cert := cs.cert
	caPool := cs.caPool
	mode := cs.mode
	cs.mu.RUnlock()
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	if mode == ModeRegistered {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = caPool
	} else {
		cfg.ClientAuth = tls.RequestClientCert
	}
	return cfg
}

// Swap atomically replaces the certificate and CA pool, transitioning the
// store to Registered (full mTLS) mode.
func (cs *CertStore) Swap(cert tls.Certificate, caPool *x509.CertPool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.cert = cert
	cs.caPool = caPool
	cs.mode = ModeRegistered
}

// ClientTLSConfig returns a tls.Config suitable for an outbound mTLS
// connection (the agent→panel control channel). The config is never
// mutated after it is returned, but its client certificate is read from
// the store at every handshake, so a reconnect after renewal presents the
// renewed leaf. An established connection keeps the leaf it handshook
// with until it reconnects.
//
// It returns nil while the store is in Bootstrap mode, because no
// CA-signed agent certificate is yet available — the caller should not
// attempt to dial the panel before registration completes.
//
// serverName is used both for SNI and for verifying the panel's server
// cert CN/SAN; pass the hostname portion of the panel endpoint.
func (cs *CertStore) ClientTLSConfig(serverName string) *tls.Config {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	if cs.mode != ModeRegistered {
		return nil
	}
	return &tls.Config{
		// The control connection outlives certificate renewal, and the
		// panel only trusts the leaf it last issued, so each handshake
		// reads the cert the store holds at that moment.
		GetClientCertificate: cs.getClientCertificate,
		RootCAs:              cs.caPool,
		ServerName:           serverName,
		MinVersion:           tls.VersionTLS13,
	}
}

func (cs *CertStore) getClientCertificate(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	cs.mu.RLock()
	cert, mode := cs.cert, cs.mode
	cs.mu.RUnlock()
	if mode != ModeRegistered {
		return nil, errors.New("certstore: agent is not registered")
	}
	// Installing a callback bypasses crypto/tls's default selection. Preserve
	// its issuer and signature checks, including sending no certificate when
	// the current identity is incompatible with the peer's request.
	if request.SupportsCertificate(&cert) == nil {
		return &cert, nil
	}
	return &tls.Certificate{}, nil
}

// TLSConfig returns a tls.Config suitable for use with a net/http or gRPC
// server. The returned config delegates certificate selection and per-client
// configuration to the CertStore so that hot-swaps are picked up immediately.
func (cs *CertStore) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: cs.GetCertificate,
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			return cs.GetConfigForClient(info), nil
		},
		MinVersion: tls.VersionTLS13,
	}
}
