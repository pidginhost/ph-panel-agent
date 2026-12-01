package dnscluster

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// TransferPort is Knot's zone transfer listener port.
const TransferPort = 853

// ErrPinMismatch means the server's public key matches none of the pins.
var ErrPinMismatch = errors.New("certificate public key does not match a pinned key")

// VerifyPinnedTLS completes a TLS 1.3 handshake with target, from source
// when it is valid, and checks that the server's public key matches one of
// pins (SHA-256 over the DER SubjectPublicKeyInfo, as Knot's cert-key).
func VerifyPinnedTLS(ctx context.Context, source netip.Addr, target netip.AddrPort, pins [][]byte) error {
	dialer := &net.Dialer{}
	if source.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: source.AsSlice()}
	}
	conf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"dot"},
		// Knot serves a self-signed certificate; trust comes from the pin
		// check below, never from a CA. VerifyConnection also runs on a
		// resumed session.
		InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection requires a pinned public key
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server sent no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			for _, pin := range pins {
				if bytes.Equal(pin, sum[:]) {
					return nil
				}
			}
			return ErrPinMismatch
		},
	}
	conn, err := (&tls.Dialer{NetDialer: dialer, Config: conf}).DialContext(ctx, "tcp", target.String())
	if err != nil {
		return err
	}
	return conn.Close()
}

// TLSProber checks pinned TLS connectivity to every peer address in a
// family this node has a local address for, from that local address, as
// Knot's remotes connect.
type TLSProber struct {
	port    uint16
	timeout time.Duration
	dial    func(ctx context.Context, source netip.Addr, target netip.AddrPort, pins [][]byte) error // nil: VerifyPinnedTLS
}

// probeConcurrency bounds the handshakes one VerifyPeers runs at once.
const probeConcurrency = 8

// NewTLSProber probes the transfer port with a five-second handshake limit.
func NewTLSProber() *TLSProber { return &TLSProber{port: TransferPort, timeout: 5 * time.Second} }

// VerifyPeers implements ClusterProber. Addresses are probed concurrently,
// at most probeConcurrency at once; errors keep the peer and address order.
func (p *TLSProber) VerifyPeers(ctx context.Context, s *Snapshot) error {
	dial := p.dial
	if dial == nil {
		dial = VerifyPinnedTLS
	}
	via := map[bool]netip.Addr{}
	for _, a := range s.LocalAddrs {
		if _, ok := via[a.Is4()]; !ok {
			via[a.Is4()] = a
		}
	}
	type probe struct {
		id        string
		src, addr netip.Addr
		pins      [][]byte
		err       error // set when the peer has nothing to probe
	}
	var probes []probe
	for _, id := range slices.Sorted(maps.Keys(s.Peers)) {
		peer, probed := s.Peers[id], false
		for _, addr := range peer.Addrs {
			if src, ok := via[addr.Is4()]; ok {
				probes = append(probes, probe{id: id, src: src, addr: addr, pins: peer.Pins})
				probed = true
			}
		}
		if !probed {
			probes = append(probes, probe{err: fmt.Errorf("peer %s has no address in a family this node has a local address for", id)})
		}
	}
	results := make([]error, len(probes))
	sem := make(chan struct{}, probeConcurrency)
	var wg sync.WaitGroup
	for i, pr := range probes {
		if pr.err != nil {
			results[i] = pr.err
			continue
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			dctx, cancel := context.WithTimeout(ctx, p.timeout)
			defer cancel()
			if err := dial(dctx, pr.src, netip.AddrPortFrom(pr.addr, p.port), pr.pins); err != nil {
				results[i] = fmt.Errorf("peer %s at %s: %w", pr.id, pr.addr, err)
			}
		})
	}
	wg.Wait()
	return errors.Join(results...)
}
