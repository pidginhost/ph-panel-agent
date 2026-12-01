package dnscluster

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pinnedServer serves TLS 1.3 on loopback with a self-signed Ed25519
// certificate, the way Knot serves its transfer listener.
func pinnedServer(t *testing.T) (netip.AddrPort, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "knot"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		NextProtos:   []string{"dot"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String()), pin[:]
}

func TestVerifyPinnedTLS(t *testing.T) {
	target, pin := pinnedServer(t)
	ctx := context.Background()
	loop := netip.MustParseAddr("127.0.0.1")

	assert.NoError(t, VerifyPinnedTLS(ctx, loop, target, [][]byte{bytes32(1), pin}))
	assert.NoError(t, VerifyPinnedTLS(ctx, netip.Addr{}, target, [][]byte{pin}), "no source binding")
	err := VerifyPinnedTLS(ctx, loop, target, [][]byte{bytes32(1)})
	assert.ErrorIs(t, err, ErrPinMismatch)
	assert.Error(t, VerifyPinnedTLS(ctx, loop, target, nil))

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := netip.MustParseAddrPort(closed.Addr().String())
	require.NoError(t, closed.Close())
	assert.Error(t, VerifyPinnedTLS(ctx, loop, addr, [][]byte{pin}), "nothing listens")
}

func TestTLSProberChecksEveryReachablePeerAddress(t *testing.T) {
	target, pin := pinnedServer(t)
	prober := &TLSProber{port: target.Port(), timeout: 2 * time.Second}
	loop := netip.MustParseAddr("127.0.0.1")
	snap := func(pins ...[]byte) *Snapshot {
		return &Snapshot{
			LocalAddrs: []netip.Addr{loop},
			Peers: map[string]Peer{
				tPub: {NodeID: tPub, Addrs: []netip.Addr{loop, netip.MustParseAddr("2001:db8::a")}, Pins: pins},
			},
		}
	}
	assert.NoError(t, prober.VerifyPeers(context.Background(), snap(pin)), "the IPv6 address has no local family and is skipped")

	err := prober.VerifyPeers(context.Background(), snap(bytes32(9)))
	assert.ErrorIs(t, err, ErrPinMismatch)
	assert.Contains(t, err.Error(), tPub)

	only6 := snap(pin)
	only6.Peers[tPub] = Peer{NodeID: tPub, Addrs: []netip.Addr{netip.MustParseAddr("2001:db8::a")}, Pins: [][]byte{pin}}
	assert.ErrorContains(t, prober.VerifyPeers(context.Background(), only6), "no address in a family")
}

// Peer addresses are probed concurrently with a bound, so one unreachable
// address costs one handshake timeout rather than one per address.
func TestTLSProberProbesAddressesConcurrently(t *testing.T) {
	const n = 12
	var mu sync.Mutex
	active, peak := 0, 0
	prober := &TLSProber{port: TransferPort, timeout: time.Second,
		dial: func(ctx context.Context, _ netip.Addr, _ netip.AddrPort, _ [][]byte) error {
			mu.Lock()
			active++
			peak = max(peak, active)
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			mu.Lock()
			active--
			mu.Unlock()
			return errors.New("timeout")
		}}
	peers := map[string]Peer{}
	for i := range n {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i)
		peers[id] = Peer{NodeID: id, Addrs: []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)})}, Pins: [][]byte{bytes32(1)}}
	}
	start := time.Now()
	err := prober.VerifyPeers(context.Background(), &Snapshot{LocalAddrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}, Peers: peers})
	elapsed := time.Since(start)
	require.Error(t, err)
	assert.Less(t, elapsed, time.Duration(n)*100*time.Millisecond/2, "not one address after another")
	assert.LessOrEqual(t, peak, probeConcurrency)
	assert.Greater(t, peak, 1)
	ids := slices.Sorted(maps.Keys(peers))
	assert.Equal(t, n, strings.Count(err.Error(), "timeout"))
	assert.Less(t, strings.Index(err.Error(), ids[0]), strings.Index(err.Error(), ids[n-1]), "errors stay in peer order")
}
