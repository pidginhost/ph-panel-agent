package dnscluster_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
)

// digestVectorHex is SHA-256 over testdata/digest_vector.bin, computed with
// sha256sum, not with ClusterDigest. The panel copies both files verbatim.
const digestVectorHex = "068f2a600d4f2c778434177759f9fd41c26285dfe974633bd43ea952aeccf0b8"

const (
	selfID  = "00000000-0000-4000-8000-000000000001"
	peerAID = "00000000-0000-4000-8000-00000000000a"
	peerBID = "00000000-0000-4000-8000-00000000000b"
)

func seq(start byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// canonicalVector is the fixture request already in canonical order with
// generation and digest zeroed. Its deterministic encoding is the fixture.
func canonicalVector() *agentv1.ApplyDNSClusterRequest {
	return &agentv1.ApplyDNSClusterRequest{
		NodeId: selfID,
		TsigKeys: []*agentv1.DNSClusterTSIGKey{
			{Name: "phc-00000000000040008000000000000001-g1", Secret: seq(0x00)},
			{Name: "phc-0000000000004000800000000000000a-g2", Secret: seq(0x80)},
			{Name: "phc-0000000000004000800000000000000b-g1", Secret: seq(0xc0)},
		},
		Peers: []*agentv1.DNSClusterPeer{
			{NodeId: peerAID, Addresses: []string{"192.0.2.10", "2001:db8::a"}, Pins: [][]byte{seq(0x20), seq(0x40)}},
			{NodeId: peerBID, Addresses: []string{"198.51.100.11", "203.0.113.11"}, Pins: [][]byte{seq(0x60)}},
		},
		Primary: &agentv1.DNSClusterPrimaryRole{
			TsigKey:          "phc-00000000000040008000000000000001-g1",
			PublisherNodeIds: []string{peerAID, peerBID},
		},
		Upstreams: []*agentv1.DNSClusterUpstream{
			{PrimaryNodeId: peerAID, TsigKey: "phc-0000000000004000800000000000000a-g2"},
			{PrimaryNodeId: peerBID, TsigKey: "phc-0000000000004000800000000000000b-g1"},
		},
		Secondaries: []*agentv1.DNSClusterSecondaryZone{
			{Zone: "example.net", PrimaryNodeId: peerAID},
			{Zone: "example.org", PrimaryNodeId: peerBID},
		},
		PublisherAddresses: []string{"192.0.2.1", "192.0.2.10", "198.51.100.11"},
		LocalAddresses:     []string{"192.0.2.1", "2001:db8::1"},
	}
}

// shuffledVector is canonicalVector with every repeated field out of order
// and a nonzero generation and digest.
func shuffledVector() *agentv1.ApplyDNSClusterRequest {
	req := canonicalVector()
	req.Generation = 42
	req.Digest = seq(0xa0)
	slices.Reverse(req.TsigKeys)
	slices.Reverse(req.Peers)
	for _, p := range req.Peers {
		slices.Reverse(p.Addresses)
		slices.Reverse(p.Pins)
	}
	slices.Reverse(req.Primary.PublisherNodeIds)
	slices.Reverse(req.Upstreams)
	slices.Reverse(req.Secondaries)
	slices.Reverse(req.PublisherAddresses)
	slices.Reverse(req.LocalAddresses)
	return req
}

func mustDigest(t *testing.T, req *agentv1.ApplyDNSClusterRequest) [32]byte {
	t.Helper()
	sum, err := dnscluster.ClusterDigest(req)
	require.NoError(t, err)
	return sum
}

func TestClusterDigestVector(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "digest_vector.bin"))
	require.NoError(t, err)
	sum := sha256.Sum256(fixture)
	require.Equal(t, digestVectorHex, hex.EncodeToString(sum[:]), "fixture changed")

	wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(canonicalVector())
	require.NoError(t, err)
	require.Equal(t, fixture, wire, "canonical request must encode to the fixture bytes")

	got := mustDigest(t, shuffledVector())
	assert.Equal(t, digestVectorHex, hex.EncodeToString(got[:]))
}

func TestClusterDigestIgnoresRepeatedFieldOrder(t *testing.T) {
	base := mustDigest(t, shuffledVector())
	for name, mutate := range map[string]func(*agentv1.ApplyDNSClusterRequest){
		"tsig_keys":          func(r *agentv1.ApplyDNSClusterRequest) { slices.Reverse(r.TsigKeys) },
		"peers":              func(r *agentv1.ApplyDNSClusterRequest) { slices.Reverse(r.Peers) },
		"peer addresses":     func(r *agentv1.ApplyDNSClusterRequest) { slices.Reverse(r.Peers[0].Addresses) },
		"peer pins":          func(r *agentv1.ApplyDNSClusterRequest) { slices.Reverse(r.Peers[1].Pins) },
		"publisher_node_ids": func(r *agentv1.ApplyDNSClusterRequest) { slices.Reverse(r.Primary.PublisherNodeIds) },
		"upstreams":          func(r *agentv1.ApplyDNSClusterRequest) { slices.Reverse(r.Upstreams) },
		"secondaries":        func(r *agentv1.ApplyDNSClusterRequest) { slices.Reverse(r.Secondaries) },
		"publisher_addresses": func(r *agentv1.ApplyDNSClusterRequest) {
			slices.Reverse(r.PublisherAddresses)
		},
		"local_addresses": func(r *agentv1.ApplyDNSClusterRequest) { slices.Reverse(r.LocalAddresses) },
		"generation":      func(r *agentv1.ApplyDNSClusterRequest) { r.Generation = 7 },
		"digest":          func(r *agentv1.ApplyDNSClusterRequest) { r.Digest = nil },
	} {
		t.Run(name, func(t *testing.T) {
			req := shuffledVector()
			mutate(req)
			assert.Equal(t, base, mustDigest(t, req))
		})
	}
}

func TestClusterDigestDoesNotModifyRequest(t *testing.T) {
	req := shuffledVector()
	mustDigest(t, req)
	assert.True(t, proto.Equal(shuffledVector(), req))
}

func TestClusterDigestChangesWithContent(t *testing.T) {
	base := mustDigest(t, shuffledVector())
	for name, mutate := range map[string]func(*agentv1.ApplyDNSClusterRequest){
		"secret byte": func(r *agentv1.ApplyDNSClusterRequest) { r.TsigKeys[0].Secret[31] ^= 1 },
		"pin byte":    func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[0].Pins[0][0] ^= 1 },
		"zone":        func(r *agentv1.ApplyDNSClusterRequest) { r.Secondaries[0].Zone = "example.com" },
		"node id":     func(r *agentv1.ApplyDNSClusterRequest) { r.NodeId = peerBID },
		"no primary":  func(r *agentv1.ApplyDNSClusterRequest) { r.Primary = nil },
	} {
		t.Run(name, func(t *testing.T) {
			req := shuffledVector()
			mutate(req)
			assert.NotEqual(t, base, mustDigest(t, req))
		})
	}
}

// Duplicate keys are invalid, but the digest still has to be a function of
// content alone, so equal-keyed elements sort by their remaining content.
func TestClusterDigestTotalOrderOnDuplicateKeys(t *testing.T) {
	dup := func() *agentv1.ApplyDNSClusterRequest {
		req := canonicalVector()
		req.TsigKeys = append(req.TsigKeys, &agentv1.DNSClusterTSIGKey{Name: req.TsigKeys[0].Name, Secret: seq(0x10)})
		req.Peers = append(req.Peers, &agentv1.DNSClusterPeer{NodeId: peerAID, Addresses: []string{"203.0.113.50"}, Pins: [][]byte{seq(0x30)}})
		req.Upstreams = append(req.Upstreams, &agentv1.DNSClusterUpstream{PrimaryNodeId: peerAID, TsigKey: "phc-0000000000004000800000000000000a-g3"})
		req.Secondaries = append(req.Secondaries, &agentv1.DNSClusterSecondaryZone{Zone: "example.net", PrimaryNodeId: peerBID})
		return req
	}
	base := mustDigest(t, dup())
	reordered := dup()
	slices.Reverse(reordered.TsigKeys)
	slices.Reverse(reordered.Peers)
	slices.Reverse(reordered.Upstreams)
	slices.Reverse(reordered.Secondaries)
	assert.Equal(t, base, mustDigest(t, reordered))
}

func TestClusterDigestRejectsUnencodableRequest(t *testing.T) {
	req := canonicalVector()
	req.Secondaries[0].Zone = "bad\xffzone"
	_, err := dnscluster.ClusterDigest(req)
	assert.Error(t, err)
}

func TestClusterDigestRejectsNilRequest(t *testing.T) {
	_, err := dnscluster.ClusterDigest(nil)
	require.Error(t, err)
}
