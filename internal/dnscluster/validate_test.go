package dnscluster_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
)

const (
	selfKey  = "phc-00000000000040008000000000000001-g1"
	peerAKey = "phc-0000000000004000800000000000000a-g2"
	peerBKey = "phc-0000000000004000800000000000000b-g1"
	peerCID  = "00000000-0000-4000-8000-00000000000c"
)

// validRequest is the digest fixture with a generation and its digest set.
func validRequest(t *testing.T) *agentv1.ApplyDNSClusterRequest {
	t.Helper()
	req := canonicalVector()
	req.Generation = 3
	seal(t, req)
	return req
}

// seal recomputes the request digest after a mutation.
func seal(t *testing.T, req *agentv1.ApplyDNSClusterRequest) {
	t.Helper()
	req.Digest = nil
	sum := mustDigest(t, req)
	req.Digest = sum[:]
}

// secretEncodings lists every secret and pin in the fixture as raw, hex and
// base64 text, none of which may appear in an error.
func secretEncodings() []string {
	var out []string
	for _, b := range [][]byte{seq(0x00), seq(0x80), seq(0xc0), seq(0x20), seq(0x40), seq(0x60), seq(0x10)} {
		out = append(out, string(b), hex.EncodeToString(b), base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b))
	}
	return out
}

func unknownField() []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1)
}

func TestValidateAcceptsFullSnapshot(t *testing.T) {
	req := validRequest(t)
	snap, err := dnscluster.Validate(req, selfID)
	require.NoError(t, err)

	assert.Equal(t, selfID, snap.NodeID)
	assert.Equal(t, uint64(3), snap.Generation)
	assert.Equal(t, req.Digest, snap.Digest[:])
	assert.Equal(t, map[string][]byte{selfKey: seq(0x00), peerAKey: seq(0x80), peerBKey: seq(0xc0)}, snap.Keys)
	assert.Equal(t, dnscluster.Peer{
		NodeID: peerAID,
		Addrs:  []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::a")},
		Pins:   [][]byte{seq(0x20), seq(0x40)},
	}, snap.Peers[peerAID])
	assert.Len(t, snap.Peers, 2)
	assert.Equal(t, &dnscluster.PrimaryRole{Key: selfKey, Publishers: []string{peerAID, peerBID}}, snap.Primary)
	assert.Equal(t, map[string]string{peerAID: peerAKey, peerBID: peerBKey}, snap.Upstreams)
	assert.Equal(t, map[string]string{"example.net": peerAID, "example.org": peerBID}, snap.Secondaries)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.11")}, snap.PublisherAddrs)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, snap.LocalAddrs)

	// The snapshot owns its bytes: changing the request does not change it.
	req.TsigKeys[0].Secret[0] ^= 1
	assert.Equal(t, seq(0x00), snap.Keys[selfKey])
}

func TestValidateAcceptsEmptySnapshot(t *testing.T) {
	req := &agentv1.ApplyDNSClusterRequest{Generation: 9, NodeId: selfID}
	seal(t, req)
	snap, err := dnscluster.Validate(req, selfID)
	require.NoError(t, err)
	assert.Empty(t, snap.Keys)
	assert.Nil(t, snap.Primary)
	assert.Empty(t, snap.LocalAddrs)
}

func TestValidateRejectsMalformedSelfID(t *testing.T) {
	self := strings.ReplaceAll(selfID, "-", "")
	req := &agentv1.ApplyDNSClusterRequest{Generation: 1, NodeId: self}
	seal(t, req)
	_, err := dnscluster.Validate(req, self)
	require.ErrorIs(t, err, dnscluster.ErrInvalidSnapshot)
	assert.Contains(t, err.Error(), "node_id")
}

func TestValidatePublisherOnlySnapshot(t *testing.T) {
	req := validRequest(t)
	req.Primary = nil
	req.TsigKeys = req.TsigKeys[1:]
	seal(t, req)
	_, err := dnscluster.Validate(req, selfID)
	require.NoError(t, err)
}

// A publisher is staged with every primary as an upstream before any zone
// of that primary is confirmed, so both ends can bring up their listeners
// and probe each other before the first transfer.
func TestValidateAcceptsUpstreamWithoutSecondaries(t *testing.T) {
	req := validRequest(t)
	req.Secondaries = nil
	seal(t, req)
	snap, err := dnscluster.Validate(req, selfID)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{peerAID: peerAKey, peerBID: peerBKey}, snap.Upstreams)
	assert.Empty(t, snap.Secondaries)
	assert.Len(t, snap.Peers, 2)

	// Publisher-only: an upstream is the sole reference to its key and peer.
	req = validRequest(t)
	req.Primary = nil
	req.TsigKeys = req.TsigKeys[1:]
	req.Secondaries = nil
	seal(t, req)
	snap, err = dnscluster.Validate(req, selfID)
	require.NoError(t, err)
	assert.Nil(t, snap.Primary)
	assert.Len(t, snap.Upstreams, 2)
}

func TestValidateRejects(t *testing.T) {
	type mutation func(*agentv1.ApplyDNSClusterRequest)
	badAddrs := map[string]string{
		"not an ip":      "nameserver",
		"mapped ipv4":    "::ffff:192.0.2.5",
		"loopback v4":    "127.0.0.1",
		"loopback v6":    "::1",
		"link-local v4":  "169.254.1.1",
		"link-local v6":  "fe80::1",
		"multicast v4":   "224.0.0.1",
		"multicast v6":   "ff02::1",
		"unspecified v4": "0.0.0.0",
		"unspecified v6": "::",
		"broadcast":      "255.255.255.255",
		"cidr":           "192.0.2.0/24",
		"zone id":        "2001:db8::5%eth0",
		"port v4":        "192.0.2.5:853",
		"port v6":        "[2001:db8::5]:853",
		"non-canonical":  "2001:DB8::5",
		"padded":         " 192.0.2.5",
		"empty":          "",
	}
	cases := map[string]struct {
		mutate mutation
		want   string
		keep   bool // keep the stale digest instead of resealing
	}{
		"generation zero":     {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Generation = 0 }, want: "generation"},
		"node id mismatch":    {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.NodeId = peerCID }, want: "node_id"},
		"node id malformed":   {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.NodeId = "{" + selfID + "}" }, want: "node_id"},
		"digest short":        {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Digest = r.Digest[:31] }, want: "digest", keep: true},
		"digest wrong":        {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.LocalAddresses = r.LocalAddresses[:1] }, want: "digest", keep: true},
		"digest missing":      {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Digest = nil }, want: "digest", keep: true},
		"oversize":            {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.NodeId = strings.Repeat("a", 3145728) }, want: "3145728", keep: true},
		"unknown top field":   {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.ProtoReflect().SetUnknown(unknownField()) }, want: "unknown"},
		"unknown key field":   {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.TsigKeys[1].ProtoReflect().SetUnknown(unknownField()) }, want: "unknown"},
		"unknown peer field":  {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[1].ProtoReflect().SetUnknown(unknownField()) }, want: "unknown"},
		"unknown primary":     {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Primary.ProtoReflect().SetUnknown(unknownField()) }, want: "unknown"},
		"unknown upstream":    {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Upstreams[0].ProtoReflect().SetUnknown(unknownField()) }, want: "unknown"},
		"unknown secondary":   {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Secondaries[1].ProtoReflect().SetUnknown(unknownField()) }, want: "unknown"},
		"key name uppercase":  {mutate: renameKey(selfKey, strings.ToUpper(selfKey)), want: "tsig_keys[0].name"},
		"key name generation": {mutate: renameKey(selfKey, "phc-00000000000040008000000000000001-g0"), want: "tsig_keys[0].name"},
		"key name short hex":  {mutate: renameKey(selfKey, "phc-0000000000004000800000000000001-g1"), want: "tsig_keys[0].name"},
		"key name prefix":     {mutate: renameKey(selfKey, "key-00000000000040008000000000000001-g1"), want: "tsig_keys[0].name"},
		"secret short":        {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.TsigKeys[1].Secret = r.TsigKeys[1].Secret[:31] }, want: "tsig_keys[1].secret"},
		"secret long":         {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.TsigKeys[1].Secret = append(r.TsigKeys[1].Secret, 1) }, want: "tsig_keys[1].secret"},
		"duplicate key": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.TsigKeys = append(r.TsigKeys, &agentv1.DNSClusterTSIGKey{Name: peerAKey, Secret: seq(0x10)})
		}, want: "duplicate"},
		"extra secret": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.TsigKeys = append(r.TsigKeys, &agentv1.DNSClusterTSIGKey{Name: "phc-0000000000004000800000000000000a-g3", Secret: seq(0x10)})
		}, want: "not referenced"},
		"pin short":      {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[0].Pins[1] = r.Peers[0].Pins[1][:16] }, want: "peers[0].pins[1]"},
		"no pins":        {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[1].Pins = nil }, want: "peers[1].pins"},
		"no addresses":   {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[1].Addresses = nil }, want: "peers[1].addresses"},
		"duplicate pin":  {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[0].Pins[1] = seq(0x20) }, want: "duplicate"},
		"duplicate addr": {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[0].Addresses[1] = "192.0.2.10" }, want: "duplicate"},
		"address shared by peers": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Peers[1].Addresses[0] = "192.0.2.10"
		}, want: "duplicate"},
		"duplicate peer": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Peers = append(r.Peers, &agentv1.DNSClusterPeer{NodeId: peerAID, Addresses: []string{"203.0.113.50"}, Pins: [][]byte{seq(0x10)}})
		}, want: "duplicate"},
		"peer is self": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Peers = append(r.Peers, &agentv1.DNSClusterPeer{NodeId: selfID, Addresses: []string{"203.0.113.50"}, Pins: [][]byte{seq(0x10)}})
		}, want: "this node"},
		"peer id malformed": {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[0].NodeId = "not-a-uuid" }, want: "peers[0].node_id"},
		"unreferenced peer": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Peers = append(r.Peers, &agentv1.DNSClusterPeer{NodeId: peerCID, Addresses: []string{"203.0.113.50"}, Pins: [][]byte{seq(0x10)}})
		}, want: "not referenced"},
		"primary key missing": {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Primary.TsigKey = "" }, want: "primary.tsig_key"},
		"primary key unknown": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Primary.TsigKey = "phc-00000000000040008000000000000001-g7"
		}, want: "primary.tsig_key"},
		"primary key of another node": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Primary.TsigKey = peerAKey
			r.Upstreams = r.Upstreams[1:]
			r.Secondaries = r.Secondaries[1:]
			r.TsigKeys = r.TsigKeys[1:]
		}, want: "primary.tsig_key"},
		"publisher not a peer": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Primary.PublisherNodeIds = append(r.Primary.PublisherNodeIds, peerCID)
		}, want: "primary.publisher_node_ids[2]"},
		"publisher is self": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Primary.PublisherNodeIds = append(r.Primary.PublisherNodeIds, selfID)
		}, want: "primary.publisher_node_ids[2]"},
		"publisher duplicate": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Primary.PublisherNodeIds = append(r.Primary.PublisherNodeIds, peerAID)
		}, want: "duplicate"},
		"publisher malformed": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Primary.PublisherNodeIds[0] = "{" + peerAID + "}"
		}, want: "primary.publisher_node_ids[0]"},
		"upstream not a peer": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Upstreams[0].PrimaryNodeId = peerCID
			r.Upstreams[0].TsigKey = "phc-0000000000004000800000000000000c-g1"
			r.TsigKeys[1].Name = "phc-0000000000004000800000000000000c-g1"
			r.Secondaries[0].PrimaryNodeId = peerCID
		}, want: "upstreams[0].primary_node_id"},
		"upstream is self": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Upstreams = append(r.Upstreams, &agentv1.DNSClusterUpstream{PrimaryNodeId: selfID, TsigKey: selfKey})
		}, want: "upstreams[2].primary_node_id"},
		"upstream duplicate": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Upstreams = append(r.Upstreams, &agentv1.DNSClusterUpstream{PrimaryNodeId: peerAID, TsigKey: peerAKey})
		}, want: "duplicate"},
		"upstream malformed": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Upstreams[1].PrimaryNodeId = strings.ReplaceAll(peerBID, "-", "")
		}, want: "upstreams[1].primary_node_id"},
		"upstream key of another primary": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Upstreams[0].TsigKey = peerBKey
			r.TsigKeys = slicesDelete(r.TsigKeys, 1)
		}, want: "upstreams[0].tsig_key"},
		"upstream key unknown": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Upstreams[0].TsigKey = "phc-0000000000004000800000000000000a-g9"
		}, want: "upstreams[0].tsig_key"},
		"zone uppercase":      {mutate: zone("Example.net"), want: "secondaries[0].zone"},
		"zone trailing dot":   {mutate: zone("example.net."), want: "secondaries[0].zone"},
		"zone empty label":    {mutate: zone("example..net"), want: "secondaries[0].zone"},
		"zone empty":          {mutate: zone(""), want: "secondaries[0].zone"},
		"zone bracket":        {mutate: zone("example]net"), want: "secondaries[0].zone"},
		"zone too long":       {mutate: zone(strings.Repeat("a.", 126) + "net"), want: "secondaries[0].zone"},
		"zone label too long": {mutate: zone(strings.Repeat("a", 64) + ".net"), want: "secondaries[0].zone"},
		"zone duplicate": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Secondaries = append(r.Secondaries, &agentv1.DNSClusterSecondaryZone{Zone: "example.net", PrimaryNodeId: peerBID})
		}, want: "duplicate"},
		"zone duplicate after lowercase": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Secondaries = append(r.Secondaries, &agentv1.DNSClusterSecondaryZone{Zone: "EXAMPLE.net", PrimaryNodeId: peerBID})
		}, want: "secondaries[2].zone"},
		"secondary without upstream": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Secondaries = append(r.Secondaries, &agentv1.DNSClusterSecondaryZone{Zone: "example.com", PrimaryNodeId: peerCID})
		}, want: "secondaries[2].primary_node_id"},
		"secondary from self": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.Secondaries = append(r.Secondaries, &agentv1.DNSClusterSecondaryZone{Zone: "example.com", PrimaryNodeId: selfID})
		}, want: "secondaries[2].primary_node_id"},
		"local addresses empty": {mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.LocalAddresses = nil }, want: "local_addresses"},
		"local duplicate": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.LocalAddresses = append(r.LocalAddresses, "192.0.2.1")
		}, want: "duplicate"},
		"publisher address duplicate": {mutate: func(r *agentv1.ApplyDNSClusterRequest) {
			r.PublisherAddresses = append(r.PublisherAddresses, "192.0.2.10")
		}, want: "duplicate"},
	}
	for name, addr := range badAddrs {
		cases["peer address "+name] = struct {
			mutate mutation
			want   string
			keep   bool
		}{mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.Peers[1].Addresses[1] = addr }, want: "peers[1].addresses[1]"}
		cases["publisher address "+name] = struct {
			mutate mutation
			want   string
			keep   bool
		}{mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.PublisherAddresses[2] = addr }, want: "publisher_addresses[2]"}
		cases["local address "+name] = struct {
			mutate mutation
			want   string
			keep   bool
		}{mutate: func(r *agentv1.ApplyDNSClusterRequest) { r.LocalAddresses[1] = addr }, want: "local_addresses[1]"}
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := validRequest(t)
			tc.mutate(req)
			if !tc.keep {
				seal(t, req)
			}
			snap, err := dnscluster.Validate(req, selfID)
			require.Error(t, err)
			assert.Nil(t, snap)
			assert.True(t, errors.Is(err, dnscluster.ErrInvalidSnapshot), "%v", err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Less(t, len(err.Error()), 512, "errors stay short")
			for _, secret := range secretEncodings() {
				assert.NotContains(t, err.Error(), secret)
			}
		})
	}
}

func renameKey(from, to string) func(*agentv1.ApplyDNSClusterRequest) {
	return func(r *agentv1.ApplyDNSClusterRequest) {
		for _, k := range r.TsigKeys {
			if k.Name == from {
				k.Name = to
			}
		}
		if r.Primary.TsigKey == from {
			r.Primary.TsigKey = to
		}
	}
}

func zone(name string) func(*agentv1.ApplyDNSClusterRequest) {
	return func(r *agentv1.ApplyDNSClusterRequest) { r.Secondaries[0].Zone = name }
}

func slicesDelete(keys []*agentv1.DNSClusterTSIGKey, i int) []*agentv1.DNSClusterTSIGKey {
	return append(keys[:i:i], keys[i+1:]...)
}

func TestValidateTSIGNameLength(t *testing.T) {
	for _, length := range []int{63, 64, 256} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			req := validRequest(t)
			name := strings.TrimSuffix(selfKey, "1") + strings.Repeat("1", length-len(selfKey)+1)
			renameKey(selfKey, name)(req)
			seal(t, req)
			_, err := dnscluster.Validate(req, selfID)
			if length <= 63 {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, dnscluster.ErrInvalidSnapshot)
				assert.Contains(t, err.Error(), "tsig_keys[0].name")
			}
		})
	}
}

// Exercise a near-limit peer without imposing a smaller pin-count limit.
// Run with -timeout to detect quadratic duplicate checking.
func TestValidateLargePinSet(t *testing.T) {
	req := validRequest(t)
	req.Peers[0].Pins = make([][]byte, 80000)
	for i := range req.Peers[0].Pins {
		pin := make([]byte, 32)
		binary.BigEndian.PutUint64(pin[24:], uint64(i))
		req.Peers[0].Pins[i] = pin
	}
	seal(t, req)
	require.Less(t, proto.Size(req), dnscluster.MaxSnapshotBytes)
	snap, err := dnscluster.Validate(req, selfID)
	require.NoError(t, err)
	require.Len(t, snap.Peers[peerAID].Pins, len(req.Peers[0].Pins))
	assert.Equal(t, req.Peers[0].Pins[79999], snap.Peers[peerAID].Pins[79999])

	req.Peers[0].Pins = append(req.Peers[0].Pins, bytes.Clone(req.Peers[0].Pins[0]))
	seal(t, req)
	_, err = dnscluster.Validate(req, selfID)
	require.ErrorIs(t, err, dnscluster.ErrInvalidSnapshot)
	assert.Contains(t, err.Error(), "duplicates a pin")
}
