// Package dnscluster holds the DNS cluster snapshot contract shared with the panel.
package dnscluster

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// ClusterDigest is SHA-256 over the deterministic protobuf encoding of a
// canonical copy of req: every repeated field sorted, generation and digest
// zeroed. Elements sort by their key and then by the rest of their content, so
// the digest depends on content alone even when keys repeat. The panel
// computes the same value; testdata/digest_vector.bin pins the canonical bytes
// for both.
func ClusterDigest(req *agentv1.ApplyDNSClusterRequest) ([32]byte, error) {
	if req == nil {
		return [32]byte{}, fmt.Errorf("encode dns cluster snapshot: request is nil")
	}
	det := proto.MarshalOptions{Deterministic: true}
	c := proto.CloneOf(req)
	c.Generation = 0
	c.Digest = nil
	slices.SortFunc(c.TsigKeys, func(a, b *agentv1.DNSClusterTSIGKey) int {
		return cmp.Or(cmp.Compare(a.GetName(), b.GetName()), bytes.Compare(a.GetSecret(), b.GetSecret()))
	})
	peerWire := make(map[*agentv1.DNSClusterPeer][]byte, len(c.Peers))
	for _, p := range c.Peers {
		slices.Sort(p.Addresses)
		slices.SortFunc(p.Pins, bytes.Compare)
		wire, err := det.Marshal(p)
		if err != nil {
			return [32]byte{}, fmt.Errorf("encode dns cluster peer: %w", err)
		}
		peerWire[p] = wire
	}
	slices.SortFunc(c.Peers, func(a, b *agentv1.DNSClusterPeer) int {
		return cmp.Or(cmp.Compare(a.GetNodeId(), b.GetNodeId()), bytes.Compare(peerWire[a], peerWire[b]))
	})
	if c.Primary != nil {
		slices.Sort(c.Primary.PublisherNodeIds)
	}
	slices.SortFunc(c.Upstreams, func(a, b *agentv1.DNSClusterUpstream) int {
		return cmp.Or(cmp.Compare(a.GetPrimaryNodeId(), b.GetPrimaryNodeId()), cmp.Compare(a.GetTsigKey(), b.GetTsigKey()))
	})
	slices.SortFunc(c.Secondaries, func(a, b *agentv1.DNSClusterSecondaryZone) int {
		return cmp.Or(cmp.Compare(a.GetZone(), b.GetZone()), cmp.Compare(a.GetPrimaryNodeId(), b.GetPrimaryNodeId()))
	})
	slices.Sort(c.PublisherAddresses)
	slices.Sort(c.LocalAddresses)
	wire, err := det.Marshal(c)
	if err != nil {
		return [32]byte{}, fmt.Errorf("encode dns cluster snapshot: %w", err)
	}
	return sha256.Sum256(wire), nil
}
