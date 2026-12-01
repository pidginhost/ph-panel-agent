package dnscluster

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
)

// MaxSnapshotBytes is the largest encoded ApplyDNSClusterRequest accepted.
const MaxSnapshotBytes = 3145728

// ErrInvalidSnapshot wraps every Validate rejection. Messages name the field
// and index, never secret or pin bytes.
var ErrInvalidSnapshot = errors.New("invalid dns cluster snapshot")

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tsigNameRe = regexp.MustCompile(`^phc-([0-9a-f]{32})-g[1-9][0-9]*$`)
	labelRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Snapshot is a validated ApplyDNSClusterRequest. It owns its byte slices.
type Snapshot struct {
	NodeID         string
	Generation     uint64
	Digest         [32]byte
	Keys           map[string][]byte // TSIG key name to 32-byte secret
	Peers          map[string]Peer
	Primary        *PrimaryRole
	Upstreams      map[string]string // primary node id to TSIG key name
	Secondaries    map[string]string // zone to primary node id
	PublisherAddrs []netip.Addr      // sorted
	LocalAddrs     []netip.Addr      // sorted
}

// Peer is another node this one transfers zones with. Addrs and Pins are sorted.
type Peer struct {
	NodeID string
	Addrs  []netip.Addr
	Pins   [][]byte
}

// PrimaryRole is this node's primary role: its TSIG key and the sorted
// publisher node ids allowed to transfer from it.
type PrimaryRole struct {
	Key        string
	Publishers []string
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidSnapshot}, args...)...)
}

// Validate checks a full cluster snapshot for this node before anything is
// stored or applied, and returns it in resolved form. The whole request is
// rejected on any invalid entry.
func Validate(req *agentv1.ApplyDNSClusterRequest, selfNodeID string) (*Snapshot, error) {
	if size := proto.Size(req); size > MaxSnapshotBytes {
		return nil, invalid("request is %d bytes, limit %d", size, MaxSnapshotBytes)
	}
	if hasUnknownFields(req.ProtoReflect()) {
		return nil, invalid("request carries unknown fields")
	}
	if req.GetGeneration() == 0 {
		return nil, invalid("generation must be greater than zero")
	}
	if !uuidRe.MatchString(req.GetNodeId()) || req.GetNodeId() != selfNodeID {
		return nil, invalid("node_id does not name this node")
	}
	sum, err := ClusterDigest(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidSnapshot, err)
	}
	if !bytes.Equal(req.GetDigest(), sum[:]) {
		return nil, invalid("digest does not match the snapshot content")
	}
	selfHex := strings.ReplaceAll(selfNodeID, "-", "")
	s := &Snapshot{
		NodeID: selfNodeID, Generation: req.GetGeneration(), Digest: sum,
		Keys: map[string][]byte{}, Peers: map[string]Peer{}, Upstreams: map[string]string{}, Secondaries: map[string]string{},
	}

	keyOwner := map[string]string{} // key name to owning node id hex
	for i, k := range req.GetTsigKeys() {
		// The accepted spelling is one DNS label, including the generation.
		if len(k.GetName()) > 63 {
			return nil, invalid("tsig_keys[%d].name exceeds one DNS label", i)
		}
		m := tsigNameRe.FindStringSubmatch(k.GetName())
		if m == nil {
			return nil, invalid("tsig_keys[%d].name is not phc-<node hex>-g<generation>", i)
		}
		if _, dup := s.Keys[k.GetName()]; dup {
			return nil, invalid("tsig_keys[%d] duplicates key %s", i, k.GetName())
		}
		if len(k.GetSecret()) != 32 {
			return nil, invalid("tsig_keys[%d].secret is %d bytes, want 32", i, len(k.GetSecret()))
		}
		s.Keys[k.GetName()] = bytes.Clone(k.GetSecret())
		keyOwner[k.GetName()] = m[1]
	}
	referenced := map[string]bool{}

	seenAddr := map[netip.Addr]bool{}
	for i, p := range req.GetPeers() {
		id := p.GetNodeId()
		if !uuidRe.MatchString(id) {
			return nil, invalid("peers[%d].node_id is not a lowercase UUID", i)
		}
		if id == selfNodeID {
			return nil, invalid("peers[%d] is this node", i)
		}
		if _, dup := s.Peers[id]; dup {
			return nil, invalid("peers[%d] duplicates peer %s", i, id)
		}
		if len(p.GetAddresses()) == 0 {
			return nil, invalid("peers[%d].addresses is empty", i)
		}
		if len(p.GetPins()) == 0 {
			return nil, invalid("peers[%d].pins is empty", i)
		}
		peer := Peer{NodeID: id}
		for j, a := range p.GetAddresses() {
			addr, err := parseUnicast(a)
			if err != nil {
				return nil, invalid("peers[%d].addresses[%d] %v", i, j, err)
			}
			if seenAddr[addr] {
				return nil, invalid("peers[%d].addresses[%d] duplicates an address", i, j)
			}
			seenAddr[addr] = true
			peer.Addrs = append(peer.Addrs, addr)
		}
		seenPins := make(map[[32]byte]bool, len(p.GetPins()))
		for j, pin := range p.GetPins() {
			if len(pin) != 32 {
				return nil, invalid("peers[%d].pins[%d] is %d bytes, want 32", i, j, len(pin))
			}
			if seenPins[[32]byte(pin)] {
				return nil, invalid("peers[%d].pins[%d] duplicates a pin", i, j)
			}
			seenPins[[32]byte(pin)] = true
			peer.Pins = append(peer.Pins, bytes.Clone(pin))
		}
		slices.SortFunc(peer.Addrs, netip.Addr.Compare)
		slices.SortFunc(peer.Pins, bytes.Compare)
		s.Peers[id] = peer
	}
	peerUsed := map[string]bool{}

	if pr := req.GetPrimary(); pr != nil {
		key := pr.GetTsigKey()
		if _, ok := s.Keys[key]; !ok || keyOwner[key] != selfHex {
			return nil, invalid("primary.tsig_key is not a key of this node in tsig_keys")
		}
		referenced[key] = true
		role := &PrimaryRole{Key: key}
		for i, id := range pr.GetPublisherNodeIds() {
			if _, ok := s.Peers[id]; !ok {
				return nil, invalid("primary.publisher_node_ids[%d] is not a peer", i)
			}
			if peerUsed[id] {
				return nil, invalid("primary.publisher_node_ids[%d] duplicates publisher %s", i, id)
			}
			role.Publishers = append(role.Publishers, id)
			peerUsed[id] = true
		}
		slices.Sort(role.Publishers)
		s.Primary = role
	}

	for i, u := range req.GetUpstreams() {
		id := u.GetPrimaryNodeId()
		if _, ok := s.Peers[id]; !ok {
			return nil, invalid("upstreams[%d].primary_node_id is not a peer", i)
		}
		if _, dup := s.Upstreams[id]; dup {
			return nil, invalid("upstreams[%d] duplicates upstream %s", i, id)
		}
		key := u.GetTsigKey()
		if _, ok := s.Keys[key]; !ok || keyOwner[key] != strings.ReplaceAll(id, "-", "") {
			return nil, invalid("upstreams[%d].tsig_key is not a key of primary %s in tsig_keys", i, id)
		}
		referenced[key] = true
		s.Upstreams[id] = key
		peerUsed[id] = true
	}

	// An upstream may have no secondary zone yet: a publisher is staged with
	// every primary before that primary's zones are confirmed.
	for i, z := range req.GetSecondaries() {
		if err := checkZone(z.GetZone()); err != nil {
			return nil, invalid("secondaries[%d].zone %v", i, err)
		}
		if _, dup := s.Secondaries[z.GetZone()]; dup {
			return nil, invalid("secondaries[%d] duplicates zone %s", i, z.GetZone())
		}
		id := z.GetPrimaryNodeId()
		if _, ok := s.Upstreams[id]; !ok {
			return nil, invalid("secondaries[%d].primary_node_id has no upstream", i)
		}
		s.Secondaries[z.GetZone()] = id
	}

	for i, k := range req.GetTsigKeys() {
		if !referenced[k.GetName()] {
			return nil, invalid("tsig_keys[%d] %s is not referenced by the primary role or an upstream", i, k.GetName())
		}
	}
	for i, p := range req.GetPeers() {
		if !peerUsed[p.GetNodeId()] {
			return nil, invalid("peers[%d] %s is not referenced by the primary role or an upstream", i, p.GetNodeId())
		}
	}
	if s.PublisherAddrs, err = parseAddrList("publisher_addresses", req.GetPublisherAddresses()); err != nil {
		return nil, err
	}
	if s.LocalAddrs, err = parseAddrList("local_addresses", req.GetLocalAddresses()); err != nil {
		return nil, err
	}
	if len(s.LocalAddrs) == 0 && participating(req) {
		return nil, invalid("local_addresses is empty")
	}
	return s, nil
}

// participating reports whether the snapshot gives this node any cluster
// role. A snapshot that does not only withdraws earlier participation.
func participating(req *agentv1.ApplyDNSClusterRequest) bool {
	return req.GetPrimary() != nil || len(req.GetTsigKeys()) > 0 || len(req.GetPeers()) > 0 ||
		len(req.GetUpstreams()) > 0 || len(req.GetSecondaries()) > 0
}

func parseAddrList(field string, in []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(in))
	seen := make(map[netip.Addr]bool, len(in))
	for i, a := range in {
		addr, err := parseUnicast(a)
		if err != nil {
			return nil, invalid("%s[%d] %v", field, i, err)
		}
		if seen[addr] {
			return nil, invalid("%s[%d] duplicates an address", field, i)
		}
		seen[addr] = true
		out = append(out, addr)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out, nil
}

// parseUnicast accepts only a canonical literal global unicast address
// (private ranges included): no prefix, port, zone or IPv4-mapped form.
// Requiring the canonical spelling keeps one address from having two keys.
func parseUnicast(s string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(s)
	switch {
	case err != nil:
		return netip.Addr{}, errors.New("is not a literal IP address")
	case addr.Zone() != "" || addr.Is4In6():
		return netip.Addr{}, errors.New("has a zone or IPv4-mapped form")
	case !addr.IsGlobalUnicast():
		return netip.Addr{}, errors.New("is not a unicast address")
	case addr.String() != s:
		return netip.Addr{}, errors.New("is not in canonical form")
	}
	return addr, nil
}

// checkZone accepts a canonical zone name: lowercase LDH labels, no trailing
// dot, at most 253 bytes. Knot item syntax cannot carry anything else safely.
func checkZone(zone string) error {
	if len(zone) == 0 || len(zone) > 253 {
		return fmt.Errorf("is %d bytes, want 1 to 253", len(zone))
	}
	for _, label := range strings.Split(zone, ".") {
		if !labelRe.MatchString(label) {
			return errors.New("is not a lowercase name without a trailing dot")
		}
	}
	return nil
}

// hasUnknownFields reports unknown fields on m or any message below it.
func hasUnknownFields(m protoreflect.Message) bool {
	if len(m.GetUnknown()) > 0 {
		return true
	}
	found := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			if fd.MapValue().Message() != nil {
				v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
					found = hasUnknownFields(mv.Message())
					return !found
				})
			}
		case fd.IsList():
			if fd.Message() != nil {
				for i, l := 0, v.List(); i < l.Len() && !found; i++ {
					found = hasUnknownFields(l.Get(i).Message())
				}
			}
		case fd.Message() != nil:
			found = hasUnknownFields(v.Message())
		}
		return !found
	})
	return found
}
