package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dnscluster"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns"
	"github.com/pidginhost/phpanel-server-agent/internal/provisioner/dns/knot"
)

// clusterProvisioner defines the zone promotion and health methods.
type clusterProvisioner interface {
	PromoteZone(ctx context.Context, zone string, cfg knot.PrimaryZoneConfig) error
	ZoneHealth(ctx context.Context) ([]knot.ZoneHealthInfo, error)
}

type dnssecProvisioner interface {
	DNSSECStatus(ctx context.Context, zone string) (knot.DNSSECStatusInfo, error)
	SetDNSSEC(ctx context.Context, zone string, enabled bool, policy string) (knot.DNSSECStatusInfo, error)
	RotateDNSSECKey(ctx context.Context, zone, keyType string) error
	ConfirmDNSSECKSKSubmitted(ctx context.Context, zone string, parentDSTTLSeconds uint32) error
}

// ClusterApplier applies DNS cluster snapshots and reads their durable results.
type ClusterApplier interface {
	Apply(ctx context.Context, req *agentv1.ApplyDNSClusterRequest) (*agentv1.ApplyDNSClusterResponse, error)
	Result(ctx context.Context, req *agentv1.DNSClusterResultRequest) (*agentv1.ApplyDNSClusterResponse, error)
}

type dnsService struct {
	agentv1.UnimplementedDNSServiceServer
	prov    dns.DNSProvisioner
	cluster clusterProvisioner
	dnssec  dnssecProvisioner
	applier ClusterApplier
}

// WithClusterApplier wires the DNS cluster applier. Call it before serving.
func (s *dnsService) WithClusterApplier(a ClusterApplier) { s.applier = a }

func newDNSService(prov dns.DNSProvisioner) *dnsService {
	svc := &dnsService{prov: prov}
	if cp, ok := prov.(clusterProvisioner); ok {
		svc.cluster = cp
	}
	if dp, ok := prov.(dnssecProvisioner); ok {
		svc.dnssec = dp
	}
	return svc
}

// NewDNSService creates a DNS gRPC service handler backed by the given provisioner.
func NewDNSService(prov dns.DNSProvisioner) agentv1.DNSServiceServer {
	return newDNSService(prov)
}

func (s *dnsService) ManageZone(ctx context.Context, req *agentv1.ManageZoneRequest) (*agentv1.ManageZoneResponse, error) {
	if req.Zone == "" {
		return &agentv1.ManageZoneResponse{Success: false, Message: "zone name is required"}, nil
	}

	var err error
	switch req.Action {
	case agentv1.ZoneAction_ZONE_CREATE:
		_, err = s.prov.CreateZone(ctx, req.Zone)
	case agentv1.ZoneAction_ZONE_DELETE:
		err = s.prov.DeleteZone(ctx, req.Zone)
	default:
		return &agentv1.ManageZoneResponse{Success: false, Message: fmt.Sprintf("unknown action: %v", req.Action)}, nil
	}

	if refused := clusterRefusal(err); refused != nil {
		return nil, refused
	}
	if err != nil {
		return &agentv1.ManageZoneResponse{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response, not gRPC error
	}
	return &agentv1.ManageZoneResponse{Success: true, Message: "ok"}, nil
}

func (s *dnsService) SyncZoneRecords(ctx context.Context, req *agentv1.SyncZoneRecordsRequest) (*agentv1.SyncZoneRecordsResponse, error) {
	if req.Zone == "" {
		return &agentv1.SyncZoneRecordsResponse{Success: false, Message: "zone name is required"}, nil
	}

	desired := make([]provisioner.DNSRecord, 0, len(req.Records))
	for _, r := range req.Records {
		desired = append(desired, provisioner.DNSRecord{
			Name: r.Name,
			Type: r.Type,
			Data: r.Data,
			TTL:  r.Ttl,
		})
	}

	if err := s.prov.SyncRecords(ctx, req.Zone, desired); err != nil {
		if refused := clusterRefusal(err); refused != nil {
			return nil, refused
		}
		return &agentv1.SyncZoneRecordsResponse{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
	}

	return &agentv1.SyncZoneRecordsResponse{Success: true, Message: "ok"}, nil
}

func (s *dnsService) ListZones(ctx context.Context, _ *agentv1.ListZonesRequest) (*agentv1.ListZonesResponse, error) {
	zones, err := s.prov.ListZones(ctx)
	if err != nil {
		return nil, fmt.Errorf("list zones: %w", err)
	}

	var infos []*agentv1.ZoneInfo
	for _, z := range zones {
		var role string
		switch z.Role {
		case "slave", "secondary":
			role = "secondary"
		case "master", "primary":
			role = ""
		}
		infos = append(infos, &agentv1.ZoneInfo{
			Name:   z.Name,
			Role:   role,
			Serial: z.Serial,
		})
	}

	return &agentv1.ListZonesResponse{Zones: infos}, nil
}

const (
	zoneHealthMaxPage  = 500
	zoneHealthMaxBytes = 3 << 20
)

var errInventoryChanged = status.Error(codes.FailedPrecondition, "inventory changed; restart the read")

// ZoneHealth returns every zone when page_size is 0, as old callers expect,
// or one page ordered by zone name. Neither form returns a partial
// inventory: oversized or stale reads fail instead.
func (s *dnsService) ZoneHealth(ctx context.Context, req *agentv1.ZoneHealthRequest) (*agentv1.ZoneHealthResponse, error) {
	if s.cluster == nil {
		return nil, fmt.Errorf("cluster features not available")
	}
	if req.GetPageSize() > zoneHealthMaxPage {
		return nil, status.Errorf(codes.InvalidArgument, "page_size must be at most %d", zoneHealthMaxPage)
	}
	var cursorGeneration uint64
	var after string
	if req.GetCursor() != "" {
		if req.GetPageSize() == 0 {
			return nil, status.Error(codes.InvalidArgument, "cursor requires page_size")
		}
		var ok bool
		if cursorGeneration, after, ok = decodeZoneHealthCursor(req.GetCursor()); !ok {
			return nil, status.Error(codes.InvalidArgument, "invalid cursor")
		}
	}

	health, err := s.cluster.ZoneHealth(ctx)
	if err != nil {
		return nil, fmt.Errorf("zone health: %w", err)
	}

	statuses := make([]*agentv1.ZoneHealthStatus, 0, len(health))
	for _, h := range health {
		statuses = append(statuses, &agentv1.ZoneHealthStatus{
			Zone:      h.Zone,
			Type:      h.Type,
			Serial:    h.Serial,
			NextEvent: h.NextEvent,
			ExpiresIn: h.ExpiresIn,
			Details:   h.Details,
		})
	}
	resp := &agentv1.ZoneHealthResponse{InventoryGeneration: zoneInventoryGeneration(statuses)}
	if req.GetCursor() != "" && cursorGeneration != resp.InventoryGeneration {
		return nil, errInventoryChanged
	}

	if req.GetPageSize() == 0 {
		resp.Zones = statuses
		if proto.Size(resp) > zoneHealthMaxBytes {
			return nil, status.Errorf(codes.ResourceExhausted, "zone health exceeds %d bytes; request pages with page_size", zoneHealthMaxBytes)
		}
		return resp, nil
	}

	slices.SortFunc(statuses, func(a, b *agentv1.ZoneHealthStatus) int { return cmp.Compare(a.Zone, b.Zone) })
	start, found := slices.BinarySearchFunc(statuses, after, func(z *agentv1.ZoneHealthStatus, name string) int {
		return cmp.Compare(z.Zone, name)
	})
	if found {
		start++
	}
	size := proto.Size(resp)
	end := start
	for end < len(statuses) && end-start < int(req.GetPageSize()) {
		// Field 1 entry plus the next_cursor this entry would produce.
		entry := 1 + protowire.SizeBytes(proto.Size(statuses[end]))
		cursor := 1 + protowire.SizeBytes(base64.RawURLEncoding.EncodedLen(8+len(statuses[end].Zone)))
		if size+entry+cursor > zoneHealthMaxBytes {
			break
		}
		size += entry
		end++
	}
	if end == start && start < len(statuses) {
		return nil, status.Errorf(codes.ResourceExhausted, "zone %s health exceeds %d bytes", statuses[start].Zone, zoneHealthMaxBytes)
	}
	resp.Zones = statuses[start:end]
	if end < len(statuses) {
		resp.NextCursor = encodeZoneHealthCursor(resp.InventoryGeneration, statuses[end-1].Zone)
	}
	return resp, nil
}

// zoneInventoryGeneration hashes the sorted (zone, role) set, so any
// membership or role change invalidates outstanding cursors.
func zoneInventoryGeneration(statuses []*agentv1.ZoneHealthStatus) uint64 {
	pairs := make([]string, 0, len(statuses))
	for _, z := range statuses {
		pairs = append(pairs, z.Zone+"\x00"+z.Type+"\x00")
	}
	slices.Sort(pairs)
	h := sha256.New()
	for _, p := range pairs {
		h.Write([]byte(p))
	}
	return binary.BigEndian.Uint64(h.Sum(nil))
}

func encodeZoneHealthCursor(generation uint64, lastZone string) string {
	return base64.RawURLEncoding.EncodeToString(append(binary.BigEndian.AppendUint64(nil, generation), lastZone...))
}

func decodeZoneHealthCursor(cursor string) (generation uint64, lastZone string, ok bool) {
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) <= 8 {
		return 0, "", false
	}
	return binary.BigEndian.Uint64(raw), string(raw[8:]), true
}

// ApplyDNSCluster applies a full cluster snapshot through the wired applier.
func (s *dnsService) ApplyDNSCluster(ctx context.Context, req *agentv1.ApplyDNSClusterRequest) (*agentv1.ApplyDNSClusterResponse, error) {
	if s.applier == nil {
		return nil, errNoClusterApplier
	}
	return s.applier.Apply(ctx, req)
}

// DNSClusterResult reads the durable result of an applied generation.
func (s *dnsService) DNSClusterResult(ctx context.Context, req *agentv1.DNSClusterResultRequest) (*agentv1.ApplyDNSClusterResponse, error) {
	if s.applier == nil {
		return nil, errNoClusterApplier
	}
	return s.applier.Result(ctx, req)
}

// clusterRefusal maps a refused change to a zone the DNS cluster manages to
// FailedPrecondition, so the caller does not retry it; nil otherwise.
func clusterRefusal(err error) error {
	if errors.Is(err, dnscluster.ErrManagedZone) || errors.Is(err, dnscluster.ErrSecondaryZone) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	return nil
}

var errNoClusterApplier = status.Error(codes.Unavailable, "dns cluster applier not available")

func (s *dnsService) PromoteZone(ctx context.Context, req *agentv1.PromoteZoneRequest) (*agentv1.PromoteZoneResponse, error) {
	if s.cluster == nil {
		return &agentv1.PromoteZoneResponse{Success: false, Message: "cluster features not available"}, nil
	}
	if req.Zone == "" {
		return &agentv1.PromoteZoneResponse{Success: false, Message: "zone name is required"}, nil
	}

	if err := s.cluster.PromoteZone(ctx, req.Zone, knot.PrimaryZoneConfig{
		NotifyRemotes: req.NotifyRemotes,
		ACL:           req.Acl,
	}); err != nil {
		if refused := clusterRefusal(err); refused != nil {
			return nil, refused
		}
		return &agentv1.PromoteZoneResponse{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
	}

	// Query zone-status to get the current SOA serial after promotion
	var serial uint32
	health, err := s.cluster.ZoneHealth(ctx)
	if err == nil {
		for _, z := range health {
			if z.Zone == req.Zone {
				serial = z.Serial
				break
			}
		}
	}

	return &agentv1.PromoteZoneResponse{Success: true, Message: "promoted to primary", Serial: serial}, nil
}

func (s *dnsService) DNSSECStatus(ctx context.Context, req *agentv1.DNSSECStatusRequest) (*agentv1.DNSSECStatusResponse, error) {
	if s.dnssec == nil {
		return &agentv1.DNSSECStatusResponse{Success: false, Message: "dnssec features not available"}, nil
	}
	if req == nil || req.Zone == "" {
		return &agentv1.DNSSECStatusResponse{Success: false, Message: "zone name is required"}, nil
	}
	status, err := s.dnssec.DNSSECStatus(ctx, req.Zone)
	if err != nil {
		return &agentv1.DNSSECStatusResponse{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
	}
	return &agentv1.DNSSECStatusResponse{Success: true, Message: "ok", Status: dnssecStatusToProto(status)}, nil
}

func (s *dnsService) SetDNSSEC(ctx context.Context, req *agentv1.SetDNSSECRequest) (*agentv1.DNSSECStatusResponse, error) {
	if s.dnssec == nil {
		return &agentv1.DNSSECStatusResponse{Success: false, Message: "dnssec features not available"}, nil
	}
	if req == nil || req.Zone == "" {
		return &agentv1.DNSSECStatusResponse{Success: false, Message: "zone name is required"}, nil
	}
	status, err := s.dnssec.SetDNSSEC(ctx, req.Zone, req.Enabled, req.Policy)
	if refused := clusterRefusal(err); refused != nil {
		return nil, refused
	}
	if err != nil {
		return &agentv1.DNSSECStatusResponse{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
	}
	return &agentv1.DNSSECStatusResponse{Success: true, Message: "ok", Status: dnssecStatusToProto(status)}, nil
}

func (s *dnsService) RotateDNSSECKey(ctx context.Context, req *agentv1.RotateDNSSECKeyRequest) (*agentv1.DNSSECActionResponse, error) {
	if s.dnssec == nil {
		return &agentv1.DNSSECActionResponse{Success: false, Message: "dnssec features not available"}, nil
	}
	if req == nil || req.Zone == "" {
		return &agentv1.DNSSECActionResponse{Success: false, Message: "zone name is required"}, nil
	}
	if err := s.dnssec.RotateDNSSECKey(ctx, req.Zone, req.KeyType); err != nil {
		if refused := clusterRefusal(err); refused != nil {
			return nil, refused
		}
		return &agentv1.DNSSECActionResponse{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
	}
	return &agentv1.DNSSECActionResponse{Success: true, Message: "ok"}, nil
}

func (s *dnsService) ConfirmDNSSECKSKSubmitted(ctx context.Context, req *agentv1.ConfirmDNSSECKSKSubmittedRequest) (*agentv1.DNSSECActionResponse, error) {
	if s.dnssec == nil {
		return &agentv1.DNSSECActionResponse{Success: false, Message: "dnssec features not available"}, nil
	}
	if req == nil || req.Zone == "" {
		return &agentv1.DNSSECActionResponse{Success: false, Message: "zone name is required"}, nil
	}
	if err := s.dnssec.ConfirmDNSSECKSKSubmitted(ctx, req.Zone, req.ParentDsTtlSeconds); err != nil {
		if refused := clusterRefusal(err); refused != nil {
			return nil, refused
		}
		return &agentv1.DNSSECActionResponse{Success: false, Message: err.Error()}, nil //nolint:nilerr // business error in response
	}
	return &agentv1.DNSSECActionResponse{Success: true, Message: "ok"}, nil
}

func dnssecStatusToProto(status knot.DNSSECStatusInfo) *agentv1.DNSSECZoneStatus {
	return &agentv1.DNSSECZoneStatus{
		Zone:       status.Zone,
		Enabled:    status.Enabled,
		Policy:     status.Policy,
		DsRecords:  append([]string(nil), status.DSRecords...),
		KeySummary: append([]string(nil), status.KeySummary...),
	}
}
