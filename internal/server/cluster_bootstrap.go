package server

import (
	"context"
	"errors"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/phpanel-server-agent/gen/proto/agent/v1"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/etcd"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/haproxy"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/keepalived"
	"github.com/pidginhost/phpanel-server-agent/internal/dbcluster/patroni"
)

const responsePhaseDone = "done"

// etcdBootstrapper converges this node's etcd member toward quorum. Satisfied
// by *etcd.Provisioner; an interface so the handler is unit-testable.
type etcdBootstrapper interface {
	Bootstrap(ctx context.Context, spec etcd.Spec) (etcd.Status, error)
}

// patroniBootstrapper converges this node's Patroni member. Satisfied by
// *patroni.Provisioner.
type patroniBootstrapper interface {
	Bootstrap(ctx context.Context, spec patroni.Spec) (patroni.Status, error)
}

// haproxyBootstrapper converges this node's HAProxy router (F4). Satisfied by
// *haproxy.Provisioner.
type haproxyBootstrapper interface {
	Bootstrap(ctx context.Context, spec haproxy.Spec) (haproxy.Status, error)
}

// keepalivedBootstrapper converges this node's keepalived VIP member (F4).
// Satisfied by *keepalived.Provisioner.
type keepalivedBootstrapper interface {
	Bootstrap(ctx context.Context, spec keepalived.Spec) (keepalived.Status, error)
}

type clusterBootstrapService struct {
	agentv1.UnimplementedClusterBootstrapServiceServer
	etcd       etcdBootstrapper
	patroni    patroniBootstrapper
	haproxy    haproxyBootstrapper
	keepalived keepalivedBootstrapper
	logger     *slog.Logger
}

// ClusterBootstrapOption configures the ClusterBootstrapService handler.
type ClusterBootstrapOption func(*clusterBootstrapService)

// WithHAProxyBootstrapper wires the F4 HAProxy router provisioner. Absent
// leaves it nil so a node not configured for routing rejects HAProxy specs.
func WithHAProxyBootstrapper(h haproxyBootstrapper) ClusterBootstrapOption {
	return func(s *clusterBootstrapService) { s.haproxy = h }
}

// WithKeepalivedBootstrapper wires the F4 keepalived VIP provisioner.
func WithKeepalivedBootstrapper(k keepalivedBootstrapper) ClusterBootstrapOption {
	return func(s *clusterBootstrapService) { s.keepalived = k }
}

// NewClusterBootstrapService builds the ClusterBootstrapService handler. The
// panel calls it over mTLS to push a cluster member's bootstrap desired state:
// F1 converges the node's etcd member, F2+ its Patroni member, F4 its HAProxy
// router + keepalived VIP. Any bootstrapper may be nil on a node not
// configured for that role.
func NewClusterBootstrapService(etcdBoot etcdBootstrapper, patroniBoot patroniBootstrapper, logger *slog.Logger, opts ...ClusterBootstrapOption) agentv1.ClusterBootstrapServiceServer {
	if logger == nil {
		logger = slog.Default()
	}
	s := &clusterBootstrapService{etcd: etcdBoot, patroni: patroniBoot, logger: logger}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (s *clusterBootstrapService) BootstrapCluster(ctx context.Context, req *agentv1.BootstrapClusterRequest) (*agentv1.BootstrapClusterResponse, error) {
	if err := validateBootstrapClusterRequest(req); err != nil {
		return nil, err
	}
	if err := s.validateConfiguredBootstrappers(req); err != nil {
		return nil, err
	}

	resp := &agentv1.BootstrapClusterResponse{}

	if req.GetEtcd() != nil {
		st, member, err := s.bootstrapEtcd(ctx, req)
		if err != nil {
			return nil, err
		}
		setResponsePhase(resp, string(st.Phase))
		resp.EtcdHealthy = st.Healthy
		resp.MemberName = member
	}

	if req.GetPatroni() != nil {
		st, member, err := s.bootstrapPatroni(ctx, req)
		if err != nil {
			return nil, err
		}
		setResponsePhase(resp, string(st.Phase))
		resp.PatroniRunning = st.Running
		resp.PatroniRole = st.Role
		if resp.MemberName == "" {
			resp.MemberName = member
		}
	}

	if req.GetHaproxy() != nil {
		st, err := s.bootstrapHAProxy(ctx, req)
		if err != nil {
			return nil, err
		}
		setResponsePhase(resp, string(st.Phase))
		resp.HaproxyRunning = st.Running
	}

	if req.GetKeepalived() != nil {
		st, err := s.bootstrapKeepalived(ctx, req)
		if err != nil {
			return nil, err
		}
		setResponsePhase(resp, string(st.Phase))
		resp.VipActive = st.VIPActive
	}

	return resp, nil
}

func setResponsePhase(resp *agentv1.BootstrapClusterResponse, phase string) {
	if phase == "" {
		return
	}
	if resp.Phase == "" || phase != responsePhaseDone {
		resp.Phase = phase
	}
}

func (s *clusterBootstrapService) validateConfiguredBootstrappers(req *agentv1.BootstrapClusterRequest) error {
	if req.GetEtcd() != nil && s.etcd == nil {
		return status.Error(codes.Unimplemented, "etcd bootstrap is not configured on this node")
	}
	if req.GetPatroni() != nil && s.patroni == nil {
		return status.Error(codes.Unimplemented, "patroni bootstrap is not configured on this node")
	}
	if req.GetHaproxy() != nil && s.haproxy == nil {
		return status.Error(codes.Unimplemented, "haproxy bootstrap is not configured on this node")
	}
	if req.GetKeepalived() != nil && s.keepalived == nil {
		return status.Error(codes.Unimplemented, "keepalived bootstrap is not configured on this node")
	}
	return nil
}

func validateBootstrapClusterRequest(req *agentv1.BootstrapClusterRequest) error {
	if req == nil {
		return status.Error(codes.InvalidArgument, "request is required")
	}
	if req.GetClusterId() == "" {
		return status.Error(codes.InvalidArgument, "cluster_id is required")
	}
	etcdSpec := req.GetEtcd()
	patroniSpec := req.GetPatroni()
	haproxySpec := req.GetHaproxy()
	keepalivedSpec := req.GetKeepalived()
	if etcdSpec == nil && patroniSpec == nil && haproxySpec == nil && keepalivedSpec == nil {
		return status.Error(codes.InvalidArgument, "at least one of etcd, patroni, haproxy or keepalived spec is required")
	}

	if etcdSpec != nil {
		if err := etcd.ValidateSpec(etcdSpecFromProto(req)); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
	}

	if patroniSpec != nil {
		if err := patroni.ValidateSpec(patroniSpecFromProto(req)); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		if patroniSpec.GetScope() != req.GetClusterId() {
			return status.Error(codes.InvalidArgument, "patroni scope must match cluster_id")
		}
	}

	if haproxySpec != nil {
		if err := haproxy.ValidateSpec(haproxySpecFromProto(req)); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
	}

	if keepalivedSpec != nil {
		if err := keepalived.ValidateSpec(keepalivedSpecFromProto(req)); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
	}

	if etcdSpec != nil && patroniSpec != nil && etcdSpec.GetMemberName() != patroniSpec.GetMemberName() {
		return status.Error(codes.InvalidArgument, "etcd and patroni member_name must match")
	}

	return nil
}

func etcdSpecFromProto(req *agentv1.BootstrapClusterRequest) etcd.Spec {
	etcdSpec := req.GetEtcd()
	tls := etcdSpec.GetTls()
	peers := make([]etcd.Peer, 0, len(etcdSpec.GetInitialCluster()))
	for _, peer := range etcdSpec.GetInitialCluster() {
		peers = append(peers, etcd.Peer{Name: peer.GetName(), PeerURL: peer.GetPeerUrl()})
	}
	return etcd.Spec{
		ClusterID:      req.GetClusterId(),
		MemberName:     etcdSpec.GetMemberName(),
		AdvertiseHost:  etcdSpec.GetAdvertiseHost(),
		PeerPort:       int(etcdSpec.GetPeerPort()),
		ClientPort:     int(etcdSpec.GetClientPort()),
		InitialCluster: peers,
		ClusterToken:   etcdSpec.GetClusterToken(),
		Version:        etcdSpec.GetVersion(),
		DataDir:        etcdSpec.GetDataDir(),
		TLS: etcd.TLSMaterial{
			CACert:     tls.GetCaCert(),
			ServerCert: tls.GetServerCert(),
			ServerKey:  tls.GetServerKey(),
			ClientCert: tls.GetClientCert(),
			ClientKey:  tls.GetClientKey(),
		},
	}
}

func (s *clusterBootstrapService) bootstrapEtcd(ctx context.Context, req *agentv1.BootstrapClusterRequest) (etcd.Status, string, error) {
	spec := etcdSpecFromProto(req)
	st, err := s.etcd.Bootstrap(ctx, spec)
	if err != nil {
		s.logger.Error("cluster bootstrap: etcd converge failed",
			"cluster_id", spec.ClusterID, "member", spec.MemberName, "error", err)
		if errors.Is(err, etcd.ErrInvalidSpec) {
			return etcd.Status{}, "", status.Error(codes.InvalidArgument, err.Error())
		}
		return etcd.Status{}, "", status.Error(codes.Internal, "etcd bootstrap failed")
	}
	s.logger.Info("cluster bootstrap: etcd converged",
		"cluster_id", spec.ClusterID, "member", spec.MemberName,
		"phase", string(st.Phase), "healthy", st.Healthy)
	return st, spec.MemberName, nil
}

func patroniSpecFromProto(req *agentv1.BootstrapClusterRequest) patroni.Spec {
	pSpec := req.GetPatroni()
	secrets := pSpec.GetSecrets()
	tls := pSpec.GetEtcdTls()
	return patroni.Spec{
		ClusterID:        req.GetClusterId(),
		Scope:            pSpec.GetScope(),
		MemberName:       pSpec.GetMemberName(),
		AdvertiseHost:    pSpec.GetAdvertiseHost(),
		RestPort:         int(pSpec.GetRestPort()),
		PostgresPort:     int(pSpec.GetPostgresPort()),
		EtcdEndpoints:    pSpec.GetEtcdEndpoints(),
		PatroniVersion:   pSpec.GetPatroniVersion(),
		PostgresVersion:  pSpec.GetPostgresVersion(),
		BootstrapPrimary: pSpec.GetBootstrapPrimary(),
		SyncMode:         pSpec.GetSyncMode(),
		WatchdogMode:     pSpec.GetWatchdogMode(),
		DataDir:          pSpec.GetDataDir(),
		Secrets: patroni.Secrets{
			SuperuserPassword:   secrets.GetSuperuserPassword(),
			ReplicationUsername: secrets.GetReplicationUsername(),
			ReplicationPassword: secrets.GetReplicationPassword(),
			RestUsername:        secrets.GetRestUsername(),
			RestPassword:        secrets.GetRestPassword(),
		},
		EtcdTLS: patroni.EtcdTLS{
			CACert:     tls.GetCaCert(),
			ClientCert: tls.GetClientCert(),
			ClientKey:  tls.GetClientKey(),
		},
	}
}

func (s *clusterBootstrapService) bootstrapPatroni(ctx context.Context, req *agentv1.BootstrapClusterRequest) (patroni.Status, string, error) {
	spec := patroniSpecFromProto(req)
	st, err := s.patroni.Bootstrap(ctx, spec)
	if err != nil {
		s.logger.Error("cluster bootstrap: patroni converge failed",
			"cluster_id", spec.ClusterID, "member", spec.MemberName, "error", err)
		if errors.Is(err, patroni.ErrInvalidSpec) {
			return patroni.Status{}, "", status.Error(codes.InvalidArgument, err.Error())
		}
		return patroni.Status{}, "", status.Error(codes.Internal, "patroni bootstrap failed")
	}
	s.logger.Info("cluster bootstrap: patroni converged",
		"cluster_id", spec.ClusterID, "member", spec.MemberName,
		"phase", string(st.Phase), "running", st.Running, "role", st.Role)
	return st, spec.MemberName, nil
}

func haproxySpecFromProto(req *agentv1.BootstrapClusterRequest) haproxy.Spec {
	hSpec := req.GetHaproxy()
	backends := make([]haproxy.Backend, 0, len(hSpec.GetBackends()))
	for _, b := range hSpec.GetBackends() {
		backends = append(backends, haproxy.Backend{
			Name:         b.GetName(),
			Host:         b.GetHost(),
			PostgresPort: int(b.GetPostgresPort()),
			RestPort:     int(b.GetPatroniRestPort()),
		})
	}
	return haproxy.Spec{
		ClusterID: req.GetClusterId(),
		Version:   hSpec.GetVersion(),
		WritePort: int(hSpec.GetWritePort()),
		ReadPort:  int(hSpec.GetReadPort()),
		Backends:  backends,
	}
}

func (s *clusterBootstrapService) bootstrapHAProxy(ctx context.Context, req *agentv1.BootstrapClusterRequest) (haproxy.Status, error) {
	spec := haproxySpecFromProto(req)
	st, err := s.haproxy.Bootstrap(ctx, spec)
	if err != nil {
		s.logger.Error("cluster bootstrap: haproxy converge failed",
			"cluster_id", spec.ClusterID, "error", err)
		if errors.Is(err, haproxy.ErrInvalidSpec) {
			return haproxy.Status{}, status.Error(codes.InvalidArgument, err.Error())
		}
		return haproxy.Status{}, status.Error(codes.Internal, "haproxy bootstrap failed")
	}
	s.logger.Info("cluster bootstrap: haproxy converged",
		"cluster_id", spec.ClusterID, "phase", string(st.Phase), "running", st.Running)
	return st, nil
}

func keepalivedSpecFromProto(req *agentv1.BootstrapClusterRequest) keepalived.Spec {
	kSpec := req.GetKeepalived()
	return keepalived.Spec{
		ClusterID:       req.GetClusterId(),
		Version:         kSpec.GetVersion(),
		VIP:             kSpec.GetVip(),
		Interface:       kSpec.GetInterface(),
		VirtualRouterID: int(kSpec.GetVirtualRouterId()),
		Priority:        int(kSpec.GetPriority()),
		AuthPass:        kSpec.GetAuthPass(),
		CheckPort:       int(kSpec.GetCheckPort()),
	}
}

func (s *clusterBootstrapService) bootstrapKeepalived(ctx context.Context, req *agentv1.BootstrapClusterRequest) (keepalived.Status, error) {
	spec := keepalivedSpecFromProto(req)
	st, err := s.keepalived.Bootstrap(ctx, spec)
	if err != nil {
		s.logger.Error("cluster bootstrap: keepalived converge failed",
			"cluster_id", spec.ClusterID, "error", err)
		if errors.Is(err, keepalived.ErrInvalidSpec) {
			return keepalived.Status{}, status.Error(codes.InvalidArgument, err.Error())
		}
		return keepalived.Status{}, status.Error(codes.Internal, "keepalived bootstrap failed")
	}
	s.logger.Info("cluster bootstrap: keepalived converged",
		"cluster_id", spec.ClusterID, "phase", string(st.Phase), "running", st.Running, "vip_active", st.VIPActive)
	return st, nil
}
