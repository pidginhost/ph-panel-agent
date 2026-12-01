// Package etcd implements the F1 sub-phase of agent-driven PostgreSQL HA
// cluster bootstrap: standing up a mutually-authenticated etcd quorum
// across the cluster's member nodes. The panel mints and seals all etcd
// TLS material and pushes a per-member EtcdBootstrapSpec over mTLS; this
// package installs etcd (version-pinned), templates its config + a
// dedicated systemd unit, and starts the service, persisting an idempotent
// bootstrap phase so a re-push resumes rather than re-initialising. Patroni
// (F2+) self-coordinates on top of the etcd ring this package forms.
package etcd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Phase is the persisted bootstrap progress of one etcd member. The order
// is pending < packages < configured < etcd-up < done.
type Phase string

const (
	PhasePending    Phase = "pending"
	PhasePackages   Phase = "packages"
	PhaseConfigured Phase = "configured"
	PhaseEtcdUp     Phase = "etcd-up"
	PhaseDone       Phase = "done"
)

// Default etcd ports, used when the bootstrap spec leaves a port at zero.
// Host bootstrap also declares them in the CSM firewall fragment.
const (
	DefaultPeerPort   = 2380
	DefaultClientPort = 2379
)

const (
	stateBucket          = "cluster_bootstrap"
	serviceName          = "phpanel-etcd"
	clusterNewState      = "new"
	clusterExistingState = "existing"
)

// ErrInvalidSpec marks caller-supplied etcd bootstrap specs that fail
// validation before any package, file, or service operation is attempted.
var ErrInvalidSpec = errors.New("invalid etcd bootstrap spec")

// Peer is one etcd member's name and advertised peer URL.
type Peer struct {
	Name    string
	PeerURL string
}

// TLSMaterial is the PEM-encoded mutual-TLS material the panel mints for a
// member. The keys are held only in memory and written root-owned 0600.
type TLSMaterial struct {
	CACert     []byte
	ServerCert []byte
	ServerKey  []byte
	ClientCert []byte
	ClientKey  []byte
}

// Spec is the resolved etcd bootstrap input for one member.
type Spec struct {
	ClusterID      string
	MemberName     string
	AdvertiseHost  string
	PeerPort       int
	ClientPort     int
	InitialCluster []Peer
	ClusterToken   string
	Version        string
	DataDir        string
	TLS            TLSMaterial
}

// Status is the outcome of a Bootstrap call.
type Status struct {
	Phase   Phase
	Healthy bool
}

// Paths locates the on-disk artifacts the provisioner manages. Zero values
// fall back to production defaults; tests pin them under a temp dir.
type Paths struct {
	ConfigDir  string // holds etcd.conf.yml + tls/<member>/*
	DataDir    string // base etcd data dir; member data = DataDir/<member>
	UnitPath   string // systemd unit file
	EtcdBin    string // etcd binary referenced by the unit's ExecStart
	EtcdctlBin string // etcdctl binary for health probes
}

// DefaultConfigDir holds etcd.conf.yml when Paths.ConfigDir is unset.
const DefaultConfigDir = "/etc/phpanel/etcd"

func (p Paths) withDefaults() Paths {
	if p.ConfigDir == "" {
		p.ConfigDir = DefaultConfigDir
	}
	if p.DataDir == "" {
		p.DataDir = "/var/lib/etcd"
	}
	if p.UnitPath == "" {
		p.UnitPath = "/etc/systemd/system/" + serviceName + ".service"
	}
	if p.EtcdBin == "" {
		p.EtcdBin = "/usr/bin/etcd"
	}
	if p.EtcdctlBin == "" {
		p.EtcdctlBin = "etcdctl"
	}
	return p
}

// bootstrapState is the persisted per-cluster member bootstrap record.
type bootstrapState struct {
	Phase               Phase  `json:"phase"`
	InitialClusterState string `json:"initial_cluster_state"`
	MemberName          string `json:"member_name"`
}

// Provisioner converges a single node's etcd member toward quorum.
type Provisioner struct {
	plat   platform.Platform
	exec   platform.Executor
	store  *state.Store
	paths  Paths
	logger *slog.Logger
}

// Option configures a Provisioner.
type Option func(*Provisioner)

// WithLogger sets a structured logger.
func WithLogger(l *slog.Logger) Option {
	return func(p *Provisioner) {
		if l != nil {
			p.logger = l
		}
	}
}

// New builds a Provisioner. plat drives package + service management, exec
// runs daemon-reload + etcdctl probes, and store persists the bootstrap
// phase for resumability.
func New(plat platform.Platform, exec platform.Executor, store *state.Store, paths Paths, opts ...Option) *Provisioner {
	p := &Provisioner{
		plat:   plat,
		exec:   exec,
		store:  store,
		paths:  paths.withDefaults(),
		logger: slog.Default(),
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Bootstrap converges this member's etcd toward quorum. It is idempotent
// and resumable: package install runs only on a pending member, config +
// service are reconciled on every call, and an already-populated data
// directory is never re-initialised.
func (p *Provisioner) Bootstrap(ctx context.Context, spec Spec) (Status, error) {
	spec = specWithDefaults(spec)
	if err := validateSpec(spec); err != nil {
		return Status{}, err
	}

	bs, err := p.loadState(spec.ClusterID)
	if err != nil {
		return Status{}, fmt.Errorf("load bootstrap state: %w", err)
	}
	if bs.MemberName != "" && bs.MemberName != spec.MemberName {
		return Status{}, fmt.Errorf("etcd bootstrap: member mismatch for cluster %s: persisted %q, requested %q",
			spec.ClusterID, bs.MemberName, spec.MemberName)
	}
	stateDirty := bs.MemberName != spec.MemberName
	bs.MemberName = spec.MemberName

	// 1. Packages — only on a fresh member; apt/dnf is expensive and the
	// install is otherwise a steady-state no-op.
	if phaseLess(bs.Phase, PhasePackages) {
		if err := p.installEtcd(ctx, spec.Version); err != nil {
			return Status{}, err
		}
		bs.Phase = PhasePackages
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
		stateDirty = false
	}

	// 2. Resolve the etcd initial-cluster-state. SAFETY: a member whose
	// data directory already holds a formed ring must never be told "new";
	// that would wipe and re-initialise it. Once resolved it is persisted.
	initialStateChanged, err := p.resolveInitialClusterState(spec, &bs)
	if err != nil {
		return Status{}, err
	}
	stateDirty = stateDirty || initialStateChanged

	// 3. Configured — reconcile TLS material, config, and unit on every
	// call so panel-side config drift converges.
	if err := p.writeTLS(spec); err != nil {
		return Status{}, err
	}
	if err := p.writeConfig(spec, bs.InitialClusterState); err != nil {
		return Status{}, err
	}
	if err := p.writeUnit(); err != nil {
		return Status{}, err
	}
	if err := p.daemonReload(ctx); err != nil {
		return Status{}, err
	}
	if phaseLess(bs.Phase, PhaseConfigured) {
		bs.Phase = PhaseConfigured
		stateDirty = true
	}
	if stateDirty {
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
		stateDirty = false
	}

	// 4. etcd-up — enable + start (both idempotent). After the first
	// start the ring is forming, so any later config render must use
	// "existing"; persist that to honour the never-re-init rule.
	if err := p.plat.ServiceEnable(ctx, serviceName); err != nil {
		return Status{}, fmt.Errorf("enable %s: %w", serviceName, err)
	}
	if err := p.plat.ServiceStart(ctx, serviceName); err != nil {
		if markErr := p.persistExistingStateIfPopulated(spec.ClusterID, spec, &bs); markErr != nil {
			return Status{}, errors.Join(fmt.Errorf("start %s: %w", serviceName, err), markErr)
		}
		return Status{}, fmt.Errorf("start %s: %w", serviceName, err)
	}
	if phaseLess(bs.Phase, PhaseEtcdUp) {
		bs.Phase = PhaseEtcdUp
		stateDirty = true
	}
	// The member has started at least once, so the ring is forming. Record
	// "existing" so the NEXT reconcile renders it and never re-initialises.
	// The on-disk config keeps the state etcd already read for this boot;
	// etcd ignores initial-cluster-state once its data dir is populated, and
	// rewriting the same file mid-run only risks read-after-write surprises.
	if bs.InitialClusterState != clusterExistingState {
		bs.InitialClusterState = clusterExistingState
		stateDirty = true
	}
	if stateDirty {
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
	}

	// 5. Health — etcdctl endpoint health reports healthy only with
	// quorum, so a member started ahead of its peers stays etcd-up until a
	// re-push finds the ring formed.
	healthy, err := p.endpointHealthy(ctx, spec)
	if err != nil {
		return Status{}, err
	}
	if healthy && phaseLess(bs.Phase, PhaseDone) {
		bs.Phase = PhaseDone
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
	}
	return Status{Phase: bs.Phase, Healthy: healthy}, nil
}

// ValidateSpec applies production defaults and validates a bootstrap spec
// without package, file, service, or state-store side effects.
func ValidateSpec(spec Spec) error {
	spec = specWithDefaults(spec)
	return validateSpec(spec)
}

func (p *Provisioner) loadState(clusterID string) (bootstrapState, error) {
	raw, err := p.store.Get(stateBucket, clusterID)
	if err != nil {
		return bootstrapState{}, err
	}
	if len(raw) == 0 {
		return bootstrapState{Phase: PhasePending}, nil
	}
	var bs bootstrapState
	if err := json.Unmarshal(raw, &bs); err != nil {
		return bootstrapState{}, fmt.Errorf("decode bootstrap state: %w", err)
	}
	if bs.Phase == "" {
		bs.Phase = PhasePending
	}
	if !validPhase(bs.Phase) {
		return bootstrapState{}, fmt.Errorf("unknown bootstrap phase %q", bs.Phase)
	}
	if bs.InitialClusterState != "" && bs.InitialClusterState != clusterNewState && bs.InitialClusterState != clusterExistingState {
		return bootstrapState{}, fmt.Errorf("unknown initial cluster state %q", bs.InitialClusterState)
	}
	return bs, nil
}

func (p *Provisioner) saveState(clusterID string, bs bootstrapState) error {
	raw, err := json.Marshal(bs)
	if err != nil {
		return fmt.Errorf("encode bootstrap state: %w", err)
	}
	if err := p.store.Set(stateBucket, clusterID, raw); err != nil {
		return fmt.Errorf("persist bootstrap state: %w", err)
	}
	return nil
}

func (p *Provisioner) resolveInitialClusterState(spec Spec, bs *bootstrapState) (bool, error) {
	if bs.InitialClusterState == clusterExistingState {
		return false, nil
	}
	populated, err := p.memberDirPopulated(spec)
	if err != nil {
		return false, err
	}
	next := bs.InitialClusterState
	if populated {
		next = clusterExistingState
	} else if next == "" {
		next = clusterNewState
	}
	if next == bs.InitialClusterState {
		return false, nil
	}
	bs.InitialClusterState = next
	return true, nil
}

func (p *Provisioner) persistExistingStateIfPopulated(clusterID string, spec Spec, bs *bootstrapState) error {
	if bs.InitialClusterState == clusterExistingState {
		return nil
	}
	populated, err := p.memberDirPopulated(spec)
	if err != nil {
		return err
	}
	if !populated {
		return nil
	}
	bs.InitialClusterState = clusterExistingState
	if err := p.saveState(clusterID, *bs); err != nil {
		return fmt.Errorf("persist existing initial cluster state: %w", err)
	}
	return nil
}

func (p *Provisioner) installEtcd(ctx context.Context, version string) error {
	for _, pkg := range etcdPackages(p.plat.ID()) {
		if err := p.plat.InstallPackageVersion(ctx, pkg, version); err != nil {
			return fmt.Errorf("install %s: %w", pkg, err)
		}
	}
	return nil
}

// memberDirPopulated reports whether the member's etcd data directory
// already contains a formed ring (etcd writes a member/ subdirectory on
// first initialisation).
func (p *Provisioner) memberDirPopulated(spec Spec) (bool, error) {
	marker := filepath.Join(p.memberDataDir(spec), "member")
	info, err := os.Stat(marker)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("stat etcd member dir: %w", err)
	}
	return info.IsDir(), nil
}

func (p *Provisioner) memberDataDir(spec Spec) string {
	base := spec.DataDir
	if base == "" {
		base = p.paths.DataDir
	}
	return filepath.Join(base, spec.MemberName)
}

func (p *Provisioner) daemonReload(ctx context.Context) error {
	res, err := p.exec.Run(ctx, "systemctl", "daemon-reload")
	if err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("systemctl daemon-reload: exit %d: %s", res.ExitCode, res.Stderr)
	}
	return nil
}

// endpointHealthy probes the local etcd client endpoint over mutual TLS.
// A non-zero exit (no quorum yet, connection refused) is reported as
// unhealthy, not an error; only an exec failure (missing binary) errors.
func (p *Provisioner) endpointHealthy(ctx context.Context, spec Spec) (bool, error) {
	tlsDir := p.tlsDir(spec)
	args := []string{
		"--endpoints=" + clientURL(spec.AdvertiseHost, spec.ClientPort),
		"--cacert=" + filepath.Join(tlsDir, "ca.crt"),
		"--cert=" + filepath.Join(tlsDir, "client.crt"),
		"--key=" + filepath.Join(tlsDir, "client.key"),
		"endpoint", "health",
	}
	env := envWithETCDCTLAPI(os.Environ())
	var (
		res platform.CmdResult
		err error
	)
	if ee, ok := p.exec.(platform.EnvExecutor); ok {
		res, err = ee.RunEnv(ctx, env, p.paths.EtcdctlBin, args...)
	} else {
		res, err = p.exec.Run(ctx, p.paths.EtcdctlBin, args...)
	}
	if err != nil {
		return false, fmt.Errorf("etcdctl endpoint health: %w", err)
	}
	if res.ExitCode != 0 {
		return false, nil
	}
	return strings.Contains(res.Stdout, "is healthy"), nil
}

func specWithDefaults(spec Spec) Spec {
	if spec.PeerPort == 0 {
		spec.PeerPort = DefaultPeerPort
	}
	if spec.ClientPort == 0 {
		spec.ClientPort = DefaultClientPort
	}
	return spec
}

func validateSpec(spec Spec) error {
	switch {
	case !validScalar(spec.ClusterID, 128):
		return invalidSpec("cluster_id is required")
	case !validMemberName(spec.MemberName):
		return invalidSpec("member_name is invalid")
	case !validAdvertiseHost(spec.AdvertiseHost):
		return invalidSpec("advertise_host is invalid")
	case !validPort(spec.PeerPort):
		return invalidSpec("peer_port is invalid")
	case !validPort(spec.ClientPort):
		return invalidSpec("client_port is invalid")
	case !validScalar(spec.ClusterToken, 256):
		return invalidSpec("cluster_token is required")
	case !validVersion(spec.Version):
		return invalidSpec("version is invalid")
	case spec.DataDir != "" && !validDataDir(spec.DataDir):
		return invalidSpec("data_dir is invalid")
	case len(spec.InitialCluster) == 0:
		return invalidSpec("initial_cluster is empty")
	}
	found := false
	selfPeerURL := peerURL(spec.AdvertiseHost, spec.PeerPort)
	seenNames := make(map[string]struct{}, len(spec.InitialCluster))
	seenURLs := make(map[string]struct{}, len(spec.InitialCluster))
	for _, peer := range spec.InitialCluster {
		if !validMemberName(peer.Name) || !validPeerURL(peer.PeerURL) {
			return invalidSpec("initial_cluster has an incomplete peer")
		}
		if _, ok := seenNames[peer.Name]; ok {
			return invalidSpec("initial_cluster has duplicate peer name %q", peer.Name)
		}
		seenNames[peer.Name] = struct{}{}
		if _, ok := seenURLs[peer.PeerURL]; ok {
			return invalidSpec("initial_cluster has duplicate peer_url %q", peer.PeerURL)
		}
		seenURLs[peer.PeerURL] = struct{}{}
		if peer.Name == spec.MemberName {
			if peer.PeerURL != selfPeerURL {
				return invalidSpec("member %q peer_url %q does not match advertise peer URL %q",
					spec.MemberName, peer.PeerURL, selfPeerURL)
			}
			found = true
		}
	}
	if !found {
		return invalidSpec("member %q is absent from initial_cluster", spec.MemberName)
	}
	if len(spec.TLS.CACert) == 0 || len(spec.TLS.ServerCert) == 0 || len(spec.TLS.ServerKey) == 0 ||
		len(spec.TLS.ClientCert) == 0 || len(spec.TLS.ClientKey) == 0 {
		return invalidSpec("TLS material is incomplete")
	}
	return nil
}

type invalidSpecError struct {
	msg string
}

func (e invalidSpecError) Error() string {
	return "etcd bootstrap: " + e.msg
}

func (e invalidSpecError) Unwrap() error {
	return ErrInvalidSpec
}

func invalidSpec(format string, args ...any) error {
	return invalidSpecError{msg: fmt.Sprintf(format, args...)}
}

func validScalar(value string, maxLen int) bool {
	if value == "" || len(value) > maxLen || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validVersion(value string) bool {
	if !validScalar(value, 128) {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == ':' || r == '~' || r == '+' || r == '_' || r == '-':
		default:
			return false
		}
	}
	return true
}

func validMemberName(name string) bool {
	if name == "" || len(name) > 128 || name == "." || name == ".." {
		return false
	}
	for i, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			continue
		}
		if i > 0 && (r == '-' || r == '_' || r == '.') {
			continue
		}
		return false
	}
	return true
}

func validAdvertiseHost(host string) bool {
	if host == "" || len(host) > 255 || strings.TrimSpace(host) != host {
		return false
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case '/', '\\', ',', '?', '#', '[', ']', '@':
			return false
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if strings.Contains(host, ":") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func validPort(port int) bool {
	return port > 0 && port <= 65535
}

func validDataDir(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != string(filepath.Separator)
}

func validPeerURL(raw string) bool {
	if !validScalar(raw, 512) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return false
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host := u.Hostname()
	if !validAdvertiseHost(host) {
		return false
	}
	port, err := strconv.Atoi(u.Port())
	return err == nil && validPort(port)
}

func envWithETCDCTLAPI(_ []string) []string {
	return []string{"ETCDCTL_API=3"}
}

func phaseLess(a, b Phase) bool {
	return phaseRank(a) < phaseRank(b)
}

func validPhase(p Phase) bool {
	switch p {
	case PhasePending, PhasePackages, PhaseConfigured, PhaseEtcdUp, PhaseDone:
		return true
	default:
		return false
	}
}

func phaseRank(p Phase) int {
	switch p {
	case PhasePackages:
		return 1
	case PhaseConfigured:
		return 2
	case PhaseEtcdUp:
		return 3
	case PhaseDone:
		return 4
	default:
		return 0
	}
}

func etcdPackages(platformID string) []string {
	switch strings.ToLower(strings.TrimSpace(platformID)) {
	case "rhel", "centos", "rocky", "almalinux", "fedora":
		return []string{"etcd"}
	default:
		return []string{"etcd-server", "etcd-client"}
	}
}
