// Package haproxy implements part of the F4 sub-phase of agent-driven
// PostgreSQL HA cluster bootstrap: standing up the cluster's TCP router on a
// member node. HAProxy fronts the Patroni members with two frontends — a
// write frontend that health-checks Patroni REST GET /leader (only the leader
// answers 200) and a read frontend that checks GET /replica — so app traffic
// reaching the floating VIP (keepalived, sibling package) lands on the right
// node. HAProxy carries no secret: it proxies raw PostgreSQL (which does its
// own SCRAM auth) and probes the unauthenticated Patroni REST endpoints.
package haproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Phase is the persisted bootstrap progress of one node's HAProxy router. The
// order is pending < packages < configured < running < done.
type Phase string

const (
	PhasePending    Phase = "pending"
	PhasePackages   Phase = "packages"
	PhaseConfigured Phase = "configured"
	PhaseRunning    Phase = "running"
	PhaseDone       Phase = "done"
)

// Default HAProxy write and read router ports, used when the bootstrap spec
// leaves a port at zero. Host bootstrap also declares them in the CSM
// firewall fragment.
const (
	DefaultWritePort = 5000
	DefaultReadPort  = 5001
)

const (
	stateBucket     = "cluster_bootstrap_haproxy"
	serviceName     = "phpanel-haproxy"
	defaultPGPort   = 5432
	defaultRestPort = 8008
)

// ErrInvalidSpec marks caller-supplied HAProxy bootstrap specs that fail
// validation, so the server handler can map it to InvalidArgument.
var ErrInvalidSpec = errors.New("invalid haproxy bootstrap spec")

// Backend is one Patroni member HAProxy proxies to and health-checks.
type Backend struct {
	Name         string
	Host         string
	PostgresPort int
	RestPort     int
}

// Spec is the resolved HAProxy bootstrap input for one member.
type Spec struct {
	ClusterID string
	Version   string
	WritePort int
	ReadPort  int
	Backends  []Backend
}

// Status is the outcome of a Bootstrap call.
type Status struct {
	Phase   Phase
	Running bool
}

// Paths locates the on-disk artifacts. Zero values fall back to production
// defaults; tests pin them under a temp dir.
type Paths struct {
	ConfigDir  string // holds haproxy.cfg
	UnitPath   string // systemd unit file
	HAProxyBin string // haproxy binary (config check + ExecStart)
}

func (p Paths) withDefaults() Paths {
	if p.ConfigDir == "" {
		p.ConfigDir = "/etc/phpanel/haproxy"
	}
	if p.UnitPath == "" {
		p.UnitPath = "/etc/systemd/system/" + serviceName + ".service"
	}
	if p.HAProxyBin == "" {
		p.HAProxyBin = "/usr/sbin/haproxy"
	}
	return p
}

// bootstrapState is the persisted per-cluster HAProxy bootstrap record.
type bootstrapState struct {
	Phase Phase `json:"phase"`
}

// ActiveProbe reports whether the local HAProxy service is running.
// Overridable in tests.
type ActiveProbe func(ctx context.Context) (bool, error)

// Provisioner converges a single node's HAProxy router.
type Provisioner struct {
	plat   platform.Platform
	exec   platform.Executor
	store  *state.Store
	paths  Paths
	probe  ActiveProbe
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

// WithActiveProbe overrides the service-active probe (tests inject a fake).
func WithActiveProbe(probe ActiveProbe) Option {
	return func(p *Provisioner) {
		if probe != nil {
			p.probe = probe
		}
	}
}

// New builds a Provisioner. plat drives package + service management, exec runs
// daemon-reload + the config check, and store persists the bootstrap phase for
// resumability.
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
	if p.probe == nil {
		p.probe = p.defaultActiveProbe
	}
	return p
}

// Bootstrap converges this node's HAProxy router. It is idempotent and
// resumable: package install runs only on a pending node, config + unit are
// reconciled and config-checked on every call, and the service is enabled +
// started. The phase reaches done once HAProxy is running.
func (p *Provisioner) Bootstrap(ctx context.Context, spec Spec) (Status, error) {
	spec = specWithDefaults(spec)
	if err := validateSpec(spec); err != nil {
		return Status{}, err
	}

	bs, err := p.loadState(spec.ClusterID)
	if err != nil {
		return Status{}, fmt.Errorf("load bootstrap state: %w", err)
	}

	// 1. Packages — only on a fresh node.
	if phaseLess(bs.Phase, PhasePackages) {
		if err := p.installHAProxy(ctx, spec.Version); err != nil {
			return Status{}, err
		}
		bs.Phase = PhasePackages
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
	}

	// 2. Configured — reconcile config + unit on every call. The render is
	// config-checked (haproxy -c) before it can reach systemd.
	if err := p.writeConfig(spec); err != nil {
		return Status{}, err
	}
	if err := p.validateConfig(ctx); err != nil {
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
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
	}

	// 3. Running — enable + start (both idempotent), then probe.
	if err := p.plat.ServiceEnable(ctx, serviceName); err != nil {
		return Status{}, fmt.Errorf("enable %s: %w", serviceName, err)
	}
	if err := p.plat.ServiceStart(ctx, serviceName); err != nil {
		return Status{}, fmt.Errorf("start %s: %w", serviceName, err)
	}

	running, probeErr := p.probe(ctx)
	if probeErr != nil {
		p.logger.Debug("haproxy bootstrap: active probe failed",
			"cluster_id", spec.ClusterID, "error", probeErr)
		running = false
	}
	switch {
	case running:
		if phaseLess(bs.Phase, PhaseDone) {
			bs.Phase = PhaseDone
		}
	default:
		if phaseLess(bs.Phase, PhaseConfigured) {
			bs.Phase = PhaseConfigured
		}
	}
	if err := p.saveState(spec.ClusterID, bs); err != nil {
		return Status{}, err
	}
	return Status{Phase: bs.Phase, Running: running}, nil
}

// ValidateSpec applies production defaults and validates a bootstrap spec
// without package, file, service, or state-store side effects.
func ValidateSpec(spec Spec) error {
	spec = specWithDefaults(spec)
	return validateSpec(spec)
}

func (p *Provisioner) defaultActiveProbe(ctx context.Context) (bool, error) {
	res, err := p.exec.Run(ctx, "systemctl", "is-active", serviceName)
	if err != nil {
		return false, err
	}
	return res.ExitCode == 0, nil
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

func (p *Provisioner) installHAProxy(ctx context.Context, version string) error {
	var err error
	if version == "" {
		err = p.plat.InstallPackages(ctx, "haproxy")
	} else {
		err = p.plat.InstallPackageVersion(ctx, "haproxy", version)
	}
	if err != nil {
		return fmt.Errorf("install haproxy: %w", err)
	}
	return nil
}

// validateConfig runs `haproxy -c` against the rendered config so a malformed
// render is rejected before it reaches systemd.
func (p *Provisioner) validateConfig(ctx context.Context) error {
	configPath := filepath.Join(p.paths.ConfigDir, "haproxy.cfg")
	res, err := p.exec.Run(ctx, p.paths.HAProxyBin, "-c", "-q", "-f", configPath)
	if err != nil {
		return fmt.Errorf("haproxy config check: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("haproxy config check: exit %d: %s", res.ExitCode, res.Stderr)
	}
	return nil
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

func specWithDefaults(spec Spec) Spec {
	if spec.WritePort == 0 {
		spec.WritePort = DefaultWritePort
	}
	if spec.ReadPort == 0 {
		spec.ReadPort = DefaultReadPort
	}
	for i := range spec.Backends {
		if spec.Backends[i].PostgresPort == 0 {
			spec.Backends[i].PostgresPort = defaultPGPort
		}
		if spec.Backends[i].RestPort == 0 {
			spec.Backends[i].RestPort = defaultRestPort
		}
	}
	return spec
}

func validateSpec(spec Spec) error {
	switch {
	case !validScalar(spec.ClusterID, 128):
		return invalidSpec("cluster_id is required")
	case spec.Version != "" && !validVersion(spec.Version):
		return invalidSpec("version is invalid")
	case !validPort(spec.WritePort):
		return invalidSpec("write_port is invalid")
	case !validPort(spec.ReadPort):
		return invalidSpec("read_port is invalid")
	case spec.WritePort == spec.ReadPort:
		return invalidSpec("write_port and read_port must differ")
	case len(spec.Backends) == 0:
		return invalidSpec("backends is empty")
	}
	seen := make(map[string]struct{}, len(spec.Backends))
	for _, b := range spec.Backends {
		switch {
		case !validName(b.Name):
			return invalidSpec("backend name %q is invalid", b.Name)
		case !validAdvertiseHost(b.Host):
			return invalidSpec("backend %q host is invalid", b.Name)
		case !validPort(b.PostgresPort):
			return invalidSpec("backend %q postgres_port is invalid", b.Name)
		case !validPort(b.RestPort):
			return invalidSpec("backend %q patroni_rest_port is invalid", b.Name)
		}
		if _, ok := seen[b.Name]; ok {
			return invalidSpec("duplicate backend name %q", b.Name)
		}
		seen[b.Name] = struct{}{}
	}
	return nil
}

type invalidSpecError struct {
	msg string
}

func (e invalidSpecError) Error() string {
	return "haproxy bootstrap: " + e.msg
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

func validName(name string) bool {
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

func validPhase(p Phase) bool {
	switch p {
	case PhasePending, PhasePackages, PhaseConfigured, PhaseRunning, PhaseDone:
		return true
	default:
		return false
	}
}

func phaseLess(a, b Phase) bool { return phaseRank(a) < phaseRank(b) }

func phaseRank(p Phase) int {
	switch p {
	case PhasePackages:
		return 1
	case PhaseConfigured:
		return 2
	case PhaseRunning:
		return 3
	case PhaseDone:
		return 4
	default:
		return 0
	}
}
