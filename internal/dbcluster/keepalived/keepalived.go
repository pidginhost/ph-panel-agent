// Package keepalived implements part of the F4 sub-phase of agent-driven
// PostgreSQL HA cluster bootstrap: floating the cluster's write/read VIP
// across the member nodes with VRRP. Each member runs keepalived in BACKUP +
// nopreempt mode with a track script that watches the local HAProxy router
// (sibling package); the first live node holds the VIP and it fails over only
// when HAProxy dies. The panel mints + seals the VRRP auth pass and pushes it
// over mTLS.
package keepalived

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Phase is the persisted bootstrap progress of one node's keepalived. The
// order is pending < packages < configured < running < done.
type Phase string

const (
	PhasePending    Phase = "pending"
	PhasePackages   Phase = "packages"
	PhaseConfigured Phase = "configured"
	PhaseRunning    Phase = "running"
	PhaseDone       Phase = "done"
)

const (
	stateBucket      = "cluster_bootstrap_keepalived"
	serviceName      = "phpanel-keepalived"
	defaultCheckPort = 5000
	maxVRID          = 255
	maxPriority      = 254
	maxAuthPassBytes = 8
)

// ErrInvalidSpec marks caller-supplied keepalived bootstrap specs that fail
// validation, so the server handler can map it to InvalidArgument.
var ErrInvalidSpec = errors.New("invalid keepalived bootstrap spec")

// Spec is the resolved keepalived bootstrap input for one member.
type Spec struct {
	ClusterID       string
	Version         string
	VIP             string
	Interface       string
	VirtualRouterID int
	Priority        int
	AuthPass        string
	CheckPort       int
}

// Status is the outcome of a Bootstrap call.
type Status struct {
	Phase     Phase
	Running   bool
	VIPActive bool
}

// Paths locates the on-disk artifacts. Zero values fall back to production
// defaults; tests pin them under a temp dir.
type Paths struct {
	ConfigDir       string // holds keepalived.conf
	UnitPath        string // systemd unit file
	KeepalivedBin   string // keepalived binary referenced by the unit's ExecStart
	CheckScriptPath string // VRRP track script that watches HAProxy
}

func (p Paths) withDefaults() Paths {
	if p.ConfigDir == "" {
		p.ConfigDir = "/etc/phpanel/keepalived"
	}
	if p.UnitPath == "" {
		p.UnitPath = "/etc/systemd/system/" + serviceName + ".service"
	}
	if p.KeepalivedBin == "" {
		p.KeepalivedBin = "/usr/sbin/keepalived"
	}
	if p.CheckScriptPath == "" {
		p.CheckScriptPath = "/etc/phpanel/keepalived/check_haproxy.sh"
	}
	return p
}

// bootstrapState is the persisted per-cluster keepalived bootstrap record.
type bootstrapState struct {
	Phase Phase `json:"phase"`
}

// Probe reports whether the local keepalived service is running and whether
// this node currently holds the VIP. Overridable in tests.
type Probe func(ctx context.Context, spec Spec) (running, vipActive bool, err error)

// Provisioner converges a single node's keepalived VRRP member.
type Provisioner struct {
	plat   platform.Platform
	exec   platform.Executor
	store  *state.Store
	paths  Paths
	probe  Probe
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

// WithProbe overrides the service/VIP probe (tests inject a fake).
func WithProbe(probe Probe) Option {
	return func(p *Provisioner) {
		if probe != nil {
			p.probe = probe
		}
	}
}

// New builds a Provisioner. plat drives package + service management, exec runs
// daemon-reload + probes, and store persists the bootstrap phase for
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
		p.probe = p.defaultProbe
	}
	return p
}

// Bootstrap converges this node's keepalived. It is idempotent and resumable:
// package install runs only on a pending node, the config + track script + unit
// are reconciled on every call, and the service is enabled + started. The
// phase reaches done once keepalived is running (whether or not this node
// currently holds the VIP — only one member does at a time).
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
		if err := p.installKeepalived(ctx, spec.Version); err != nil {
			return Status{}, err
		}
		bs.Phase = PhasePackages
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
	}

	// 2. Configured — reconcile track script, config, and unit on every call.
	if err := p.writeCheckScript(spec); err != nil {
		return Status{}, err
	}
	if err := p.writeConfig(spec); err != nil {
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

	running, vipActive, probeErr := p.probe(ctx, spec)
	if probeErr != nil {
		p.logger.Debug("keepalived bootstrap: probe failed",
			"cluster_id", spec.ClusterID, "error", probeErr)
		running, vipActive = false, false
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
	return Status{Phase: bs.Phase, Running: running, VIPActive: vipActive}, nil
}

// ValidateSpec applies production defaults and validates a bootstrap spec
// without package, file, service, or state-store side effects.
func ValidateSpec(spec Spec) error {
	spec = specWithDefaults(spec)
	return validateSpec(spec)
}

func (p *Provisioner) defaultProbe(ctx context.Context, spec Spec) (bool, bool, error) {
	res, err := p.exec.Run(ctx, "systemctl", "is-active", serviceName)
	if err != nil {
		return false, false, err
	}
	if res.ExitCode != 0 {
		return false, false, nil
	}
	return true, p.vipHeld(ctx, spec), nil
}

// vipHeld reports whether the VIP is currently assigned to the interface on
// this node. Best-effort: a probe error means "not held", never a hard failure.
func (p *Provisioner) vipHeld(ctx context.Context, spec Spec) bool {
	res, err := p.exec.Run(ctx, "ip", "-o", "addr", "show", "dev", spec.Interface)
	if err != nil || res.ExitCode != 0 {
		return false
	}
	vip, err := netip.ParseAddr(spec.VIP)
	if err != nil {
		return false
	}
	return ipAddrOutputHasAddress(res.Stdout, vip)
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

func (p *Provisioner) installKeepalived(ctx context.Context, version string) error {
	var err error
	if version == "" {
		err = p.plat.InstallPackages(ctx, "keepalived")
	} else {
		err = p.plat.InstallPackageVersion(ctx, "keepalived", version)
	}
	if err != nil {
		return fmt.Errorf("install keepalived: %w", err)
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
	if spec.CheckPort == 0 {
		spec.CheckPort = defaultCheckPort
	}
	return spec
}

func validateSpec(spec Spec) error {
	switch {
	case !validScalar(spec.ClusterID, 128):
		return invalidSpec("cluster_id is required")
	case spec.Version != "" && !validVersion(spec.Version):
		return invalidSpec("version is invalid")
	case !validIPAddr(spec.VIP):
		return invalidSpec("vip is not a valid IP address")
	case !validInterface(spec.Interface):
		return invalidSpec("interface is invalid")
	case spec.VirtualRouterID < 1 || spec.VirtualRouterID > maxVRID:
		return invalidSpec("virtual_router_id must be 1-255")
	case spec.Priority < 1 || spec.Priority > maxPriority:
		return invalidSpec("priority must be 1-254")
	case !validAuthPass(spec.AuthPass):
		return invalidSpec("auth_pass is invalid")
	case !validPort(spec.CheckPort):
		return invalidSpec("check_port is invalid")
	}
	return nil
}

type invalidSpecError struct {
	msg string
}

func (e invalidSpecError) Error() string {
	return "keepalived bootstrap: " + e.msg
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

func validIPAddr(value string) bool {
	_, err := netip.ParseAddr(value)
	return err == nil
}

// validInterface accepts NIC names like eth0, ens18, bond0.100, enp3s0.
func validInterface(name string) bool {
	if name == "" || len(name) > 64 || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-' || r == ':':
		default:
			return false
		}
	}
	return true
}

// validAuthPass rejects overlong values, whitespace, and config
// metacharacters so the secret is safe to interpolate into the keepalived
// config block. VRRP PASS authentication is limited to 8 bytes; accepting a
// longer value would let keepalived silently truncate the caller's secret.
func validAuthPass(value string) bool {
	if value == "" || len(value) > maxAuthPassBytes {
		return false
	}
	for _, r := range value {
		if r <= 0x20 || r == 0x7f {
			return false
		}
		switch r {
		case '{', '}', '"', '\'', '#', '\\':
			return false
		}
	}
	return true
}

func ipAddrOutputHasAddress(output string, want netip.Addr) bool {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i, field := range fields {
			if field != "inet" && field != "inet6" {
				continue
			}
			if i+1 >= len(fields) {
				continue
			}
			prefix, err := netip.ParsePrefix(fields[i+1])
			if err != nil {
				continue
			}
			if prefix.Addr() == want {
				return true
			}
		}
	}
	return false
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
