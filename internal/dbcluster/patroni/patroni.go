// Package patroni implements the F2 sub-phase of agent-driven PostgreSQL HA
// cluster bootstrap: standing up a Patroni-managed PostgreSQL primary on top
// of the F1 etcd quorum. The panel mints and seals the cluster's PostgreSQL +
// Patroni REST credentials and pushes a per-member PatroniBootstrapSpec over
// mTLS; this package installs Patroni + PostgreSQL (version-pinned), templates
// patroni.yml + a dedicated systemd unit, starts Patroni, and lets it run
// initdb + acquire the leader lock. Replicas join in F3 via the same path.
package patroni

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pidginhost/phpanel-server-agent/internal/platform"
	"github.com/pidginhost/phpanel-server-agent/internal/state"
)

// Phase is the persisted bootstrap progress of one Patroni member. The order
// is pending < packages < configured < running < done.
type Phase string

const (
	PhasePending    Phase = "pending"
	PhasePackages   Phase = "packages"
	PhaseConfigured Phase = "configured"
	PhaseRunning    Phase = "running"
	PhaseDone       Phase = "done"
)

// Default Patroni REST and PostgreSQL ports, used when the bootstrap spec
// leaves a port at zero. Host bootstrap also declares them in the CSM
// firewall fragment.
const (
	DefaultRESTPort = 8008
	DefaultPGPort   = 5432
)

const (
	stateBucket            = "cluster_bootstrap_patroni"
	serviceName            = "phpanel-patroni"
	defaultPostgresVersion = "16"
	defaultProbeWait       = 5 * time.Second
	maxTLSMaterialBytes    = 64 * 1024
)

// ErrInvalidSpec marks caller-supplied Patroni bootstrap specs that fail
// validation, so the server handler can map it to InvalidArgument.
var ErrInvalidSpec = fmt.Errorf("invalid patroni bootstrap spec")

// Secrets are the cluster-wide PostgreSQL + Patroni REST credentials. Held in
// memory only and written into postgres-owned 0600 config.
type Secrets struct {
	SuperuserPassword   string
	ReplicationUsername string
	ReplicationPassword string
	RestUsername        string
	RestPassword        string
}

// EtcdTLS is the client material Patroni uses against the mutual-TLS etcd ring.
type EtcdTLS struct {
	CACert     []byte
	ClientCert []byte
	ClientKey  []byte
}

// Spec is the resolved Patroni bootstrap input for one member.
type Spec struct {
	ClusterID        string
	Scope            string
	MemberName       string
	AdvertiseHost    string
	RestPort         int
	PostgresPort     int
	EtcdEndpoints    []string
	PatroniVersion   string
	PostgresVersion  string
	BootstrapPrimary bool
	SyncMode         string
	WatchdogMode     string
	DataDir          string
	Secrets          Secrets
	EtcdTLS          EtcdTLS
}

// Status is the outcome of a Bootstrap call.
type Status struct {
	Phase   Phase
	Running bool
	Role    string
}

// Paths locates the on-disk artifacts. Zero values fall back to production
// defaults; tests pin them under a temp dir.
type Paths struct {
	ConfigDir  string // holds patroni.yml + tls/*
	DataDir    string // base PostgreSQL data dir Patroni manages
	UnitPath   string // systemd unit file
	PatroniBin string // patroni binary referenced by the unit's ExecStart
	// ModulesLoadPath persists the softdog kernel module across reboots when
	// watchdog.mode=required.
	ModulesLoadPath string
	// WatchdogDevice is the watchdog character device Patroni arms; owned by
	// postgres so the postgres-run Patroni can open it.
	WatchdogDevice string
}

func (p Paths) withDefaults() Paths {
	if p.ConfigDir == "" {
		p.ConfigDir = "/etc/phpanel/patroni"
	}
	if p.DataDir == "" {
		p.DataDir = "/var/lib/postgresql/patroni"
	}
	if p.UnitPath == "" {
		p.UnitPath = "/etc/systemd/system/" + serviceName + ".service"
	}
	if p.PatroniBin == "" {
		p.PatroniBin = "/usr/bin/patroni"
	}
	if p.ModulesLoadPath == "" {
		p.ModulesLoadPath = "/etc/modules-load.d/phpanel-softdog.conf"
	}
	if p.WatchdogDevice == "" {
		p.WatchdogDevice = "/dev/watchdog"
	}
	return p
}

// bootstrapState is the persisted per-cluster Patroni bootstrap record.
type bootstrapState struct {
	Phase      Phase  `json:"phase"`
	MemberName string `json:"member_name"`
}

// RESTProbe reports whether the local Patroni REST API is answering and the
// node's role. Overridable in tests.
type RESTProbe func(ctx context.Context, baseURL string) (running bool, role string, err error)

// Provisioner converges a single node's Patroni member.
type Provisioner struct {
	plat   platform.Platform
	exec   platform.Executor
	store  *state.Store
	paths  Paths
	probe  RESTProbe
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

// WithRESTProbe overrides the Patroni REST probe (tests inject a fake).
func WithRESTProbe(probe RESTProbe) Option {
	return func(p *Provisioner) {
		if probe != nil {
			p.probe = probe
		}
	}
}

// New builds a Provisioner. plat drives package + service management, exec
// runs daemon-reload, and store persists the bootstrap phase for resumability.
func New(plat platform.Platform, exec platform.Executor, store *state.Store, paths Paths, opts ...Option) *Provisioner {
	p := &Provisioner{
		plat:   plat,
		exec:   exec,
		store:  store,
		paths:  paths.withDefaults(),
		probe:  defaultRESTProbe,
		logger: slog.Default(),
	}
	for _, opt := range opts {
		opt(p)
	}
	return p
}

// Bootstrap converges this member's Patroni toward a running role. It is
// idempotent and resumable: package install runs only on a pending member,
// config + service are reconciled on every call, and Patroni itself refuses
// to re-initialise a populated data directory.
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
		return Status{}, fmt.Errorf("patroni bootstrap: member mismatch for cluster %s: persisted %q, requested %q",
			spec.ClusterID, bs.MemberName, spec.MemberName)
	}
	bs.MemberName = spec.MemberName

	// 1. Packages — only on a fresh member.
	if phaseLess(bs.Phase, PhasePackages) {
		if err := p.installPatroni(ctx, spec); err != nil {
			return Status{}, err
		}
		bs.Phase = PhasePackages
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
	}

	// 2. Configured — reconcile TLS, config, and unit on every call.
	if err := p.prepareDataDir(ctx, spec); err != nil {
		return Status{}, err
	}
	if err := p.writeTLS(spec); err != nil {
		return Status{}, err
	}
	if err := p.writeConfig(spec); err != nil {
		return Status{}, err
	}
	if err := p.chownConfigDir(ctx); err != nil {
		return Status{}, err
	}
	if err := p.writeUnit(spec); err != nil {
		return Status{}, err
	}
	if err := p.daemonReload(ctx); err != nil {
		return Status{}, err
	}
	// watchdog.mode=required (multi-node clusters) refuses to promote a leader
	// unless the watchdog device is armable, so the software watchdog must be
	// present before Patroni starts.
	if err := p.ensureWatchdog(ctx, spec); err != nil {
		return Status{}, err
	}
	if phaseLess(bs.Phase, PhaseConfigured) {
		bs.Phase = PhaseConfigured
		if err := p.saveState(spec.ClusterID, bs); err != nil {
			return Status{}, err
		}
	}

	// 3. Running — enable + start (both idempotent).
	if err := p.plat.ServiceEnable(ctx, serviceName); err != nil {
		return Status{}, fmt.Errorf("enable %s: %w", serviceName, err)
	}
	if err := p.plat.ServiceStart(ctx, serviceName); err != nil {
		return Status{}, fmt.Errorf("start %s: %w", serviceName, err)
	}

	// 4. Probe the local REST API. A node that is up but has not yet acquired
	// the leader lock (or whose API is still starting) stays below done; a
	// re-push advances it.
	running, role, probeErr := p.probe(ctx, p.restBaseURL(spec))
	if probeErr != nil {
		p.logger.Debug("patroni bootstrap: REST not ready",
			"cluster_id", spec.ClusterID, "member", spec.MemberName, "error", probeErr)
		running, role = false, ""
	}

	switch {
	case running && p.converged(spec, role):
		if phaseLess(bs.Phase, PhaseDone) {
			bs.Phase = PhaseDone
		}
	case running:
		if phaseLess(bs.Phase, PhaseRunning) {
			bs.Phase = PhaseRunning
		}
	default:
		if phaseLess(bs.Phase, PhaseConfigured) {
			bs.Phase = PhaseConfigured
		}
	}
	if err := p.saveState(spec.ClusterID, bs); err != nil {
		return Status{}, err
	}
	return Status{Phase: bs.Phase, Running: running, Role: role}, nil
}

// ValidateSpec applies production defaults and validates a bootstrap spec
// without package, file, service, or state-store side effects.
func ValidateSpec(spec Spec) error {
	spec = specWithDefaults(spec)
	return validateSpec(spec)
}

// converged reports whether the node has reached its target role: the primary
// must hold the leader lock; a replica must report the replica role.
func (p *Provisioner) converged(spec Spec, role string) bool {
	if spec.BootstrapPrimary {
		return isLeaderRole(role)
	}
	return isReplicaRole(role)
}

func isLeaderRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "leader", "master", "primary", "standby_leader":
		return true
	default:
		return false
	}
}

func isReplicaRole(role string) bool {
	return strings.EqualFold(strings.TrimSpace(role), "replica")
}

func (p *Provisioner) restBaseURL(spec Spec) string {
	return "http://" + hostPort(spec.AdvertiseHost, spec.RestPort)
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

func (p *Provisioner) installPatroni(ctx context.Context, spec Spec) error {
	pgPackage := postgresPackage(p.plat.ID(), spec.PostgresVersion)
	if err := p.ensureRequiredPackage(ctx, pgPackage); err != nil {
		return fmt.Errorf("postgresql package preflight: %w", err)
	}
	if err := p.plat.InstallPackageVersion(ctx, "patroni", spec.PatroniVersion); err != nil {
		return fmt.Errorf("install patroni: %w", err)
	}
	if err := p.plat.InstallPackages(ctx, pgPackage); err != nil {
		return fmt.Errorf("install postgresql: %w", err)
	}
	return nil
}

func (p *Provisioner) ensureRequiredPackage(ctx context.Context, pkg string) error {
	installed, err := p.requiredPackageInstalled(ctx, pkg)
	if err != nil {
		return err
	}
	if installed {
		return nil
	}
	available, err := p.requiredPackageAvailable(ctx, pkg)
	if err != nil {
		return err
	}
	if !available {
		return fmt.Errorf("required package %q is not available", pkg)
	}
	return nil
}

func (p *Provisioner) requiredPackageInstalled(ctx context.Context, pkg string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(p.plat.ID())) {
	case "debian":
		res, err := p.exec.Run(ctx, "dpkg-query", "-W", "-f=${db:Status-Abbrev} ${Package}\n", pkg)
		if err != nil {
			return false, fmt.Errorf("query installed package %q: %w", pkg, err)
		}
		for _, line := range strings.Split(res.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasPrefix(fields[0], "ii") && fields[1] == pkg {
				return true, nil
			}
		}
		return false, nil
	case "rhel":
		res, err := p.exec.Run(ctx, "rpm", "-q", "--qf", "%{NAME}\n", pkg)
		if err != nil {
			return false, fmt.Errorf("query installed package %q: %w", pkg, err)
		}
		return packageListedByLine(res.Stdout, pkg), nil
	default:
		return false, fmt.Errorf("unsupported platform %q for package preflight", p.plat.ID())
	}
}

func (p *Provisioner) requiredPackageAvailable(ctx context.Context, pkg string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(p.plat.ID())) {
	case "debian":
		res, err := p.exec.Run(ctx, "apt-cache", "show", "--no-all-versions", pkg)
		if err != nil {
			return false, fmt.Errorf("query available package %q: %w", pkg, err)
		}
		for _, line := range strings.Split(res.Stdout, "\n") {
			if name, ok := strings.CutPrefix(line, "Package: "); ok && strings.TrimSpace(name) == pkg {
				return true, nil
			}
		}
		return false, nil
	case "rhel":
		res, err := p.exec.Run(ctx, "dnf", "repoquery", "--available", "--qf", "%{name}", "--disablerepo=phpanel", "--disablerepo=nsjail", pkg)
		if err != nil {
			return false, fmt.Errorf("query available package %q: %w", pkg, err)
		}
		return packageListedByLine(res.Stdout, pkg), nil
	default:
		return false, fmt.Errorf("unsupported platform %q for package preflight", p.plat.ID())
	}
}

func packageListedByLine(output, pkg string) bool {
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) == pkg {
			return true
		}
	}
	return false
}

func (p *Provisioner) prepareDataDir(ctx context.Context, spec Spec) error {
	dir := p.dataDir(spec)
	if err := ensureDirMode(dir, 0o700); err != nil {
		return fmt.Errorf("prepare patroni data dir: %w", err)
	}
	if err := p.runCommand(ctx, "chown", "postgres:postgres", dir); err != nil {
		return fmt.Errorf("own patroni data dir: %w", err)
	}
	return nil
}

func (p *Provisioner) chownConfigDir(ctx context.Context) error {
	if err := p.runCommand(ctx, "chown", "-R", "postgres:postgres", p.paths.ConfigDir); err != nil {
		return fmt.Errorf("own patroni config dir: %w", err)
	}
	return nil
}

func (p *Provisioner) daemonReload(ctx context.Context) error {
	if err := p.runCommand(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w", err)
	}
	return nil
}

func (p *Provisioner) runCommand(ctx context.Context, command string, args ...string) error {
	res, err := p.exec.Run(ctx, command, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %w", command, strings.Join(args, " "), err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%s %s: exit %d: %s", command, strings.Join(args, " "), res.ExitCode, res.Stderr)
	}
	return nil
}

// defaultRESTProbe queries the Patroni REST API root, which returns the node's
// role + state without authentication.
func defaultRESTProbe(ctx context.Context, baseURL string) (bool, string, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultProbeWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/", nil)
	if err != nil {
		return false, "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		State string `json:"state"`
		Role  string `json:"role"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return false, "", err
	}
	return strings.EqualFold(body.State, "running"), body.Role, nil
}

func specWithDefaults(spec Spec) Spec {
	if spec.RestPort == 0 {
		spec.RestPort = DefaultRESTPort
	}
	if spec.PostgresPort == 0 {
		spec.PostgresPort = DefaultPGPort
	}
	spec.PostgresVersion = strings.TrimSpace(spec.PostgresVersion)
	if spec.PostgresVersion == "" {
		spec.PostgresVersion = defaultPostgresVersion
	}
	spec.WatchdogMode = strings.ToLower(strings.TrimSpace(spec.WatchdogMode))
	if spec.WatchdogMode == "" {
		spec.WatchdogMode = "automatic"
	}
	spec.SyncMode = strings.ToLower(strings.TrimSpace(spec.SyncMode))
	if spec.SyncMode == "" {
		spec.SyncMode = "on"
	}
	return spec
}

func validateSpec(spec Spec) error {
	switch {
	case !validName(spec.ClusterID):
		return invalidSpec("cluster_id is invalid")
	case !validName(spec.Scope):
		return invalidSpec("scope is invalid")
	case !validName(spec.MemberName):
		return invalidSpec("member_name is invalid")
	case !validAdvertiseHost(spec.AdvertiseHost):
		return invalidSpec("advertise_host is invalid")
	case !validPort(spec.RestPort):
		return invalidSpec("rest_port is invalid")
	case !validPort(spec.PostgresPort):
		return invalidSpec("postgres_port is invalid")
	case len(spec.EtcdEndpoints) == 0:
		return invalidSpec("etcd_endpoints is empty")
	case !validVersion(spec.PatroniVersion):
		return invalidSpec("patroni_version is invalid")
	case !validPostgresVersion(spec.PostgresVersion):
		return invalidSpec("postgres_version is invalid")
	case !validSyncMode(spec.SyncMode):
		return invalidSpec("sync_mode %q is invalid", spec.SyncMode)
	case !validWatchdogMode(spec.WatchdogMode):
		return invalidSpec("watchdog_mode %q is invalid", spec.WatchdogMode)
	case spec.DataDir != "" && !validDataDir(spec.DataDir):
		return invalidSpec("data_dir is invalid")
	}
	for _, ep := range spec.EtcdEndpoints {
		if !validEndpointURL(ep) {
			return invalidSpec("etcd endpoint %q is invalid", ep)
		}
	}
	if !validSecret(spec.Secrets.SuperuserPassword) ||
		!validPGRoleName(spec.Secrets.ReplicationUsername) ||
		!validSecret(spec.Secrets.ReplicationPassword) ||
		!validBasicAuthUsername(spec.Secrets.RestUsername) ||
		!validSecret(spec.Secrets.RestPassword) {
		return invalidSpec("patroni secrets are incomplete")
	}
	if len(spec.EtcdTLS.CACert) == 0 || len(spec.EtcdTLS.ClientCert) == 0 || len(spec.EtcdTLS.ClientKey) == 0 {
		return invalidSpec("etcd TLS material is incomplete")
	}
	if err := validateEtcdTLSMaterial(spec.EtcdTLS, time.Now()); err != nil {
		return invalidSpec("etcd TLS material is invalid: %s", err)
	}
	return nil
}

type invalidSpecError struct {
	msg string
}

func (e invalidSpecError) Error() string {
	return "patroni bootstrap: " + e.msg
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

func validDataDir(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != string(filepath.Separator)
}

func validEndpointURL(raw string) bool {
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

func validSecret(value string) bool {
	return validScalar(value, 4096)
}

func validPGRoleName(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r == '_':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

func validBasicAuthUsername(name string) bool {
	if !validScalar(name, 256) {
		return false
	}
	return !strings.Contains(name, ":")
}

func validateEtcdTLSMaterial(material EtcdTLS, now time.Time) error {
	caCert, err := parsePEMCertificate("ca_cert", material.CACert)
	if err != nil {
		return err
	}
	if !caCert.IsCA {
		return fmt.Errorf("ca_cert is not a CA certificate")
	}

	clientCert, err := parsePEMCertificate("client_cert", material.ClientCert)
	if err != nil {
		return err
	}
	clientKey, err := parsePEMPrivateKey("client_key", material.ClientKey)
	if err != nil {
		return err
	}
	if !privateKeyMatchesCert(clientKey, clientCert) {
		return fmt.Errorf("client_key does not match client_cert")
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := clientCert.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("client_cert verification failed")
	}
	return nil
}

func parsePEMCertificate(label string, data []byte) (*x509.Certificate, error) {
	block, err := parseSinglePEMBlock(label, data, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s is malformed", label)
	}
	return cert, nil
}

func parsePEMPrivateKey(label string, data []byte) (any, error) {
	if len(data) > maxTLSMaterialBytes {
		return nil, fmt.Errorf("%s is too large", label)
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", label)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%s has trailing data", label)
	}

	var (
		key any
		err error
	)
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("%s has unsupported PEM type", label)
	}
	if err != nil {
		return nil, fmt.Errorf("%s is malformed", label)
	}
	return key, nil
}

func parseSinglePEMBlock(label string, data []byte, blockType string) (*pem.Block, error) {
	if len(data) > maxTLSMaterialBytes {
		return nil, fmt.Errorf("%s is too large", label)
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s is not PEM", label)
	}
	if block.Type != blockType {
		return nil, fmt.Errorf("%s has unsupported PEM type", label)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("%s has trailing data", label)
	}
	return block, nil
}

func privateKeyMatchesCert(key any, cert *x509.Certificate) bool {
	var public any
	switch k := key.(type) {
	case *rsa.PrivateKey:
		public = &k.PublicKey
	case *ecdsa.PrivateKey:
		public = &k.PublicKey
	case ed25519.PrivateKey:
		public = k.Public()
	default:
		return false
	}
	certDER, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return false
	}
	keyDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return false
	}
	return bytes.Equal(certDER, keyDER)
}

// validPostgresVersion accepts a bare major (e.g. "16") or major.minor — digits
// and a single dot only, so it is safe to interpolate into a package name.
func validPostgresVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 8 {
		return false
	}
	dots := 0
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
		case r == '.':
			dots++
		default:
			return false
		}
	}
	return dots <= 1 && v[0] != '.' && v[len(v)-1] != '.'
}

func validSyncMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off", "on", "strict":
		return true
	default:
		return false
	}
}

func validWatchdogMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "automatic", "required", "off":
		return true
	default:
		return false
	}
}

func hostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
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
