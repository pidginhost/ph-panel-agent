package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/go-acme/lego/v5/challenge"
	legolog "github.com/go-acme/lego/v5/log"
	"google.golang.org/grpc"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	panelv1 "github.com/pidginhost/ph-panel-agent/gen/proto/panel/v1"
	"github.com/pidginhost/ph-panel-agent/internal/acme"
	"github.com/pidginhost/ph-panel-agent/internal/acme/solver"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/backup/restore"
	"github.com/pidginhost/ph-panel-agent/internal/backupcfg"
	"github.com/pidginhost/ph-panel-agent/internal/config"
	"github.com/pidginhost/ph-panel-agent/internal/control"
	"github.com/pidginhost/ph-panel-agent/internal/csmapi"
	"github.com/pidginhost/ph-panel-agent/internal/databases"
	"github.com/pidginhost/ph-panel-agent/internal/dav/backend"
	"github.com/pidginhost/ph-panel-agent/internal/dav/draftblobs"
	"github.com/pidginhost/ph-panel-agent/internal/dav/drafthttp"
	"github.com/pidginhost/ph-panel-agent/internal/dav/draftimap"
	"github.com/pidginhost/ph-panel-agent/internal/dav/emitter"
	"github.com/pidginhost/ph-panel-agent/internal/dav/importsvc"
	"github.com/pidginhost/ph-panel-agent/internal/dav/listener"
	"github.com/pidginhost/ph-panel-agent/internal/dav/recipient"
	"github.com/pidginhost/ph-panel-agent/internal/dav/snapshot"
	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/dbcluster/etcd"
	"github.com/pidginhost/ph-panel-agent/internal/dbcluster/haproxy"
	"github.com/pidginhost/ph-panel-agent/internal/dbcluster/keepalived"
	"github.com/pidginhost/ph-panel-agent/internal/dbcluster/patroni"
	"github.com/pidginhost/ph-panel-agent/internal/dnscluster"
	"github.com/pidginhost/ph-panel-agent/internal/domlogs"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/fleetcfg"
	"github.com/pidginhost/ph-panel-agent/internal/host"
	"github.com/pidginhost/ph-panel-agent/internal/identity"
	"github.com/pidginhost/ph-panel-agent/internal/iothrottle"
	"github.com/pidginhost/ph-panel-agent/internal/logs"
	"github.com/pidginhost/ph-panel-agent/internal/mail/migrate"
	"github.com/pidginhost/ph-panel-agent/internal/metrics"
	"github.com/pidginhost/ph-panel-agent/internal/migration"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	cronprov "github.com/pidginhost/ph-panel-agent/internal/provisioner/cron"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/db"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/dns/knot"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/mail"
	phpruntime "github.com/pidginhost/ph-panel-agent/internal/provisioner/runtime"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/ssl"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/system"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/quota"
	"github.com/pidginhost/ph-panel-agent/internal/reconciler"
	"github.com/pidginhost/ph-panel-agent/internal/server"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
	"github.com/pidginhost/ph-panel-agent/internal/tracing"
	"github.com/pidginhost/ph-panel-agent/internal/update"
	"github.com/pidginhost/ph-panel-agent/internal/usage"
)

var (
	version   = "dev"
	buildHash = "unknown"
	buildTime = "unknown"
)

// tenantCgroupBase is the agent's cgroup v2 subtree. The system stage creates
// every tenant's leaf under it, the runtime launches into it, phpanel-cgexec
// attaches cron jobs to it, tenant commands run in children of it, and the
// usage reporters read it; they must agree.
const tenantCgroupBase = "/sys/fs/cgroup/phpanel"

// logTenantResolver adapts files.TenantResolver to the logs.TenantResolver interface.
type logTenantResolver struct {
	fileResolver *files.TenantResolver
}

func (r *logTenantResolver) ResolveLogTenant(tenantID string) (logs.Tenant, error) {
	info, err := r.fileResolver.Resolve(tenantID)
	if err != nil {
		return logs.Tenant{}, err
	}
	return logs.Tenant{Username: info.Username, HomeDir: info.HomeDir}, nil
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == backup.SourceViewFlag {
		// Returns only when restic could not be started in the view.
		_, _ = io.WriteString(os.Stderr, backup.RunSourceView(os.Args[2:]).Error()+"\n")
		os.Exit(1)
	}
	configPath := flag.String("config", "/etc/phpanel/agent.yaml", "path to config file")
	selfTest := flag.Bool("self-test", false, "run startup self-test and exit")
	validateBootstrap := flag.Bool("validate-bootstrap", false, "validate host bootstrap prerequisites and exit")
	fileOp := flag.String("file-op", "", "internal file worker operation")
	fileBaseDir := flag.String("file-base-dir", "", "internal file worker base dir")
	filePath := flag.String("file-path", "", "internal file worker path")
	fileSource := flag.String("file-source", "", "internal file worker source path")
	fileDestination := flag.String("file-destination", "", "internal file worker destination path")
	fileMode := flag.Uint("file-mode", 0, "internal file worker mode")
	filePattern := flag.String("file-pattern", "", "internal file worker search pattern")
	fileFormat := flag.String("file-format", "", "internal file worker archive format")
	fileOffset := flag.Int("file-offset", 0, "internal file worker result offset")
	fileLimit := flag.Int("file-limit", 0, "internal file worker result limit")
	fileHideHidden := flag.Bool("file-hide-hidden", false, "internal file worker hidden file filter")
	flag.Parse()

	if *selfTest {
		return
	}
	if *validateBootstrap {
		if err := runBootstrapValidation(*configPath); err != nil {
			_, _ = io.WriteString(os.Stderr, err.Error()+"\n")
			os.Exit(1)
		}
		return
	}
	if *fileOp != "" {
		if err := files.RunWorker(os.Stdin, os.Stdout, *fileOp, *fileBaseDir, *filePath, *fileSource, *fileDestination, os.FileMode(*fileMode), *filePattern, *fileFormat, *fileOffset, *fileLimit, *fileHideHidden); err != nil {
			_, _ = io.WriteString(os.Stderr, err.Error()+"\n")
			os.Exit(1)
		}
		return
	}

	if len(flag.Args()) > 0 && flag.Args()[0] == "version" {
		fmt.Printf("%s (commit: %s, built: %s)\n", version, buildHash, buildTime)
		return
	}

	// Boot logger uses Info so config-load failures surface, then run()
	// raises it to the configured level once the YAML has been parsed.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	if err := run(*configPath); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

// detectPlatform is a variable so tests do not depend on the host they run on.
var detectPlatform = platform.Detect

// bootstrapValidationInput reads the configuration as run does: the profile
// applied, and the runtimes host bootstrap installs.
func bootstrapValidationInput(configPath string) (*config.Config, map[string]*phpruntime.Definition, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load config: %w", err)
	}
	applyDNSOnlyProfile(cfg)
	applyStaticProfile(cfg)
	if cfg.IsDNSOnly() {
		return cfg, nil, nil
	}
	if cfg.IsStatic() {
		return cfg, runtimeDefinitions(cfg), nil
	}
	runtimeDefs, err := phpruntime.LoadLayered(cfg.Runtimes.DefinitionsDir)
	if err != nil {
		return nil, nil, fmt.Errorf("load runtimes: %w", err)
	}
	return cfg, runtimeDefs, nil
}

func runBootstrapValidation(configPath string) error {
	cfg, runtimeDefs, err := bootstrapValidationInput(configPath)
	if err != nil {
		return err
	}
	plat, err := detectPlatform()
	if err != nil {
		return fmt.Errorf("detect platform: %w", err)
	}
	report := host.ValidateBootstrap(context.Background(), host.BootstrapValidationOptions{
		Platform:    plat,
		Config:      cfg,
		RuntimeDefs: runtimeDefs,
		Executor:    platform.NewRealExecutor(),
	})
	for _, check := range report.Checks {
		line := fmt.Sprintf("[%s] %s", check.Status, check.Name)
		if check.Detail != "" {
			line += ": " + check.Detail
		}
		fmt.Println(line)
	}
	if !report.OK() {
		return fmt.Errorf("host bootstrap validation failed for %s", report.Platform)
	}
	return nil
}

func checkHostBootstrapResult(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("host bootstrap interrupted: %w", errors.Join(err, ctx.Err()))
	}
	if errors.Is(err, host.ErrLinkProtection) || errors.Is(err, host.ErrDistroPHPFPM) || errors.Is(err, host.ErrTenantListenerProtection) {
		return fmt.Errorf("host bootstrap: %w", err)
	}
	if err != nil {
		slog.Warn("host bootstrap returned error; continuing with whatever is already prepared", "error", err)
	}
	return nil
}

// shutdownResult turns a failure caused by a stop request into a clean exit.
// SIGINT or SIGTERM during startup cancels whatever step is running, and a
// non-zero exit for it would make systemd start phpanel-agent-rollback.service,
// which restores the previous binary over a freshly installed package.
func shutdownResult(ctx context.Context, err error) error {
	if ctx.Err() == nil {
		return err
	}
	if err != nil {
		slog.Info("stop requested during startup", "error", err)
	}
	return nil
}

func run(configPath string) (err error) {
	signalCtx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	// Keep the signal context separate from the worker context, which Stop
	// cancels on every return path. This runs before signal cancellation.
	defer func() { err = shutdownResult(signalCtx, err) }()

	// Captured once so heartbeats can report a monotonic uptime that
	// matches the one exposed via /metrics.
	startedAt := time.Now()

	// 1. Load config
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	cfg.Registered = identity.IsBootstrapped(cfg.CertsDir)
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}
	applyDNSOnlyProfile(cfg)
	applyStaticProfile(cfg)

	// Re-configure slog at the level the operator asked for. Until this
	// point the boot logger ran at Info; raising or lowering here means
	// log_level: debug actually produces debug output, and an unknown
	// level surfaces a one-shot warning instead of silently demoting.
	logLevel, levelOK := cfg.Observability.SlogLevel()
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel})))
	// lego v5 otherwise writes plain text lines into this JSON stream.
	legolog.SetDefault(slog.Default())
	if !levelOK {
		slog.Warn("unknown observability.log_level, falling back to info",
			"configured", cfg.Observability.LogLevel)
	}
	traceShutdown, tracingEnabled, err := tracing.Setup(context.Background(), tracing.Config{
		Endpoint:    cfg.Observability.OTLPEndpoint,
		Insecure:    cfg.Observability.OTLPInsecure,
		ServiceName: cfg.Observability.ServiceName,
	})
	if err != nil {
		return fmt.Errorf("setup tracing: %w", err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		if err := traceShutdown(shutdownCtx); err != nil {
			slog.Warn("tracing shutdown failed", "error", err)
		}
	}()
	if tracingEnabled {
		slog.Info("OTLP tracing enabled", "endpoint", cfg.Observability.OTLPEndpoint, "service_name", cfg.Observability.ServiceName)
	}

	// 2. Detect OS platform
	plat, err := detectPlatform()
	if err != nil {
		slog.Warn("platform detection failed, using defaults", "error", err)
	} else {
		slog.Info("platform detected", "os", plat.String())
	}
	if err := checkStaticHost(cfg, plat, goruntime.GOOS); err != nil {
		return err
	}
	systemKind := strings.ToLower(strings.TrimSpace(cfg.Provisioners.System))
	systemEnabled := systemKind == "" || systemKind == "linux"
	commandCgroupBase := ""
	if plat != nil && systemEnabled {
		commandCgroupBase = tenantCgroupBase
	}

	// 3. Open bbolt state store (needed by bootstrap to store agent_id)
	store, err := state.Open(cfg.State.Path)
	if err != nil {
		return fmt.Errorf("open state store: %w", err)
	}
	defer store.Close()
	if err := adoptNodeProfile(store, cfg); err != nil {
		return err
	}

	// Keep the snapshotter alive through worker shutdown. On every return
	// path, cancel and join store users, write the final snapshot, then close.
	var snapshotInterval time.Duration
	if d, parseErr := time.ParseDuration(strings.TrimSpace(cfg.State.SnapshotInterval)); parseErr == nil {
		snapshotInterval = d
	}
	workers := startAgentWorkers(signalCtx, store, cfg.State.Path+".snapshot", snapshotInterval)
	defer workers.Stop()
	ctx := workers.ctx

	// Idempotency cache for ApplyChange retries. TTL is validated
	// upstream in cfg.Validate(), so the parse here is guaranteed.
	idempTTL, err := time.ParseDuration(cfg.State.IdempotencyTTL)
	if err != nil {
		return fmt.Errorf("unreachable: idempotency_ttl validated but parse failed: %w", err)
	}
	idempotency, err := state.NewIdempotency(store, idempTTL)
	if err != nil {
		return fmt.Errorf("build idempotency cache: %w", err)
	}

	// Fleet config store: panel-pushed acme_email and other fleet-
	// scoped settings live in bbolt under their own bucket. Open here
	// (before the gRPC server starts) so the renewer launched below
	// reads a fully rehydrated cache instead of racing with the first
	// SetFleetConfig push.
	fleetStore, err := fleetcfg.Open(store)
	if err != nil {
		return fmt.Errorf("build fleet config store: %w", err)
	}

	// Periodic sweep of expired cache entries so the bucket does not
	// accumulate. Sweep cadence = one quarter of TTL, bounded between
	// 15 minutes and 6 hours so the goroutine is reasonable for any
	// configured TTL.
	sweepEvery := idempTTL / 4
	if sweepEvery < 15*time.Minute {
		sweepEvery = 15 * time.Minute
	} else if sweepEvery > 6*time.Hour {
		sweepEvery = 6 * time.Hour
	}
	workers.Go(func(ctx context.Context) { runIdempotencySweeper(ctx, idempotency, sweepEvery) })

	// Event outbox + emitter. Built now (well before the panel gRPC
	// connection exists) so any subsystem started later can Emit into
	// the outbox. The matching EventLoop is constructed inside
	// startControlChannel once mTLS is up; it picks up anything
	// already queued on its initial drain.
	var eventEmitter *control.Emitter
	if cfg.Control.Enabled {
		eventOutbox, err := state.NewOutbox(store, cfg.Control.EventOutboxSize)
		if err != nil {
			return fmt.Errorf("build event outbox: %w", err)
		}
		eventEmitter, err = control.NewEmitter(eventOutbox, slog.Default())
		if err != nil {
			return fmt.Errorf("build event emitter: %w", err)
		}
	}

	// State encryptor: seals ACME accounts, backup settings, the webmail
	// master credential, and shared-database and Redis ACL credentials.
	// Built once, before identity setup: a data key still wrapped by the
	// legacy agent-key.pem must migrate before an unregistered start
	// replaces that key. A nil encryptor keeps those features off; an
	// incomplete legacy migration also blocks identity setup below.
	stateEnc, stateEncErr := openStateEncryptor(store, cfg, eventEmitter)
	if errors.Is(stateEncErr, state.ErrLegacyMigrationPending) {
		slog.Error("waiting for legacy state key recovery before identity setup; retrying every 30 seconds", "error", stateEncErr)
		stateEnc, stateEncErr = waitForLegacyMigration(ctx, func() (*state.Encryptor, error) {
			return openStateEncryptor(store, cfg, nil)
		})
		if ctx.Err() != nil {
			return nil
		}
	}

	hostname, _ := os.Hostname()
	osStr := "unknown"
	if plat != nil {
		osStr = plat.String()
	}

	// 4. Identity — CertStore initialization
	var (
		agentID   string
		certStore *server.CertStore
	)

	keyPath := filepath.Join(cfg.CertsDir, "agent-key.pem")
	agentKey, err := loadAgentKey(cfg, stateEncErr)
	if err != nil {
		return err
	}

	if !cfg.Registered {
		// First boot: generate key + self-signed cert, CertStore in Bootstrap mode
		selfSigned, err := identity.GenerateSelfSignedCert(agentKey, 24*time.Hour)
		if err != nil {
			return fmt.Errorf("generate self-signed cert: %w", err)
		}
		certStore = server.NewCertStore(selfSigned)
		slog.Info("bootstrap mode — waiting for core to provision mTLS certs")
	} else {
		// Registered: load real certs + agent_id
		certFile := filepath.Join(cfg.CertsDir, "agent-cert.pem")
		caFile := filepath.Join(cfg.CertsDir, "ca-cert.pem")

		tlsCert, err := tls.LoadX509KeyPair(certFile, keyPath)
		if err != nil {
			return fmt.Errorf("load TLS key pair: %w", err)
		}

		caCertPEM, err := os.ReadFile(caFile)
		if err != nil {
			return fmt.Errorf("read CA cert: %w", err)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caCertPEM) {
			return fmt.Errorf("failed to parse CA cert")
		}

		// Create in bootstrap mode and immediately swap to registered
		certStore = server.NewCertStore(tlsCert)
		certStore.Swap(tlsCert, caPool)

		idBytes, err := store.Get("identity", "agent_id")
		if err != nil {
			return fmt.Errorf("load agent ID: %w", err)
		}
		if len(idBytes) == 0 {
			return fmt.Errorf("cert files exist but agent_id is missing from state store — state may be corrupted; remove %s and re-register", cfg.CertsDir)
		}
		agentID = string(idBytes)
		slog.Info("agent ready", "agent_id", agentID)
	}

	// Backup config store: panel-pushed restic repo URL + S3
	// credentials + per-node encryption passphrase. Uses the same
	// state.Encryptor envelope as ACME accounts so credentials at
	// rest survive a host-level disk read without the agent process
	// running.
	var backupStore *backupcfg.Store
	if stateEnc == nil {
		slog.Warn("backupcfg disabled: state encryptor unavailable", "error", stateEncErr)
	} else if bs, openErr := backupcfg.Open(store, stateEnc); openErr != nil {
		slog.Warn("backupcfg disabled: open failed", "error", openErr)
	} else {
		backupStore = bs
	}

	// Backup runner (Phase 2): wraps the restic CLI for the
	// Init/Backup/Restore/Forget RPCs. Built only when the config
	// store is present so a node missing the encryptor key gets
	// FailedPrecondition on Phase 2 RPCs rather than a nil deref.
	// Stage root is the production default; tests pass overrides
	// via the constructor directly.
	var backupRunner *backup.Runner
	if backupStore != nil {
		backupRunner = backup.NewRunner(backupStore, platform.NewRealExecutor(), "").WithTenantCgroupBase(commandCgroupBase)
		wireBackupProgressEvents(backupRunner, eventEmitter)
	}

	// Phase 6 granular restore and snapshot archive RPCs share the same
	// restic credentials as the whole-tenant runner above. The pool caps
	// restores and downloads together at 2 so a burst cannot saturate the
	// node's S3 bandwidth or CPU; job state lives in-memory (operator
	// action, agent-restart tolerant).
	var (
		restoreClient *restore.CLIClient
		restoreJobs   *restore.JobStore
		restorePool   *restore.Pool
	)
	if backupStore != nil {
		restoreClient = restore.NewCLIClient(backupStore, platform.NewRealExecutor())
		restoreJobs = restore.NewJobStore()
		restorePool = restore.NewPool(2)
	}

	// EventService's queue. Runtime events go to the panel through the
	// control channel; this bounded queue only backs the legacy pull RPC.
	eventQueue := state.NewQueue(store)
	if err := eventQueue.Trim(); err != nil {
		return fmt.Errorf("trim legacy event queue: %w", err)
	}

	// Create provisioner registry and register system provisioner.
	// system is opt-out via provisioners.system: "none" — a DNS-only
	// node has no Linux users to manage and the UID allocator would
	// otherwise produce useradd UID 0 collisions. Empty string and
	// "linux" both keep the previous behaviour.
	// Select the per-tenant disk-quota backend for the host filesystem
	// (VFS quota on ext4/xfs, dataset refquota on ZFS). One instance is
	// shared by the system provisioner, host bootstrap, and the usage
	// reporter so all three converge quota state through one mechanism.
	qHomeBase := cfg.Tenants.HomeBase
	if qHomeBase == "" {
		qHomeBase = "/home"
	}
	quotaBackend, qerr := quota.Select(platform.NewRealExecutor(), qHomeBase)
	if qerr != nil {
		slog.Warn("quota backend detection fell back to vfsquota", "error", qerr)
	}
	slog.Info("quota backend selected", "backend", quotaBackend.Name(), "home_base", qHomeBase)

	// Enforce mandatory host prerequisites before provisioners or background
	// certificate renewal can access tenant data.
	// Runtime defs must be loaded before host bootstrap because
	// bootstrap reads each runtime's package list to drive apt-get
	// install. The launcher selection has to come AFTER bootstrap
	// finishes — bootstrap is the thing that puts nsjail on PATH on
	// a fresh host, and a pre-bootstrap LookPath would always miss
	// it on first boot, locking the agent into DirectLauncher until
	// the operator manually restarts. See #16 in fleet ROADMAP.
	// Try the on-disk dir first so operator overrides win. On a
	// fresh host the dir is missing — fall back to the runtime
	// definitions embedded in the agent binary so first-boot
	// ApplyChange calls have a non-empty registry. The embedded set
	// also gets materialised under cfg.Runtimes.DefinitionsDir
	// inside host.Bootstrap so operators can inspect / customise
	// the YAML without redeploying the binary.
	runtimeDefs := runtimeDefinitions(cfg)

	// Host bootstrap — install packages + enable cgroup
	// controllers + create nftables phpanel chain + build nsjail +
	// install wp-cli, in that order, based on what the config +
	// runtime registry require. Idempotent so re-running on an
	// already-prepared box is a no-op. Must run before the launcher
	// selection below so nsjail is on PATH when the agent decides
	// between NsjailLauncher and DirectLauncher.
	// Pre-resolve the agent_id so host.Bootstrap can hand it to the
	// CSM installer without re-opening the bbolt state DB (bbolt holds
	// a process-wide exclusive flock; a second Open from inside
	// Bootstrap would deadlock the goroutine).
	var bootstrapAgentID string
	if raw, gerr := store.Get("identity", "agent_id"); gerr == nil {
		bootstrapAgentID = strings.TrimSpace(string(raw))
	}
	// Host setup also opens Knot configuration transactions. Recover stale
	// managed-zone transactions before it, not only before cluster resume.
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.DNS), "knot") {
		if err := recoverKnotBeforeHostBootstrap(ctx, platform.NewRealExecutor(), store, stateEnc); err != nil {
			slog.Warn("recovering Knot transactions before host bootstrap failed", "error", err)
		}
	}
	if err := checkHostBootstrapResult(ctx, host.Bootstrap(ctx, plat, cfg, runtimeDefs, bootstrapAgentID, quotaBackend)); err != nil {
		return err
	}

	reg := provisioner.NewRegistry()
	if plat != nil && systemEnabled {
		registerAccountProvisioners(reg, cfg, plat, quotaBackend, store)
	}

	// Web provisioner (nginx)
	nginxConfigDir := "/etc/nginx/sites-enabled" // default for dev/macOS
	if plat != nil {
		nginxConfigDir = plat.ConfigPath("nginx") // Debian: /etc/nginx/sites-enabled, RHEL: /etc/nginx/conf.d
	}
	var acmeRenewer *acme.Renewer
	var knotSolver *solver.Knot
	// ACME is built before the DNS cluster applier; this reference hands
	// the applier to the Knot solver and the DNS-01 pre-check once it exists.
	dnsClusterRef := newClusterApplierRef(store)
	// Certificates a panel-driven apply leaves pending go to the reconciler,
	// which issues them outside the panel's call.
	issueQueue := provisioner.NewIssueQueue(256)
	webProvider := strings.ToLower(strings.TrimSpace(cfg.Provisioners.Web))
	var nginxProv *nginx.Provisioner // nil without the nginx provisioner
	if webProvider == "nginx" {
		// Host bootstrap above installs and upgrades nginx. Read the
		// release it left so every TLS vhost enables HTTP/2 in a form
		// that release accepts, including on development hosts where
		// platform detection is unavailable.
		nginx.DetectHTTP2Syntax(ctx, platform.NewRealExecutor(), osStr)
		warnStaticSitesUnavailable(ctx, cfg, platform.NewRealExecutor())
		webProv := nginx.NewProvisioner(nginxConfigDir, cfg.Tenants.SocketDir, cfg.SSL.CertDir, plat).WithSharedRequestZone(cfg.IsStatic())
		// Every nginx -t and reload on the node, whoever runs it, first
		// puts back a static site's rules file that went missing.
		webProv.GuardStaticRules()
		reg.Register(webProv)
		nginxProv = webProv

		sslProv := ssl.NewProvisioner(cfg.SSL.CertDir, nginxConfigDir, cfg.Tenants.SocketDir, plat)
		bundleStore := acme.NewBundleStore(store)
		sslProv.SetBundleStore(bundleStore)
		sslProv.SetIssueQueue(issueQueue)
		// TLS rewrites of static vhosts keep their rules file in place
		// and report reloads to the web provisioner.
		sslProv.SetStaticSites(webProv)
		reg.Register(sslProv)

		// Issue 5: Check ManagesOwnTLS before setting up ACME. The stack
		// is built even without an ACME email: the client reads the
		// effective email on every use and stays idle until one is set
		// locally or pushed with SetFleetConfig.
		switch {
		case webProv.ManagesOwnTLS():
			slog.Info("web server manages own TLS, ACME disabled")
		default:
			// ACME certificate automation
			if stateEnc == nil {
				slog.Warn("ACME disabled: state encryptor unavailable", "error", stateEncErr)
			} else {
				accountStore := acme.NewAccountStore(store, stateEnc)
				acmeClient, err := newACMEClient(accountStore, fleetStore, cfg)
				if err != nil {
					return err
				}
				// Keep the DNS-01 pre-check off the local stub resolver.
				// Through it the check reads /etc/hosts, where the host's
				// own FQDN maps to 127.0.1.1, so a zone that lists this
				// host in its apex NS RRset checks a port nothing serves.
				resolvers, resolverErr := host.UpstreamDNSServers()
				acmeClient = acmeClient.WithRecursiveNameservers(resolvers).
					WithPublisherAddrs(dnsClusterRef.PublisherAddrs)
				if resolverErr != nil {
					slog.Error("ACME DNS-01 disabled: no usable non-stub recursive resolver", "error", resolverErr)
				} else {
					slog.Info("ACME DNS-01 pre-check resolvers", "servers", resolvers)
				}
				// Build DNS providers map
				dnsProviders := make(map[string]solver.DNSProvider)
				if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.DNS), "knot") {
					knotSolver = solver.NewKnot(platform.NewRealExecutor()).WithZoneRoles(dnsClusterRef).
						WithPendingChallenges(solver.NewPendingChallenges(store))
					dnsProviders["knot"] = knotSolver
				}
				if cf, ok := cfg.SSL.ACME.DNSProviders["cloudflare"]; ok && cf.APIToken != "" {
					dnsProviders["cloudflare"] = solver.NewCloudflare(cf.APIToken)
				}

				solverFor := func(ct, dp string, domainRoots map[string]solver.Webroot) challenge.Provider {
					if ct == "dns-01" {
						if p, ok := dnsProviders[dp]; ok {
							return solver.NewDNS01(ctx, p)
						}
					}
					return solver.NewHTTP01(domainRoots)
				}

				// Zone existence checker for DNS-01 safety
				knotExec := platform.NewRealExecutor()
				zoneExists := func(domain string) bool {
					res, err := knotExec.Run(ctx, "knotc", "zone-status", domain+".")
					return err == nil && res.ExitCode == 0
				}

				_, knotDNS := dnsProviders["knot"]
				_, cloudflareDNS := dnsProviders["cloudflare"]
				classifyDomain := acmeDomainClassifier(cfg.SSL.ACME.Challenge, knotDNS, cloudflareDNS, zoneExists)

				renewalWindow := 30 * 24 * time.Hour
				if d, err := time.ParseDuration(cfg.SSL.ACME.RenewalWindow); err == nil {
					renewalWindow = d
				}

				// Issue 4: shared cert write mutex
				certMu := &sync.Mutex{}

				acmeHelper := ssl.NewACMEHelper(ssl.ACMEHelperConfig{
					Issuer:         acmeClient,
					Ready:          acmeClient.Ready,
					BundleStore:    bundleStore,
					CertDir:        cfg.SSL.CertDir,
					ConfigDir:      nginxConfigDir,
					SocketDir:      cfg.Tenants.SocketDir,
					Platform:       plat,
					SolverFor:      solverFor,
					ClassifyDomain: classifyDomain,
					RenewalWindow:  renewalWindow,
					CertMu:         certMu,
					EventEmitter:   eventEmitter, // nil when control channel is disabled; matches the Renewer wiring below
				})
				sslProv.SetACMEHelper(acmeHelper)

				// Start background renewer
				renewalInterval := 12 * time.Hour
				if d, err := time.ParseDuration(cfg.SSL.ACME.RenewalInterval); err == nil {
					renewalInterval = d
				}

				acmeRenewer = acme.NewRenewer(acme.RenewerConfig{
					Issuer:       acmeClient,
					BundleStore:  bundleStore,
					StateStore:   store,
					CertDir:      cfg.SSL.CertDir,
					HomeBase:     cfg.Tenants.HomeBase,
					Interval:     renewalInterval,
					Window:       renewalWindow,
					SolverFor:    solverFor,
					Platform:     plat,         // Issue 3: nginx reload after renewal
					CertMu:       certMu,       // Issue 4: shared cert mutex
					EventEmitter: eventEmitter, // nil when control channel is disabled
				})

				// Host TLS cert: ACME-issued cert for the agent's
				// FQDN, used by postfix + dovecot. Best-effort
				// — if the hostname isn't publicly resolvable yet,
				// the self-signed cert from bootstrap stays in
				// place and the loop retries.
				if shouldManageHostCert(cfg) {
					workers.Go(func(ctx context.Context) {
						runHostCertLoop(ctx, fleetStore.ACMEEmailChanged(), func(ctx context.Context, first bool) {
							if err := host.EnsureHostCert(ctx, cfg, plat, acmeClient); err != nil {
								if first {
									slog.Warn("host cert: initial issuance skipped", "error", err)
								} else {
									slog.Warn("host cert: renewal failed", "error", err)
								}
							}
							// Serve MTA-STS policy hosts on the cert just
							// issued (it carries the mta-sts.<domain> SANs).
							if err := host.EnsureMTASTSServing(ctx, plat); err != nil {
								if first {
									slog.Warn("mta-sts: initial serving setup failed", "error", err)
								} else {
									slog.Warn("mta-sts: serving refresh failed", "error", err)
								}
							}
						})
					})
				}

				if acmeClient.Ready() {
					slog.Info("ACME enabled", "provider", cfg.SSL.ACME.Provider, "email", acmeClient.Email(), "fleet_override", fleetStore.Get().ACMEEmail != "")
				} else {
					slog.Info("ACME idle until an email is configured (set ssl.acme.email locally or push it with SetFleetConfig)", "provider", cfg.SSL.ACME.Provider)
				}
			}
		}
	}

	// DNS provisioner — only if configured
	var dnsSvc agentv1.DNSServiceServer
	var dnsProv *knot.Provisioner
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.DNS), "knot") {
		dnsExec := platform.NewRealExecutor()
		// Until the cluster applier takes over (startup, or after bootstrap
		// on a new node) the enrollment marker guards zone writes.
		dnsProv = knot.NewProvisioner(dnsExec).WithZoneRoles(enrollmentZoneRoles{db: store})
		reg.Register(dnsProv)
		dnsSvc = server.NewDNSService(dnsProv)
	}
	// DNS cluster state. Without the state encryptor the store cannot open;
	// secondary monitoring then stays on and the heartbeat reports blocked.
	var dnsClusterStore *dnscluster.Store
	if dnsProv != nil {
		if st, err := dnscluster.NewStore(store, stateEnc); err != nil {
			slog.Warn("dns cluster state unavailable", "error", err)
		} else {
			dnsClusterStore = st
		}
	}
	dnsSecondaries := dnsSecondaryMonitoring(dnsClusterStore)
	// The applier validates snapshots against this node's id, which a new
	// node only learns at bootstrap, so it is built once the id is known
	// and before the registered gRPC server serves.
	var dnsApplier *dnscluster.Applier
	startDNSClusterApplier := func() error {
		if dnsProv == nil {
			return nil
		}
		prereq := newDNSClusterIdentity(checkDNSPrerequisites).prerequisites
		dnsApplier = newDNSClusterApplier(dnsProv, store, dnsClusterStore, agentID, prereq, nil)
		clusterSvc, ok := dnsSvc.(interface{ WithClusterApplier(server.ClusterApplier) })
		if !ok {
			return errors.New("dns service cannot serve the cluster applier")
		}
		startDNSCluster(workers.Go, dnsApplier, clusterSvc, dnsClusterRef)
		return nil
	}

	// DB provisioner — register configured engines
	dbEngines := make(map[string]platform.Executor)
	for _, engine := range cfg.Provisioners.DB {
		dbEngines[strings.ToLower(strings.TrimSpace(engine))] = platform.NewRealExecutor()
	}
	if len(dbEngines) > 0 {
		var dbOpts []db.Option
		if cfg.DBCluster.IsMember() {
			// Patroni cluster member: the PostgreSQL engine must defer DDL
			// on a replica to streaming replication.
			dbOpts = append(dbOpts, db.WithPostgreSQLLeaderGuard())
		}
		dbProv := db.NewProvisioner(dbEngines, dbOpts...)
		reg.Register(dbProv)
	}

	// Shared-database manager — supports InstallApp with shared_database=true.
	// Requires both a MariaDB executor and a working encryptor. When either is
	// absent the manager is nil and the handler degrades gracefully to a
	// business-failure response (no panic, no partial state).
	var sharedDBMgr *apps.SharedDBManager
	if mariadbExec, ok := dbEngines["mariadb"]; ok {
		if stateEnc == nil {
			slog.Warn("shared database manager disabled: state encryptor unavailable", "error", stateEncErr)
		} else {
			ensureSharedDB := func(ctx context.Context, tenantID string, creds apps.SharedDBCreds) error {
				return apps.EnsureSharedDatabase(ctx, store, mariadbExec, tenantID, creds)
			}
			sharedDBMgr = apps.NewSharedDBManager(store, stateEnc, ensureSharedDB, apps.WithHost("localhost"))
		}
	}

	// Mail provisioner — only if configured. The instance is also
	// captured for the MailService gRPC handler so the panel can
	// look up DKIM records for DNS auto-config.
	var mailProv *mail.Provisioner
	var mailExec platform.Executor
	if cfg.Provisioners.Mail.SMTP != "" || cfg.Provisioners.Mail.IMAP != "" {
		mailDataDir := "/etc/phpanel/mail"
		mailExec = platform.NewRealExecutor()
		var mailOpts []mail.Option
		if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.Spam), "rspamd") {
			mailOpts = append(mailOpts, mail.WithRatelimitConfig(
				"/etc/rspamd/local.d/ratelimit.conf",
				cfg.Provisioners.Mail.OutboundRateLimitPerHour,
				cfg.Provisioners.Mail.OutboundRateLimitBurst,
			))
			mailOpts = append(mailOpts, mail.WithSpamSettingsConfig(
				"/etc/rspamd/local.d/settings.conf",
			))
		}
		if eventEmitter != nil {
			mailOpts = append(mailOpts, mail.WithEventEmitter(mailWarningEmitter{emitter: eventEmitter}))
		}
		// Mailbox imports write as the mailbox owner, so the kernel
		// enforces the tenant's quota on them.
		archiveWorker, err := files.NewWorkerClient()
		if err != nil {
			return fmt.Errorf("mailbox import worker: %w", err)
		}
		mailOpts = append(mailOpts, mail.WithArchiveWorker(archiveWorker.ImportMaildir))
		mailProv = mail.NewProvisioner(mailExec, mailDataDir, mailOpts...)
		reg.Register(mailProv)
	}

	// Phase 6 mail home unification: once Dovecot + Postfix carry the
	// new per-tenant uid/gid/home config from bootstrap, walk persisted
	// tenant identities and migrate any tenant whose Maildir still lives
	// under /var/mail/vhosts. Idempotent: tenants already on the new
	// layout no-op.
	if cfg.Provisioners.Mail.SMTP != "" || cfg.Provisioners.Mail.IMAP != "" {
		runMaildirMigration(ctx, store, plat)
	}

	// Runtime provisioner — register only after bootstrap so the
	// nsjail check sees the freshly-built binary. The gRPC server gets
	// rtProv as the SetRuntimes RPC reloader.
	rtProv, err := registerRuntimes(ctx, reg, cfg, plat, runtimeDefs, store, eventEmitter)
	if err != nil {
		return err
	}

	// Create orchestrator
	orch := newOrchestrator(reg, cfg, store, systemEnabled)

	// File service
	fileWorker, err := files.NewWorkerClient()
	if err != nil {
		return fmt.Errorf("create file worker client: %w", err)
	}
	fileSvc := files.NewService(files.NewTenantResolver(store, cfg.Tenants.HomeBase), fileWorker).WithStaticProfile(cfg.IsStatic())
	if cfg.Tenants.StaticReleaseRoot != "" {
		fileSvc.WithMutationLocks(store.TenantLocks())
	}

	// Log service
	logResolver := &logTenantResolver{fileResolver: files.NewTenantResolver(store, cfg.Tenants.HomeBase)}
	logSvc := logs.NewService(logResolver, domlogs.DefaultBaseDir)

	// Update service
	updateSvc := update.NewService(cfg.Updates.GPGKey).WithEnrollment(clusterEnrollment(store)).WithProfile(nodeProfileReader(configPath, store))

	// Prometheus metrics collector
	promCollector := metrics.NewCollector(agentID, hostname, osStr, version)

	// Bootstrap, Alert, and Event services
	bootstrapDone := make(chan struct{})
	var alertProviders []server.AlertProvider
	if acmeRenewer != nil {
		alertProviders = append(alertProviders, func() []*agentv1.AlertDetail {
			var alerts []*agentv1.AlertDetail
			for _, a := range acmeRenewer.DrainAlerts() {
				alerts = append(alerts, &agentv1.AlertDetail{
					Source:   a.Source,
					Message:  a.Message,
					Severity: agentv1.Severity_SEVERITY_WARNING,
				})
			}
			return alerts
		})
	}
	if dnsProv != nil {
		alertProviders = append(alertProviders, dnsZoneAlertProvider(dnsProv.ZoneHealth, dnsSecondaries))
	}

	bootstrapSvc := server.NewBootstrapService(server.BootstrapDeps{
		Token:             cfg.Bootstrap.Token,
		CoreCAFingerprint: cfg.Bootstrap.CoreCAFingerprint,
		CertsDir:          cfg.CertsDir,
		ConfigPath:        configPath,
		AgentKey:          agentKey,
		Hostname:          hostname,
		OS:                osStr,
		Store:             store,
		CertStore:         certStore,
		OnFinalize:        func() { close(bootstrapDone) },
	})
	alertSvc := server.NewAlertService(alertProviders)
	eventSvc := server.NewEventService(eventQueue)

	// Start gRPC server
	dbSvc := databases.NewService(store).WithTenantCgroupBase(commandCgroupBase)
	var mailSvc agentv1.MailServiceServer
	if mailProv != nil {
		mailSvc = server.NewMailService(mailProv, mailExec, store)
	}
	davSvc := snapshot.New(store, snapshot.NewStateMailboxOwner(store), snapshotDraftIndexer(cfg))
	// Single backend instance shared between the HTTP DAV listener and
	// the mTLS-gated AgentWebmailImportService so concurrent runtime
	// CardDAV writes and Phase 7-B import writes serialise through the
	// same in-process mutex.
	davBackend := newDAVBackend(eventEmitter)
	var draftMgr *draftimap.Manager
	if cfg.DAV.Draft.Enabled {
		mgr, err := buildDraftIMAPManager(ctx, cfg, store, stateEnc, eventEmitter)
		if err != nil {
			if draftBackendUnavailable(err) {
				slog.Warn("webmail import: draft manager unavailable; ImportDraft will return FailedPrecondition", "error", err)
			} else {
				return fmt.Errorf("build draft IMAP manager for import service: %w", err)
			}
		} else {
			draftMgr = mgr
		}
	}
	importSvc, err := newWebmailImportService(store, davBackend, eventEmitter, draftMgr)
	if err != nil {
		return fmt.Errorf("build webmail import service: %w", err)
	}
	// Cluster bootstrap (Patroni/etcd HA) — only a cluster member runs the
	// agent-driven bootstrap provisioner; standalone nodes leave it nil.
	var clusterBootstrapSvc agentv1.ClusterBootstrapServiceServer
	if cfg.DBCluster.IsMember() && plat != nil {
		etcdProv := etcd.New(plat, platform.NewRealExecutor(), store, etcd.Paths{}, etcd.WithLogger(slog.Default()))
		patroniProv := patroni.New(plat, platform.NewRealExecutor(), store, patroni.Paths{}, patroni.WithLogger(slog.Default()))
		haproxyProv := haproxy.New(plat, platform.NewRealExecutor(), store, haproxy.Paths{}, haproxy.WithLogger(slog.Default()))
		keepalivedProv := keepalived.New(plat, platform.NewRealExecutor(), store, keepalived.Paths{}, keepalived.WithLogger(slog.Default()))
		clusterBootstrapSvc = server.NewClusterBootstrapService(etcdProv, patroniProv, slog.Default(),
			server.WithHAProxyBootstrapper(haproxyProv),
			server.WithKeepalivedBootstrapper(keepalivedProv))
	}
	// Migration service (cPanel account import). Built after the database
	// service and the mail provisioner because it applies a staged backup
	// through both; a node with mail disabled gets a nil mailbox importer and
	// reports every mailbox as one it could not take. Document roots go
	// through the same file worker the file manager uses, so they are
	// extracted as the tenant rather than as this process.
	migrationSvc := migration.NewService(migration.Deps{
		StagingRoot: cfg.Tenants.MigrationStagingRoot,
		Logger:      slog.Default(),
		Tenants:     migration.NewTenantLookup(files.NewTenantResolver(store, cfg.Tenants.HomeBase)),
		Docroots:    migration.NewDocrootExtractor(fileWorker),
		Databases:   migration.NewDatabaseImporter(dbSvc),
		Mailboxes:   migration.NewMailboxImporter(mailProv, store),
	})
	// Staging slots live in memory only, so this restart has just orphaned
	// every slot the previous process held. The sweeper reclaims those on
	// entry and expired ones from then on; without it a node keeps whole
	// account backups after a job dies.
	workers.Go(func(ctx context.Context) { migrationSvc.RunStagingSweeper(ctx, migration.StagingSweepInterval) })

	// CSMService reaches CSM's loopback web API with the token host
	// bootstrap generates; it answers FailedPrecondition when CSM is off.
	csmSvc := csmapi.NewService(csmapi.Options{
		Enabled:   cfg.Provisioners.Security.CSMEnabled(),
		Port:      cfg.Provisioners.Security.CSMConfig.WebUIListenPort(),
		TokenPath: host.CSMWebUIAdminTokenPath,
	})
	svc := &server.Services{File: fileSvc, Log: logSvc, Update: updateSvc, DNS: dnsSvc, Database: dbSvc, Mail: mailSvc, DAV: davSvc, WebmailImport: importSvc, ClusterBootstrap: clusterBootstrapSvc, Migration: migrationSvc, CSM: csmSvc}
	if nginxProv != nil {
		svc.Site = startStaticSites(workers, cfg, store, nginxProv, fileWorker, issueQueue, quotaBackend)
		svc.Cache = server.NewCacheService(store, nginxProv)
	}

	// App store and engine — wired into both ProvisioningService (SetApps) and
	// AppInstallerService (InstallApp). Constructed once and reused across the
	// bootstrap-restart call below.
	appStore := apps.NewStore(cfg.Apps.Dir)
	appEngine := &apps.Engine{
		HTTP:       &http.Client{Timeout: 10 * time.Minute},
		CacheDir:   cfg.Apps.CacheDir,
		Launcher:   appLauncher{},
		RedisProbe: apps.DefaultRedisProbe,
	}

	// Redis ACL manager — provisions a per-tenant ACL user on each install so
	// tenants can only access their own key namespace. Only wired when Redis is
	// enabled; when disabled the manager is nil and the engine skips ACL setup.
	if cfg.Apps.Redis.Enabled {
		wireRedisACL(appEngine, cfg.Apps.Redis, store, stateEnc, stateEncErr)
		workers.Go(func(ctx context.Context) {
			apps.KeepRedisLoginsCurrent(ctx, adminRedisConfig(cfg.Apps.Redis), 5*time.Minute)
		})
		workers.Go(func(ctx context.Context) {
			apps.RetryRedisCleanup(ctx, store, adminRedisConfig(cfg.Apps.Redis), 5*time.Minute)
		})

		// Warn loudly if per-tenant ACL isolation is active but the agent has no
		// admin credentials configured. In that case it is using the shared
		// 'default' Redis user, which is almost certainly unauthenticated (nopass).
		// A tenant can bypass the per-tenant ACL by connecting as 'default'
		// directly — the ACL boundary is meaningless until 'default' is locked down.
		if cfg.Apps.Redis.ACLAdminPassword == "" && cfg.Apps.Redis.Password == "" {
			slog.Warn("Redis per-tenant ACL isolation enabled but no admin credentials configured: the agent is using the shared 'default' user, which is likely unauthenticated (nopass) — tenants can bypass per-tenant ACLs by connecting as 'default'. Lock down Redis (set requirepass or 'ACL SETUSER default off') and configure apps.redis.acl_admin_user/acl_admin_password. See docs.")
		}
	}

	// Wire the per-tenant Redis quota gate. Redis is offered only when the
	// probe succeeds AND the tenant has a quota > 0 stored in state.
	appEngine.RedisQuota = store.GetRedisQuota

	// Commands an earlier agent process left running have no one to wait
	// for or bound them; no tenant command has started in this one yet.
	if err := tenantcmd.SweepCommandCgroups(commandCgroupBase); err != nil {
		return fmt.Errorf("clean up leftover tenant command cgroups: %w", err)
	}
	if cfg.Registered {
		if err := startDNSAndRenewal(ctx, startDNSClusterApplier, workers.Go, acmeRenewer, knotSolver); err != nil {
			return err
		}
	}
	serverOpts := grpcServerOptions(ctx, cfg, store, commandCgroupBase)
	srv := server.NewWithCertStore(server.Info{
		AgentID: agentID, Hostname: hostname, OS: osStr, Version: version,
	}, certStore, orch, store, idempotency, svc, bootstrapSvc, alertSvc, eventSvc, plat, cfg.Tenants.HomeBase, appStore, appEngine, sharedDBMgr, fleetStore, runtimeReloader(rtProv), backupStore, backupRunner, restoreClient, restoreJobs, restorePool,
		serverOpts...,
	)

	lis, err := net.Listen("tcp", cfg.Server.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}

	startGRPC := func(srv *grpc.Server, lis net.Listener) {
		workers.Go(func(ctx context.Context) {
			slog.Info("gRPC server starting", "address", cfg.Server.Listen)
			if err := serveGRPC(ctx, srv, lis, 30*time.Second); err != nil {
				slog.Error("gRPC server error", "error", err)
			}
		})
	}
	startGRPC(srv.Server, lis)

	// If in bootstrap mode, wait for core to complete registration
	if !cfg.Registered {
		slog.Info("awaiting bootstrap from core", "address", cfg.Server.Listen)
		select {
		case <-bootstrapDone:
			idBytes, _ := store.Get("identity", "agent_id")
			agentID = string(idBytes)
			promCollector = metrics.NewCollector(agentID, hostname, osStr, version)
			slog.Info("bootstrap complete", "agent_id", agentID)

			// Force-close bootstrap connections, restart with mTLS
			srv.GracefulStop()
			if err := startDNSAndRenewal(ctx, startDNSClusterApplier, workers.Go, acmeRenewer, knotSolver); err != nil {
				return err
			}
			srv = server.NewWithCertStore(server.Info{
				AgentID: agentID, Hostname: hostname, OS: osStr, Version: version,
			}, certStore, orch, store, idempotency, svc, bootstrapSvc, alertSvc, eventSvc, plat, cfg.Tenants.HomeBase, appStore, appEngine, sharedDBMgr, fleetStore, runtimeReloader(rtProv), backupStore, backupRunner, restoreClient, restoreJobs, restorePool,
				serverOpts...,
			)
			lis, err = net.Listen("tcp", cfg.Server.Listen)
			if err != nil {
				return fmt.Errorf("re-listen: %w", err)
			}
			startGRPC(srv.Server, lis)
		case <-ctx.Done():
			return nil
		}
	}

	if cfg.DAV.Enabled {
		if err := startDAVListener(workers, cfg, store, stateEnc, eventEmitter, davBackend, draftMgr); err != nil {
			return err
		}
	}

	// Start Prometheus metrics server
	workers.Go(func(ctx context.Context) {
		if err := metrics.ListenAndServe(ctx, cfg.Metrics.Listen, certStore, promCollector); err != nil {
			slog.Error("metrics server error", "error", err)
		}
	})

	// Start the agent→panel control channel (heartbeats + events) if
	// configured. The emitter was built earlier so ACME and other
	// subsystems can already emit into the outbox; the drain side of
	// the pipeline starts here once the panel connection exists.
	if cfg.Control.Enabled {
		// Re-probed on every beat: host bootstrap and SetRuntimes change
		// which runtime versions this node can launch.
		runtimeCaps := func() []string {
			if rtProv == nil || plat == nil {
				return nil
			}
			defs := rtProv.Definitions()
			caps := installedRuntimeCapabilities(defs, plat.String(), plat.ID(), isExecutableFile)
			// After the runtime tokens: a panel that truncates a long
			// list keeps the ones that gate tenant choices.
			return append(caps, installedPHPExtensionCapabilities(defs, caps, plat.ID(), phpConfRoot)...)
		}
		var dnsIdentity control.DNSClusterIdentityProvider
		if dnsApplier != nil {
			dnsIdentity = dnsApplier.Identity
		}
		platformID := ""
		if plat != nil {
			platformID = plat.ID()
		}
		if err := startControlChannel(workers, cfg, certStore, agentID, store, startedAt, eventEmitter, runtimeCaps, dnsIdentity, platformID); err != nil {
			return fmt.Errorf("start control channel: %w", err)
		}
	}

	// Background drift reconciler. Periodically re-applies stored
	// desired state to correct hand-edits and other external drift,
	// emitting drift_fixed / reconcile_failed events into the
	// control channel when something changes. Interval is validated
	// at config load time.
	reconcileInterval, err := time.ParseDuration(cfg.Reconciliation.Interval)
	if err != nil {
		return fmt.Errorf("unreachable: reconciliation.interval validated but parse failed: %w", err)
	}
	// Adapter decouples reconciler from *control.Emitter nil-handling;
	// eventEmitter is nil when the control channel is disabled.
	var reconcilerEmitter reconciler.EventEmitter
	if eventEmitter != nil {
		reconcilerEmitter = eventEmitter
	}
	rec, err := reconciler.New(orch, store, reconcileInterval, reconcilerEmitter)
	if err != nil {
		return fmt.Errorf("build reconciler: %w", err)
	}
	rec.SetIssueQueue(issueQueue)
	if cfg.IsStatic() {
		rec.ObserveFullPass(func(accounts, failed int, duration time.Duration) {
			slog.Info("static node reconcile complete", "accounts", accounts, "failed", failed, "elapsed_ms", duration.Milliseconds())
		})
	}
	addHostChecks(rec, cfg, plat)
	workers.Go(rec.Run)

	// Per-tenant disk-usage reporter. Runs `repquota -u` every 30
	// minutes and emits a `tenant_usage` event for each tenant the
	// agent currently manages. Skipped when the control channel is
	// disabled (no panel to report to) or on platforms that cannot
	// verify persisted tenant identities against Unix accounts.
	if eventEmitter != nil && plat != nil {
		tenantVerifier, ok := plat.(usage.TenantVerifier)
		if !ok {
			slog.Warn("usage reporter disabled: platform cannot verify tenant identities")
		} else {
			usageReporter, err := usage.NewReporter(quotaBackend, store, eventEmitter, tenantVerifier)
			if err != nil {
				slog.Warn("usage reporter disabled", "error", err)
			} else {
				workers.Go(usageReporter.Run)
				slog.Info("disk usage reporter started", "interval", usageReporter.Interval)
			}
		}
	}

	// Per-tenant bandwidth reporter. Tails the per-tenant
	// bandwidth.log written by every nginx vhost
	// (phpanel_usage log_format → "<msec>|<bytes_sent>"), aggregates
	// month-bucketed totals, and emits a `tenant_usage` event with
	// `bandwidth_used_mb` in metadata. Persisted offset + first-64-
	// byte fingerprint survive process restarts and detect
	// rotation; monthly accumulator resets on the first tick of
	// each new UTC month.
	if eventEmitter != nil && cfg.Provisioners.Web == "nginx" {
		bandwidthReporter, err := usage.NewBandwidthReporter(store, domlogs.DefaultBaseDir, eventEmitter)
		if err != nil {
			slog.Warn("bandwidth reporter disabled", "error", err)
		} else {
			workers.Go(bandwidthReporter.Run)
			slog.Info("bandwidth reporter started", "interval", bandwidthReporter.Interval)
		}
	}

	// Per-tenant CPU + concurrent-process reporter. Reads each
	// tenant's cgroup v2 `cpu.stat` (usage_usec) and `cgroup.procs`
	// every 5 minutes, computes %-of-one-core utilisation since
	// the last persisted sample, and emits `tenant_usage` events
	// carrying `cpu_pct_5min` + `concurrent_procs`. Skipped when
	// the system provisioner is disabled (no per-tenant cgroup
	// hierarchy exists then).
	if eventEmitter != nil && cfg.Provisioners.System != "none" {
		cpuReporter, err := usage.NewCPUReporter(store, tenantCgroupBase, eventEmitter)
		if err != nil {
			slog.Warn("cpu reporter disabled", "error", err)
		} else {
			workers.Go(cpuReporter.Run)
			slog.Info("cpu reporter started", "interval", cpuReporter.Interval)
		}

		// Per-tenant memory reporter. Reads each tenant's cgroup v2
		// `memory.current` (+ `memory.max`) and emits `tenant_usage`
		// events carrying `memory_used_mb` + `memory_limit_mb`, so the
		// panel's resource view shows live memory alongside CPU.
		memReporter, err := usage.NewMemoryReporter(store, tenantCgroupBase, eventEmitter)
		if err != nil {
			slog.Warn("memory reporter disabled", "error", err)
		} else {
			workers.Go(memReporter.Run)
			slog.Info("memory reporter started", "interval", memReporter.Interval)
		}
	}

	// Per-tenant Redis usage reporter. Every 5 minutes it measures each
	// tenant's footprint on the shared Redis (scanning that tenant's own
	// "ph_<tag>_*" glob as the admin user), emits `redis_used_mb`, and
	// evicts the coldest keys when the footprint exceeds the tenant's quota.
	// Gated on Redis being enabled — there is no instance to scan otherwise.
	if eventEmitter != nil && cfg.Apps.Redis.Enabled {
		redisReporter := usage.NewRedisReporter(store, adminRedisConfig(cfg.Apps.Redis), eventEmitter)
		workers.Go(redisReporter.Run)
		slog.Info("redis usage reporter started", "interval", redisReporter.Interval)
	}

	// Per-tenant error-log reporter. Walks every nginx vhost
	// error log under the root-owned domlogs dir plus the php-fpm
	// error log under <home>/<user>/logs/, counts new lines since
	// the last persisted offset, and
	// emits `tenant_usage` events with `error_count_5min`. Same
	// offset + fingerprint pattern as bandwidth so rotation is
	// detected. First-tick emit is suppressed so existing log
	// content doesn't show up as a giant "new errors" spike.
	if eventEmitter != nil && cfg.Provisioners.Web == "nginx" {
		errorReporter, err := usage.NewErrorReporter(store, cfg.Tenants.HomeBase, domlogs.DefaultBaseDir, eventEmitter)
		if err != nil {
			slog.Warn("error reporter disabled", "error", err)
		} else {
			workers.Go(errorReporter.Run)
			slog.Info("error reporter started", "interval", errorReporter.Interval)
		}
	}

	// Per-mailbox usage reporter. Runs `doveadm quota get -A`
	// every 10 minutes and emits one mailbox_usage event per
	// mailbox with quota set. Skipped when the mail provisioner
	// isn't enabled (no dovecot to query).
	if eventEmitter != nil && plat != nil && cfg.Provisioners.Mail.IMAP != "" {
		mailboxReporter, err := usage.NewMailboxReporter(platform.NewRealExecutor(), eventEmitter)
		if err != nil {
			slog.Warn("mailbox reporter disabled", "error", err)
		} else {
			workers.Go(mailboxReporter.Run)
			slog.Info("mailbox reporter started", "interval", mailboxReporter.Interval)
		}
	}

	// Mail operations reporter. Samples Postfix queue depth and
	// rspamd action counters every 5 minutes and emits host-level
	// mail_queue_metrics/rspamd_metrics events into the normal
	// control-channel event stream.
	if eventEmitter != nil && cfg.Provisioners.Mail.IMAP != "" {
		mailOpsReporter, err := usage.NewMailOpsReporter(platform.NewRealExecutor(), eventEmitter)
		if err != nil {
			slog.Warn("mail ops reporter disabled", "error", err)
		} else {
			workers.Go(mailOpsReporter.Run)
			slog.Info("mail ops reporter started", "interval", mailOpsReporter.Interval)
		}
	}

	// Host service health reporter. Samples only units implied by
	// enabled provisioners, emits a startup baseline, then emits
	// service_up/service_down only on state transitions. The panel's
	// node_events feed becomes the durable service-health history and
	// alert rules can link operators to the service runbook.
	if eventEmitter != nil && plat != nil {
		units := configuredServiceHealthUnits(cfg, plat.ID())
		if len(units) > 0 {
			serviceHealthReporter, err := usage.NewServiceHealthReporter(platform.NewRealExecutor(), units, eventEmitter)
			if err != nil {
				slog.Warn("service health reporter disabled", "error", err)
			} else {
				interval, err := serviceHealthInterval(cfg.Observability.HealthCheckInterval)
				if err != nil {
					return fmt.Errorf("invalid observability.health_check_interval %q: %w", cfg.Observability.HealthCheckInterval, err)
				}
				serviceHealthReporter.Interval = interval
				workers.Go(serviceHealthReporter.Run)
				slog.Info("service health reporter started", "interval", serviceHealthReporter.Interval, "units", len(units))
			}
		}
	}

	// Secondary zone expiry. A zone that nears its SOA expire means
	// transfers from the primary are failing; the panel alerts on the
	// latest dns_zone_expiring / dns_zone_ok per zone. Same cadence as
	// service health. Runs on every DNS node and polls Knot only while the
	// node has secondaries, so enrollment needs no restart.
	if eventEmitter != nil && dnsProv != nil {
		zoneReporter, err := usage.NewZoneExpiryReporter(dnsProv.ZoneHealth, store, eventEmitter)
		if err != nil {
			return fmt.Errorf("build zone expiry reporter: %w", err)
		}
		zoneReporter.Active = dnsSecondaries
		interval, err := serviceHealthInterval(cfg.Observability.HealthCheckInterval)
		if err != nil {
			return fmt.Errorf("invalid observability.health_check_interval %q: %w", cfg.Observability.HealthCheckInterval, err)
		}
		zoneReporter.Interval = interval
		workers.Go(zoneReporter.Run)
		slog.Info("zone expiry reporter started", "interval", zoneReporter.Interval)
	}

	// Soft per-tenant I/O throttle (eBPF meter + cgroup v2 freezer).
	// Default-off and Linux-only; the interim control for ZFS hosts where
	// cgroup io.max cannot throttle disk I/O. Budgets are resolved from
	// desired state every window, and no tenant is ever left frozen on exit.
	// On a kernel/platform without eBPF or the freezer, NewService returns an
	// error and the throttle stays disabled rather than failing the agent.
	if cfg.Runtimes.IOThrottle.Enabled {
		throttleCfg := iothrottle.Config{
			Enabled:     true,
			Window:      cfg.Runtimes.IOThrottle.Window,
			MaxFreeze:   cfg.Runtimes.IOThrottle.MaxFreeze,
			MaxFraction: cfg.Runtimes.IOThrottle.MaxFraction,
		}
		if err := throttleCfg.Validate(); err != nil {
			return fmt.Errorf("invalid runtimes.io_throttle config: %w", err)
		}
		budgets := func() []iothrottle.TenantInfo {
			ds, err := orchestrator.LoadDesiredState(store)
			if err != nil || ds == nil {
				return nil
			}
			out := make([]iothrottle.TenantInfo, 0, len(ds.Tenants))
			for _, t := range ds.Tenants {
				if t.Limits == nil {
					continue
				}
				out = append(out, iothrottle.TenantInfo{
					Username: t.Username,
					ReadBPS:  t.Limits.IoReadBps,
					WriteBPS: t.Limits.IoWriteBps,
				})
			}
			return out
		}
		throttle, err := iothrottle.NewService(throttleCfg, iothrottle.DefaultCgroupBase, budgets, slog.Default())
		if err != nil {
			slog.Warn("soft I/O throttle disabled", "error", err)
		} else {
			workers.Go(func(ctx context.Context) {
				throttle.Run(ctx)
				if err := throttle.Close(); err != nil {
					slog.Warn("soft I/O throttle close failed", "error", err)
				}
			})
			slog.Info("soft I/O throttle started",
				"window", throttleCfg.Window, "max_freeze", throttleCfg.MaxFreeze)
		}
	}

	// Update reconciler. Reads the panel-pushed version pin from
	// fleetcfg every hour; on mismatch with the build-time
	// runningVersion, runs the platform's package manager
	// (apt-get on Debian/Ubuntu, dnf on AlmaLinux) to install
	// the pinned version. Skipped when no platform is detected
	// (macOS dev) — the reconciler logs at warn but doesn't error
	// out the agent.
	if fleetStore != nil {
		updateReconciler, err := update.NewReconciler(fleetStore, plat, eventEmitter, version, "phpanel-agent",
			func() bool { return host.PhpanelPackageSourceConfigured(plat) })
		if err != nil {
			slog.Warn("update reconciler disabled", "error", err)
		} else {
			updateReconciler.WithEnrollment(clusterEnrollment(store)).WithProfile(nodeProfileReader(configPath, store))
			workers.Go(updateReconciler.Run)
			slog.Info("update reconciler started", "interval", updateReconciler.Interval, "running_version", version)
		}
	}

	<-ctx.Done()
	slog.Info("shutting down")
	return nil
}

// stateKeyUnavailableEvent is the control-channel event that tells the
// panel this agent cannot read the secrets sealed in its state store.
const stateKeyUnavailableEvent = "state_key_unavailable"

// errStateEncryptorUnavailable marks a feature that needs the state
// encryptor on a node where openStateEncryptor failed.
var errStateEncryptorUnavailable = errors.New("state encryptor unavailable")

// waitForLegacyMigration leaves the process alive without starting identity
// services. An unsuccessful exit would trigger systemd's automatic rollback,
// whose older binary could replace the identity key before migration succeeds.
// Cancellation exits run successfully; repair in place is retried automatically.
func waitForLegacyMigration(ctx context.Context, open func() (*state.Encryptor, error)) (*state.Encryptor, error) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			enc, err := open()
			if !errors.Is(err, state.ErrLegacyMigrationPending) {
				return enc, err
			}
		}
	}
}

// loadAgentKey gates all identity setup (and therefore the later renewer) on
// a completed legacy migration. Continuing after a transient migration error
// would let bootstrap or renewal destroy the only remaining wrapping key.
func loadAgentKey(cfg *config.Config, stateEncErr error) (*ecdsa.PrivateKey, error) {
	if errors.Is(stateEncErr, state.ErrLegacyMigrationPending) {
		return nil, fmt.Errorf("cannot start identity services until state key migration succeeds: %w", stateEncErr)
	}
	keyPath := filepath.Join(cfg.CertsDir, "agent-key.pem")
	if cfg.Registered {
		key, err := identity.LoadKey(keyPath)
		if err != nil {
			return nil, fmt.Errorf("load agent key: %w", err)
		}
		return key, nil
	}
	if err := os.MkdirAll(cfg.CertsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create certs dir: %w", err)
	}
	key, err := identity.GenerateAndSaveKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("generate agent key: %w", err)
	}
	return key, nil
}

// openStateEncryptor builds the encryptor for every secret the agent seals
// in its state store. run hands the successful result to each consumer.
// After migration, failures keep the agent running with those consumers off:
// tenants already provisioned do not need the sealed secrets, while a
// failed start would loop under systemd and trip the rollback unit without
// making the data key readable. Errors are logged and the initial failure is
// queued for the panel. Legacy migration failures instead
// pause startup in waitForLegacyMigration, preserving the identity for recovery.
func openStateEncryptor(store *state.Store, cfg *config.Config, eventEmitter *control.Emitter) (*state.Encryptor, error) {
	enc, err := state.NewEncryptor(store, state.AgentKeyFiles(cfg.State.KeyPath, cfg.CertsDir))
	if err == nil {
		return enc, nil
	}
	slog.Error("state encryptor unavailable: ACME, backups, shared databases, Redis for app installs and webmail drafts are disabled", "error", err)
	if eventEmitter != nil {
		eventEmitter.Emit(control.Event{
			Type:     stateKeyUnavailableEvent,
			Severity: "error",
			Message:  err.Error(),
		})
	}
	return nil, err
}

// draftBackendUnavailable reports whether a draft IMAP build error leaves
// the draft path unavailable (ImportDraft returns FailedPrecondition and
// the DAV route answers 503) instead of failing startup: Dovecot is
// absent, or the state encryptor that seals the master credential is.
func draftBackendUnavailable(err error) bool {
	return errors.Is(err, mail.ErrDovecotUnavailable) || errors.Is(err, errStateEncryptorUnavailable)
}

// newACMEClient builds the ACME client with its account email read on every
// use: the panel-pushed fleet value wins and agent.yaml's ssl.acme.email is
// the fallback. A SetFleetConfig push therefore applies without a restart,
// and tenant issuance, renewal and the host cert all use the same address.
// Provider "custom" reads its CA bundle here, once, at start.
func newACMEClient(accounts *acme.AccountStore, fleet *fleetcfg.Store, cfg *config.Config) (*acme.Client, error) {
	client := acme.NewClient(accounts, "", cfg.SSL.ACME.Provider)
	if cfg.SSL.ACME.IsCustomProvider() {
		var roots *x509.CertPool
		if cfg.SSL.ACME.CABundle != "" {
			var err error
			if roots, err = acme.LoadCARoots(cfg.SSL.ACME.CABundle); err != nil {
				return nil, fmt.Errorf("ssl.acme.ca_bundle: %w", err)
			}
		}
		client = acme.NewCustomClient(accounts, "", cfg.SSL.ACME.DirectoryURL, roots)
	}
	return client.WithEmailSource(func() string {
		return fleet.EffectiveACMEEmail(cfg.SSL.ACME.Email)
	}), nil
}

const (
	// hostCertStartDelay lets nginx, Postfix and Dovecot finish starting
	// before the first issuance reloads them with the new cert.
	hostCertStartDelay = 15 * time.Second
	hostCertInterval   = 6 * time.Hour
)

// runHostCertLoop calls refresh once after hostCertStartDelay, then every
// hostCertInterval and whenever the fleet ACME email changes, so a node that
// started without an email gets its host cert as soon as the panel pushes
// one. first is true only for the initial call.
func runHostCertLoop(ctx context.Context, emailChanged <-chan struct{}, refresh func(ctx context.Context, first bool)) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(hostCertStartDelay):
	}
	refresh(ctx, true)
	tick := time.NewTicker(hostCertInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-emailChanged:
		}
		refresh(ctx, false)
	}
}

func shouldManageHostCert(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if strings.TrimSpace(cfg.Provisioners.Mail.SMTP) != "" || strings.TrimSpace(cfg.Provisioners.Mail.IMAP) != "" {
		return true
	}
	return host.DAVUsesManagedHostCert(cfg)
}

func startDAVListener(workers *agentWorkers, cfg *config.Config, st *state.Store, enc *state.Encryptor, eventEmitter *control.Emitter, davBackend *backend.Backend, draftMgr *draftimap.Manager) error {
	ctx := workers.ctx
	davCert, err := listener.NewReloadingCert(cfg.DAV.CertFile, cfg.DAV.KeyFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// First boot: the host certificate is issued after startup, and one
		// that cannot be issued yet must not stop the whole agent.
		slog.Warn("DAV listener starting before its TLS certificate exists; handshakes fail until it is issued",
			"cert_file", cfg.DAV.CertFile)
		davCert = listener.NewPendingReloadingCert(cfg.DAV.CertFile, cfg.DAV.KeyFile)
	case err != nil:
		return fmt.Errorf("load DAV TLS certificate: %w", err)
	}
	agentSecret, err := os.ReadFile(filepath.Join(cfg.CertsDir, "agent-key.pem"))
	if err != nil {
		return fmt.Errorf("read DAV credential-cache secret: %w", err)
	}
	cache, err := listener.NewCredentialCache(agentSecret, 5*time.Minute, 30*time.Minute)
	if err != nil {
		return fmt.Errorf("build DAV credential cache: %w", err)
	}
	extraRoutes, err := buildDAVExtraRoutes(ctx, cfg, st, enc, eventEmitter, draftMgr, buildDraftHTTPHandler)
	if err != nil {
		return err
	}
	davServer, err := listener.NewServer(
		listener.Config{
			Addr: cfg.DAV.Listen,
			TLSConfig: &tls.Config{
				GetCertificate: davCert.GetCertificate,
				MinVersion:     tls.VersionTLS13,
			},
			ExtraRoutes: extraRoutes,
		},
		davBackend,
		listener.NewDovecotAuthVerifier(listener.DefaultDovecotAuthSocket),
		listener.NewStateMailboxResolver(st),
		cache,
	)
	if err != nil {
		return fmt.Errorf("build DAV listener: %w", err)
	}

	janitor, err := newDraftBlobJanitor(st)
	if err != nil {
		return fmt.Errorf("build draftblobs janitor: %w", err)
	}
	workers.Go(janitor.Run)

	workers.Go(func(ctx context.Context) {
		slog.Info("DAV listener starting", "address", cfg.DAV.Listen)
		if err := davServer.Start(ctx); err != nil {
			slog.Error("DAV listener error", "error", err)
		}
	})
	return nil
}

// newDraftBlobJanitor builds the daily sweep of draft blobs. A blob is
// removed once it is past the age cap and no draft in the tenant's draft
// index references it; a tenant whose index cannot be read keeps all of
// its blobs.
func newDraftBlobJanitor(st *state.Store) (*draftblobs.Janitor, error) {
	return draftblobs.NewJanitor(draftblobs.JanitorConfig{
		Tenants: draftblobs.NewStateTenantLister(st),
		RefIndex: draftimap.NewRefIndexReader(func(id state.TenantIdentity) (store.Paths, error) {
			return store.PathsFor(id.HomeDir)
		}),
		Logger: slog.Default(),
	})
}

type draftHTTPHandlerBuilder func(context.Context, *config.Config, *state.Store, *state.Encryptor, *control.Emitter) (http.Handler, error)

func buildDAVExtraRoutes(ctx context.Context, cfg *config.Config, st *state.Store, enc *state.Encryptor, eventEmitter *control.Emitter, draftMgr *draftimap.Manager, buildDraftHandler draftHTTPHandlerBuilder) (map[string]http.Handler, error) {
	draftBlobsHandler := draftblobs.New(draftblobs.WithLogger(slog.Default()))
	extraRoutes := map[string]http.Handler{
		draftblobs.RoutePrefix: draftBlobsHandler,
	}
	if cfg != nil && cfg.DAV.Draft.Enabled {
		var (
			draftHandler http.Handler
			err          error
		)
		if draftMgr != nil {
			draftHandler, err = buildDraftHTTPHandlerFromManager(cfg, draftMgr)
		} else {
			if buildDraftHandler == nil {
				buildDraftHandler = buildDraftHTTPHandler
			}
			draftHandler, err = buildDraftHandler(ctx, cfg, st, enc, eventEmitter)
		}
		if err != nil {
			if draftBackendUnavailable(err) {
				slog.Warn("DAV listener: draft backend unavailable; mounting 503 handler", "error", err)
				extraRoutes[drafthttp.RoutePrefix] = drafthttp.NewUnavailable(slog.Default())
				return extraRoutes, nil
			}
			return nil, fmt.Errorf("build draft HTTP handler: %w", err)
		}
		extraRoutes[drafthttp.RoutePrefix] = draftHandler
		slog.Info("DAV listener: /api/drafts/ mounted via drafthttp")
	}
	return extraRoutes, nil
}

func newDAVBackend(eventEmitter *control.Emitter) *backend.Backend {
	return backend.New(backend.WithEventSink(emitter.New(eventEmitter)))
}

// newWebmailImportService builds the AgentWebmailImportService handler
// used by the Phase 7-B panel-to-agent migrator. The recorder factory
// reuses the agent's control-channel emitter so import rows produce the
// same `webmail.recipient.changed` events the runtime SMTP path emits
// (the migrator post-import snapshot pull is the convergence source of
// truth; live events are a best-effort speedup that the panel index
// consumer deduplicates by sequence).
func newWebmailImportService(st *state.Store, davBackend *backend.Backend, eventEmitter *control.Emitter, draftMgr *draftimap.Manager) (agentv1.AgentWebmailImportServiceServer, error) {
	var sink recipient.Sink
	if eventEmitter != nil {
		es, err := recipient.NewEmitterSink(emitter.New(eventEmitter))
		if err != nil {
			return nil, fmt.Errorf("build recipient emitter sink: %w", err)
		}
		sink = es
	}
	factory := func(paths store.Paths, id state.TenantIdentity) (*recipient.Recorder, error) {
		return recipient.New(recipient.Config{Paths: paths, Identity: id, Sink: sink})
	}
	opts := []importsvc.Option{}
	if draftMgr != nil {
		opts = append(opts, importsvc.WithDraftWrapperFactory(func(ctx context.Context, id state.TenantIdentity) (*draftimap.Wrapper, error) {
			return draftMgr.WrapperFor(ctx, id)
		}))
	}
	return importsvc.New(st, snapshot.NewStateMailboxOwner(st), davBackend, factory, opts...)
}

var detectDraftPlatform = platform.Detect

func snapshotDraftIndexer(cfg *config.Config) snapshot.DraftIndexer {
	if cfg == nil {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.IMAP), "dovecot") {
		return nil
	}
	return snapshot.NewDraftIMAPIndexer()
}

// startControlChannel dials the panel's ControlService over mTLS and
// launches both the heartbeat loop and the event drain loop on
// background goroutines. The connection is closed automatically when
// ctx is canceled.
//
// Config values have already been validated by cfg.Validate(); parse
// errors here would indicate a bug in Validate rather than bad input,
// so they are surfaced as fatal.
//
// emitter MUST be non-nil when this function is called — the caller
// only reaches here inside an if cfg.Control.Enabled block, and
// emitter is built in the same block.
func startControlChannel(
	workers *agentWorkers,
	cfg *config.Config,
	certStore *server.CertStore,
	agentID string,
	store *state.Store,
	startedAt time.Time,
	emitter *control.Emitter,
	runtimeCaps func() []string,
	dnsIdentity control.DNSClusterIdentityProvider,
	platformID string,
) error {
	ctx := workers.ctx
	host, _, err := net.SplitHostPort(cfg.Control.PanelEndpoint)
	if err != nil {
		return fmt.Errorf("parse control.panel_endpoint %q: %w", cfg.Control.PanelEndpoint, err)
	}

	tlsCfg := certStore.ClientTLSConfig(host)
	if tlsCfg == nil {
		return fmt.Errorf("agent is not yet registered; cannot start control channel")
	}

	conn, err := control.Dial(cfg.Control.PanelEndpoint, tlsCfg)
	if err != nil {
		return fmt.Errorf("dial panel %q: %w", cfg.Control.PanelEndpoint, err)
	}

	// Durations are guaranteed well-formed by cfg.Validate().
	interval, err := time.ParseDuration(cfg.Control.HeartbeatInterval)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("unreachable: heartbeat_interval validated but parse failed: %w", err)
	}
	timeout, err := time.ParseDuration(cfg.Control.HeartbeatTimeout)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("unreachable: heartbeat_timeout validated but parse failed: %w", err)
	}

	tenants := control.TenantCounterFunc(func() (int32, error) {
		ds, err := orchestrator.LoadDesiredState(store)
		if err != nil {
			return 0, err
		}
		if ds == nil {
			return 0, nil
		}
		return int32(len(ds.Tenants)), nil
	})

	var loadOptions []control.HostLoadReaderOption
	if cfg.IsStatic() {
		loadOptions = append(loadOptions, control.WithStaticStorage(cfg.Tenants.HomeBase, cfg.Tenants.StaticReleaseRoot, cfg.Tenants.StaticStagingRoot))
	}
	sampler, err := control.NewStandardSampler(startedAt, tenants, control.NewHostLoadReader(loadOptions...))
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("build heartbeat sampler: %w", err)
	}
	// Re-probed on every beat: host bootstrap can converge the WAF tree
	// (or an operator can remove it) long after the agent started.
	sampler.WithCapabilityProber(control.CapabilityProberFunc(func() []string {
		caps := hostCapabilities(cfg.Provisioners.Web, cfg.Provisioners.DNS, platformID, cfg.IsStatic(), func() bool {
			return nginx.WAFAvailable(nginx.DefaultModsecDir)
		}, nginx.ServesStaticSites)
		if runtimeCaps != nil {
			caps = append(caps, runtimeCaps()...)
		}
		return caps
	}))

	loop, err := control.NewLoop(
		panelv1.NewControlServiceClient(conn),
		sampler,
		control.LoopConfig{Interval: interval, Timeout: timeout},
		control.Identity{
			NodeID:       agentID,
			AgentVersion: version,
			BuildHash:    buildHash,
		},
		slog.Default(),
	)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("build heartbeat loop: %w", err)
	}
	loop.WithDNSClusterIdentity(dnsIdentity)

	slog.Info("starting control channel heartbeat",
		"endpoint", cfg.Control.PanelEndpoint,
		"interval", interval,
	)

	// Event drain loop shares the same gRPC connection. It reads from
	// the outbox the emitter has been filling and ships batches upstream.
	// Cadence/batch/timeout values are currently compile-time constants;
	// promote to config knobs if operational experience calls for it.
	eventLoop, err := control.NewEventLoop(
		panelv1.NewControlServiceClient(conn),
		emitter,
		control.EventLoopConfig{
			DrainInterval: 30 * time.Second,
			BatchSize:     50,
			Timeout:       10 * time.Second,
			MaxBackoff:    5 * time.Minute,
		},
		control.Identity{
			NodeID:       agentID,
			AgentVersion: version,
			BuildHash:    buildHash,
		},
		slog.Default(),
	)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("build event loop: %w", err)
	}

	// Cert renewer shares the same connection; it wakes up every 6 h
	// and checks whether the local cert is within 30 days of expiry.
	// When it is, it generates a new key + CSR, calls the panel's
	// RenewCert RPC, writes the materials atomically, and hot-swaps
	// the CertStore so in-flight RPCs on the existing connection keep
	// working until they reconnect.
	renewer := control.NewRenewer(control.RenewerConfig{
		Client:    panelv1.NewControlServiceClient(conn),
		CertStore: certStore,
		Emitter:   emitter,
		NodeID:    agentID,
		CertPath:  filepath.Join(cfg.CertsDir, "agent-cert.pem"),
		KeyPath:   filepath.Join(cfg.CertsDir, "agent-key.pem"),
		CAPath:    filepath.Join(cfg.CertsDir, "ca-cert.pem"),
		Logger:    slog.Default(),
	})

	// Track all three loops so the connection stays open until every
	// consumer has returned. Closing the conn while a loop still holds
	// a live RPC would surface a spurious error in its last log line.
	var loopsWG sync.WaitGroup
	loopsWG.Add(3)
	go func() {
		defer loopsWG.Done()
		loop.Run(ctx)
	}()
	go func() {
		defer loopsWG.Done()
		eventLoop.Run(ctx)
	}()
	go func() {
		defer loopsWG.Done()
		renewer.Run(ctx)
	}()
	workers.Go(func(context.Context) {
		loopsWG.Wait()
		if err := conn.Close(); err != nil {
			slog.Warn("control channel close failed", "error", err)
		}
	})
	return nil
}

func serviceHealthInterval(raw string) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Minute, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("must be positive, got %s", d)
	}
	return d, nil
}

func configuredServiceHealthUnits(cfg *config.Config, platformID string) []usage.ServiceUnit {
	if cfg == nil {
		return nil
	}
	var units []usage.ServiceUnit
	seen := make(map[string]struct{})
	add := func(name, unit string) {
		if _, ok := seen[unit]; ok {
			return
		}
		seen[unit] = struct{}{}
		units = append(units, usage.ServiceUnit{Name: name, Unit: unit})
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Web), "nginx") {
		add("nginx", "nginx")
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.DNS), "knot") {
		add("knot", "knot")
	}
	for _, engine := range cfg.Provisioners.DB {
		switch strings.ToLower(strings.TrimSpace(engine)) {
		case "mariadb", "mysql":
			add("mariadb", "mariadb")
		case "postgresql":
			add("postgresql", "postgresql")
		}
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.SMTP), "postfix") {
		add("postfix", "postfix")
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.IMAP), "dovecot") {
		add("dovecot", "dovecot")
	}
	if strings.TrimSpace(cfg.Provisioners.Mail.SMTP) != "" || strings.TrimSpace(cfg.Provisioners.Mail.IMAP) != "" {
		add("opendkim", "opendkim")
	}
	rspamdEnabled := strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.Spam), "rspamd")
	csmEnabled := strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Security.CSM), "csm")
	// rspamd also signs DKIM on every Postfix node.
	if rspamdEnabled || strings.EqualFold(strings.TrimSpace(cfg.Provisioners.Mail.SMTP), "postfix") {
		add("rspamd", "rspamd")
	}
	if rspamdEnabled || csmEnabled {
		if platformID == "rhel" {
			add("valkey", "valkey")
		} else {
			add("redis-server", "redis-server")
		}
	}
	if csmEnabled {
		add("csm", "csm.service")
	}
	return units
}

// nsjailAvailable reports whether `nsjail` is on PATH. Used at
// startup to pick between NsjailLauncher (full namespace/seccomp
// isolation) and DirectLauncher (no isolation, fallback). Distinct
// from IsDarwin so a Linux node that hasn't installed nsjail still
// boots and serves traffic — degraded but operational, with a warn
// log signalling the packaging gap.
func nsjailAvailable() bool {
	_, err := exec.LookPath("nsjail")
	return err == nil
}

// capabilityWAF is the heartbeat token for per-domain nginx ModSecurity.
// It is a wire contract with the panel, which gates the tenant-facing WAF
// control on seeing it; do not rename it without changing the panel.
const capabilityWAF = "waf"

// capabilityStaticSites is the heartbeat token for SiteService and static
// vhosts, a wire contract like capabilityWAF.
const capabilityStaticSites = "static_sites_v1"

// capabilityStaticRevisions is the heartbeat token for Tenant.static_revisions
// and its SiteService calls, a wire contract like capabilityWAF.
const capabilityStaticRevisions = "static_revisions_v1"

// capabilityPageCache is the heartbeat token for the per-domain page cache
// and CacheService, a wire contract like capabilityWAF.
const capabilityPageCache = "page_cache_v1"

// hostCapabilities lists the optional features this node can currently
// serve. Only the nginx provisioner renders ModSecurity directives, so the
// WAF capability needs both that provider and a host tree host bootstrap
// has converged — the same condition the vhost renderer fails closed on.
// Static sites need that provider too, a node of the Debian family, as SELinux
// on the others refuses a document root behind a link, and an nginx release
// that staticSites confirms. The page cache needs only that provider and a
// profile that serves CacheService.
//
// Anything not positively confirmed is left out: the panel offers tenants
// only what this list contains, so a false positive would surface a control
// whose use fails at provisioning time. The DNS cluster token follows the
// Knot provisioner alone: it advertises the RPC, not readiness.
func hostCapabilities(webProvider, dnsProvider, platformID string, staticProfile bool, wafReady, staticSites func() bool) []string {
	var caps []string
	if staticProfile {
		caps = append(caps, "node_profile_static_v1")
	}
	isNginx := strings.EqualFold(strings.TrimSpace(webProvider), "nginx")
	if isNginx && wafReady() {
		caps = append(caps, capabilityWAF)
	}
	if isNginx && platformID == "debian" && staticSites() {
		caps = append(caps, capabilityStaticSites, capabilityStaticRevisions)
	}
	if strings.EqualFold(strings.TrimSpace(dnsProvider), "knot") {
		caps = append(caps, capabilityDNSCluster)
	}
	if isNginx && !staticProfile {
		caps = append(caps, capabilityPageCache)
	}
	return caps
}

// resolveCoreScheduling decides whether tenant jails get Linux core
// scheduling. It is a hard requirement of nsjail's implementation that
// both the kernel (PR_SCHED_CORE, >= 5.14 with CONFIG_SCHED_CORE) and the
// installed nsjail understand the feature: nsjail aborts a launch whose
// PR_SCHED_CORE_CREATE prctl fails, and an nsjail that predates the config
// field refuses to parse the jail config at all. Either gap would take
// every tenant runtime on the node down, so an unsatisfiable request is
// downgraded with a reason for the caller to log rather than honoured.
//
// The probes are passed as functions so a node that leaves the feature off —
// the default — pays for neither of them; the nsjail probe forks a process.
func resolveCoreScheduling(requested bool, kernelSupported, nsjailSupported func() bool) (bool, string) {
	if !requested {
		return false, ""
	}
	switch {
	case !kernelSupported():
		return false, "host kernel does not support core scheduling (PR_SCHED_CORE needs kernel >= 5.14 built with CONFIG_SCHED_CORE)"
	case !nsjailSupported():
		return false, "installed nsjail does not support core scheduling (needs the use_core_scheduling config field; ph-panel-nsjail >= 3.6-3)"
	default:
		return true, ""
	}
}

// nsjailSupportsCoreScheduling reports whether the nsjail on PATH knows the
// use_core_scheduling option. Probing --help is the only interface nsjail
// offers: the config field is parsed at launch, and finding out the hard way
// means a failed tenant launch.
func nsjailSupportsCoreScheduling(ctx context.Context) bool {
	binary, err := exec.LookPath("nsjail")
	if err != nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Upstream nsjail writes --help to stdout and exits zero. Reject every
	// execution error even if partial output named the option: a false positive
	// makes older nsjail versions reject every rendered jail configuration.
	out, runErr := exec.CommandContext(probeCtx, binary, "--help").CombinedOutput() // #nosec G204 -- binary resolved from PATH, fixed argument
	if runErr != nil {
		return false
	}
	return nsjailHelpSupportsCoreScheduling(out)
}

func nsjailHelpSupportsCoreScheduling(out []byte) bool {
	for _, field := range bytes.Fields(out) {
		if bytes.Equal(field, []byte("--use_core_scheduling")) {
			return true
		}
	}
	return false
}

// wireRedisACL gives the app engine its per-tenant Redis ACL manager. The
// manager seals each tenant's ACL password, so it needs the state
// encryptor. Without a manager the engine hands installs the shared Redis
// connection with no per-tenant user, so a node without the encryptor
// withholds Redis from new installs instead.
func wireRedisACL(appEngine *apps.Engine, redisCfg config.RedisAppCfg, store *state.Store, enc *state.Encryptor, encErr error) {
	appEngine.Redis = adminRedisConfig(redisCfg)
	if enc == nil {
		appEngine.Redis.Enabled = false
		slog.Warn("redis ACL manager disabled: state encryptor unavailable; new app installs get no Redis", "error", encErr)
		return
	}
	ensureACL := func(_ context.Context, creds apps.RedisACLCreds, keyPattern string) error {
		args := append([]string{"ACL", "SETUSER", creds.User, "on",
			"resetpass", ">" + creds.Password, "resetkeys", keyPattern, "resetchannels"},
			apps.RedisTenantCommands()...)
		reply, err := apps.RedisDo(appEngine.Redis, args...)
		if err != nil {
			return err
		}
		if reply != "OK" {
			return fmt.Errorf("ACL SETUSER: %s", reply)
		}
		return nil
	}
	appEngine.RedisACL = apps.NewRedisACLManager(store, enc, ensureACL,
		apps.WithACLReset(func(ctx context.Context, tenant string) error {
			return apps.ResetRedisTenant(ctx, store, appEngine.Redis, tenant)
		}))
}

// adminRedisConfig converts the agent's Redis app config into an
// apps.RedisConfig carrying the ADMIN credentials. The admin password follows
// the same precedence the rest of the agent uses: ACLAdminPassword when set,
// otherwise Password. This single converter keeps the admin-cred precedence
// consistent across the ACL setup path and the usage/eviction reporter.
func adminRedisConfig(rc config.RedisAppCfg) apps.RedisConfig {
	adminPass := rc.ACLAdminPassword
	if adminPass == "" {
		adminPass = rc.Password
	}
	return apps.RedisConfig{
		Enabled:      rc.Enabled,
		Host:         rc.Host,
		Port:         rc.Port,
		Socket:       rc.Socket,
		Password:     adminPass,
		ACLAdminUser: rc.ACLAdminUser,
	}
}

func defaultResourceLimits(defaults config.DefaultLimits) provisioner.ResourceLimits {
	limits := provisioner.ResourceLimits{}
	if defaults.CPUCores > 0 {
		limits.CPUQuotaUS = uint64(defaults.CPUCores) * 100000 // #nosec G115 -- positive int config promoted to uint64
		limits.CPUPeriodUS = 100000
	}
	if defaults.MemoryMB > 0 {
		limits.MemoryMaxBytes = uint64(defaults.MemoryMB) * 1024 * 1024 // #nosec G115 -- positive int config promoted to uint64
	}
	if defaults.DiskGB > 0 {
		limits.DiskQuotaBytes = uint64(defaults.DiskGB) * 1024 * 1024 * 1024 // #nosec G115 -- positive int config promoted to uint64
	}
	if defaults.PidsMax > 0 {
		limits.PidsMax = uint32(defaults.PidsMax) // #nosec G115 -- positive admin config, practical values fit uint32
	}
	if defaults.IOReadMBps > 0 {
		limits.IOReadBPS = uint64(defaults.IOReadMBps) * 1024 * 1024 // #nosec G115 -- positive int config promoted to uint64
	}
	if defaults.IOWriteMBps > 0 {
		limits.IOWriteBPS = uint64(defaults.IOWriteMBps) * 1024 * 1024 // #nosec G115 -- positive int config promoted to uint64
	}
	return limits
}

// registerAccountProvisioners registers the provisioners that work on the
// tenants' Linux accounts: system and, except on a static node, whose
// accounts have no scheduled jobs, cron.
func registerAccountProvisioners(reg *provisioner.Registry, cfg *config.Config, plat platform.Platform, quotaBackend quota.Backend, store *state.Store) {
	sysProv := system.New(plat, cfg.Tenants.HomeBase, quotaBackend).
		WithIdentityStore(store).
		WithCgroupBase(tenantCgroupBase).WithStaticProfile(cfg.IsStatic()).
		WithRedisCleanup(func(ctx context.Context, username string) error {
			return apps.RemoveRedisTenant(ctx, store, adminRedisConfig(cfg.Apps.Redis), username)
		})
	if cfg.IsStatic() && cfg.Tenants.StaticReleaseQuotas {
		sysProv.WithReleaseQuotas(cfg.Tenants.StaticReleaseRoot)
	}
	reg.Register(sysProv)
	if cfg.IsStatic() {
		return
	}
	// phpanel-cgexec is installed alongside the agent binary in the same
	// BIN_DIR (configurable via PHPANEL_AGENT_BIN_DIR in the install script).
	// Derive the path from the agent's own executable so that a BIN_DIR
	// override does not leave cron jobs pointing at the wrong location.
	// os.Executable() on Linux resolves through /proc/self/exe to the real
	// binary path even when invoked via a /usr/bin symlink, so filepath.Dir
	// always returns the real BIN_DIR.
	cgexecPath := "/var/lib/phpanel/bin/phpanel-cgexec" // fallback
	if exe, err := os.Executable(); err == nil {
		cgexecPath = filepath.Join(filepath.Dir(exe), "phpanel-cgexec")
	}
	cronProv := cronprov.NewProvisioner("/etc/cron.d", tenantCgroupBase, cgexecPath)
	if plat.ID() == "rhel" {
		cronProv.WithCronie()
	}
	reg.Register(cronProv)
}

// runtimeDefinitions loads the runtime definitions host bootstrap installs
// and the runtime provisioner serves: the on-disk dir, else the embedded set.
// A DNS-only node has none, so it installs no runtime packages and builds no
// runtime provisioner (its bootstrap installs no nsjail either). A static
// node knows only the static runtime, from the embedded set: files on disk
// could name packages to install.
func runtimeDefinitions(cfg *config.Config) map[string]*phpruntime.Definition {
	if cfg.IsDNSOnly() {
		return nil
	}
	if cfg.IsStatic() {
		builtin, err := phpruntime.BuiltinDefinitions()
		if err != nil {
			slog.Warn("could not load runtime definitions", "embedded_error", err)
			return nil
		}
		return map[string]*phpruntime.Definition{"static": builtin["static"]}
	}
	runtimeDefs, err := phpruntime.LoadLayered(cfg.Runtimes.DefinitionsDir)
	if err != nil || len(runtimeDefs) == 0 {
		fallback, ferr := phpruntime.BuiltinDefinitions()
		if ferr != nil {
			slog.Warn("could not load runtime definitions",
				"on_disk_error", err, "embedded_error", ferr)
		} else {
			if err != nil {
				slog.Info("using embedded runtime definitions",
					"reason", err.Error(), "count", len(fallback))
			} else {
				slog.Info("using embedded runtime definitions",
					"reason", "on-disk dir empty", "count", len(fallback))
			}
			runtimeDefs = fallback
		}
	}
	return runtimeDefs
}

// registerRuntimes builds the runtime provisioner and registers it in reg. It
// returns nil on a node that serves no runtimes.
func registerRuntimes(ctx context.Context, reg *provisioner.Registry, cfg *config.Config, plat platform.Platform,
	runtimeDefs map[string]*phpruntime.Definition, store *state.Store, eventEmitter *control.Emitter,
) (*phpruntime.Provisioner, error) {
	if !servesRuntimes(cfg, runtimeDefs) || plat == nil {
		return nil, nil
	}
	rtLauncher, err := selectRuntimeLauncher(phpruntime.IsDarwin(), nsjailAvailable(), cfg.Runtimes.RequireNsjail)
	if err != nil {
		return nil, err
	}
	if !phpruntime.IsDarwin() && !rtLauncher.Sandboxed() {
		slog.Warn("nsjail not found in PATH after host bootstrap; falling back to DirectLauncher — tenant runtime processes will run WITHOUT namespace/seccomp isolation. Check the bootstrap log for build failures.")
	}

	// Core scheduling only reaches the rendered jails when the operator
	// asked for it and both the kernel and the installed nsjail can
	// deliver it; either gap would fail every tenant launch.
	coreSched, coreSchedReason := resolveCoreScheduling(
		cfg.Runtimes.UseCoreScheduling,
		phpruntime.CoreSchedulingSupported,
		func() bool { return nsjailSupportsCoreScheduling(ctx) },
	)
	if coreSchedReason != "" {
		slog.Warn("runtimes.use_core_scheduling requested but unavailable; tenant jails will run without SMT isolation", "reason", coreSchedReason)
	}

	rtProv := phpruntime.NewProvisioner(
		runtimeDefs,
		cfg.Tenants.SocketDir,
		"/etc/phpanel/runtime",
		tenantCgroupBase,
		cfg.Runtimes.NsjailProfilesDir,
		plat,
		rtLauncher,
		store,
	).WithDefsDir(cfg.Runtimes.DefinitionsDir).
		WithRequireNsjail(cfg.Runtimes.RequireNsjail).
		WithCoreScheduling(coreSched).
		WithEventEmitter(runtimeProgressEmitterFor(eventEmitter))
	reg.Register(rtProv)
	return rtProv, nil
}

// addHostChecks adds what the reconciler re-asserts on the host itself. A
// distro php-fpm package installed by hand after bootstrap would run its
// shared web-server-user pool until the next restart.
func addHostChecks(rec interface {
	AddHostCheck(name string, fn func(context.Context) error)
}, cfg *config.Config, plat platform.Platform,
) {
	if plat != nil && host.RunsTenantCode(cfg) {
		rec.AddHostCheck("distro php-fpm", host.EnsureDistroPHPFPMMasked)
	}
}

// newOrchestrator builds the orchestrator with the limits and the profile cfg
// asks for.
func newOrchestrator(reg *provisioner.Registry, cfg *config.Config, store *state.Store, systemEnabled bool) *orchestrator.Orchestrator {
	orch := orchestrator.New(reg, cfg.Tenants.HomeBase,
		systemEnabled,
		cfg.Provisioners.Web != "",
		cfg.Provisioners.DNS != "",
	).WithDefaultLimits(defaultResourceLimits(cfg.Tenants.Defaults))
	if cfg.DBCluster.IsMember() {
		// Dedicated database cluster member: ignore any non-db desired
		// state pushed to this node.
		orch = orch.WithDBOnlyProfile()
	}
	if cfg.IsDNSOnly() {
		// DNS-only node: zones arrive through DNSService; refuse tenants.
		orch = orch.WithDNSOnlyProfile()
	}
	if cfg.IsStatic() {
		orch = orch.WithStaticProfile().WithZoneRecord(store)
	}
	return orch
}

// grpcServerOptions are the options of the agent's gRPC server, which is
// built twice on a node that registers with the panel.
func grpcServerOptions(ctx context.Context, cfg *config.Config, store *state.Store, commandCgroupBase string) []server.Option {
	opts := []server.Option{
		server.WithUnaryInterceptor(tracing.UnaryServerInterceptor(cfg.Observability.ServiceName)),
		server.WithBaseContext(ctx),
		server.WithTenantCgroupBase(commandCgroupBase),
	}
	if cfg.IsStatic() {
		opts = append(opts, server.WithStaticProfile(store, cfg.Provisioners.DNS == "knot"))
	}
	return opts
}

// applyDNSOnlyProfile normalizes bootstrap selectors and disables mail
// services on a DNS-only node, even when a hand-edited config enables them.
// A nameserver has no Dovecot
// and exposes no service beyond DNS and the shared agent channels.
func applyDNSOnlyProfile(cfg *config.Config) {
	if !cfg.IsDNSOnly() {
		return
	}
	cfg.Provisioners.System = "none"
	cfg.Provisioners.DNS = strings.ToLower(strings.TrimSpace(cfg.Provisioners.DNS))
	if cfg.Provisioners.Mail.Spam != "" {
		slog.Warn("dns-only node: ignoring provisioners.mail.spam")
		cfg.Provisioners.Mail.Spam = ""
	}
	if cfg.DAV.Enabled || cfg.DAV.Draft.Enabled {
		slog.Warn("dns-only node: ignoring dav.enabled and dav.draft.enabled")
	}
	cfg.DAV.Enabled = false
	cfg.DAV.Draft.Enabled = false
}

func selectRuntimeLauncher(isDarwin, nsjailInstalled, requireNsjail bool) (phpruntime.Launcher, error) {
	switch {
	case isDarwin:
		return phpruntime.NewDirectLauncher(), nil
	case nsjailInstalled:
		return phpruntime.NewNsjailLauncher(), nil
	case requireNsjail:
		return nil, fmt.Errorf("nsjail is required by runtimes.require_nsjail but was not found in PATH after bootstrap")
	default:
		return phpruntime.NewDirectLauncher(), nil
	}
}

func wireBackupProgressEvents(runner *backup.Runner, emitter *control.Emitter) {
	if runner == nil || emitter == nil {
		return
	}
	runner.WithProgressReporter(func(evt backup.ProgressEvent) {
		emitter.Emit(backupProgressControlEvent(evt))
	})
}

func backupProgressControlEvent(evt backup.ProgressEvent) control.Event {
	metadata := map[string]string{
		"operation": evt.Operation,
		"step":      evt.Step,
		"status":    evt.Status,
	}
	if evt.TenantID != "" {
		metadata["tenant_id"] = evt.TenantID
	}
	if evt.Username != "" {
		metadata["username"] = evt.Username
	}
	if evt.CatalogID != "" {
		metadata["catalog_id"] = evt.CatalogID
	}
	if evt.SnapshotID != "" {
		metadata["snapshot_id"] = evt.SnapshotID
	}
	if evt.DatabaseName != "" {
		metadata["database_name"] = evt.DatabaseName
	}
	if evt.DatabaseEngine != "" {
		metadata["database_engine"] = evt.DatabaseEngine
	}
	if evt.Bytes > 0 {
		metadata["bytes"] = strconv.FormatInt(evt.Bytes, 10)
	}

	severity := "info"
	if evt.Status == backup.ProgressStatusFailed {
		severity = "error"
	}
	resourceID := evt.CatalogID
	if resourceID == "" {
		resourceID = evt.SnapshotID
	}
	if resourceID == "" {
		resourceID = evt.TenantID
	}
	message := evt.Message
	if strings.TrimSpace(message) == "" {
		message = fmt.Sprintf("%s %s %s", evt.Operation, evt.Step, evt.Status)
	}
	return control.Event{
		Type:         evt.Operation + "_progress",
		Severity:     severity,
		ResourceType: "backup",
		ResourceID:   resourceID,
		Message:      message,
		Metadata:     metadata,
	}
}

type runtimeProgressControlEmitter struct {
	emitter *control.Emitter
}

// mailWarningEmitter reports mail provisioner warnings as warn events.
type mailWarningEmitter struct {
	emitter *control.Emitter
}

func (e mailWarningEmitter) EmitMailWarning(w mail.Warning) {
	e.emitter.Emit(control.Event{Type: w.Type, Severity: "warn", Message: w.Message, Metadata: w.Metadata})
}

func runtimeProgressEmitterFor(emitter *control.Emitter) phpruntime.EventEmitter {
	if emitter == nil {
		return nil
	}
	return runtimeProgressControlEmitter{emitter: emitter}
}

func (e runtimeProgressControlEmitter) EmitRuntimeProgress(evt phpruntime.ProgressEvent) {
	e.emitter.Emit(runtimeProgressControlEvent(evt))
}

func (e runtimeProgressControlEmitter) EmitRuntimeHealth(evt phpruntime.HealthEvent) bool {
	return e.emitter.EmitWithResult(runtimeHealthControlEvent(evt)).Enqueued
}

// runtimeHealthControlEvent maps a runtime health transition to the panel
// event the alert evaluator reads: resource_id is the tenant id, and the
// latest runtime_degraded / runtime_recovered for it is the runtime state.
func runtimeHealthControlEvent(evt phpruntime.HealthEvent) control.Event {
	severity := "info"
	if evt.Type == phpruntime.EventRuntimeDegraded {
		severity = "error"
	}
	metadata := map[string]string{"tenant_id": evt.TenantID}
	for key, value := range map[string]string{
		"username": evt.Username,
		"runtime":  evt.Runtime,
		"version":  evt.Version,
	} {
		if value != "" {
			metadata[key] = value
		}
	}
	return control.Event{
		Type:         evt.Type,
		Severity:     severity,
		ResourceType: "tenant",
		ResourceID:   evt.TenantID,
		Message:      evt.Message,
		Metadata:     metadata,
	}
}

func runtimeProgressControlEvent(evt phpruntime.ProgressEvent) control.Event {
	metadata := map[string]string{
		"operation": evt.Operation,
		"step":      evt.Step,
		"status":    evt.Status,
	}
	if evt.TenantID != "" {
		metadata["tenant_id"] = evt.TenantID
	}
	if evt.Username != "" {
		metadata["username"] = evt.Username
	}
	if evt.Runtime != "" {
		metadata["runtime"] = evt.Runtime
	}
	if evt.Version != "" {
		metadata["version"] = evt.Version
	}
	if evt.Error != "" {
		metadata["error"] = evt.Error
	}

	severity := "info"
	if evt.Status == "failed" || evt.Error != "" {
		severity = "error"
	}
	message := evt.Message
	if strings.TrimSpace(message) == "" {
		message = fmt.Sprintf("runtime %s %s %s", evt.Operation, evt.Step, evt.Status)
	}
	return control.Event{
		Type:         "runtime_progress",
		Severity:     severity,
		ResourceType: "tenant",
		ResourceID:   evt.TenantID,
		Message:      message,
		Metadata:     metadata,
	}
}

// runtimeReloader returns rtProv as a server.RuntimeReloader, or nil
// if rtProv is nil. The explicit nil guard avoids the classic
// typed-nil interface trap — a nil *phpruntime.Provisioner stuffed
// directly into an interface compares != nil, which would arm the
// SetRuntimes RPC against a nil receiver and crash on first call.
func runtimeReloader(rt *phpruntime.Provisioner) server.RuntimeReloader {
	if rt == nil {
		return nil
	}
	return rt
}

// runIdempotencySweeper periodically removes expired entries from the
// idempotency cache so the bucket does not grow with every operation.
// It exits when ctx is cancelled. Sweep failures are logged but do not
// stop the loop — the cache remains functional, just fuller.
func runIdempotencySweeper(ctx context.Context, cache *state.Idempotency, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := cache.Sweep(); err != nil {
				slog.Warn("idempotency cache sweep failed", "error", err)
			}
		}
	}
}

// platformReloader is the production ServiceReloader the Maildir
// migration runner asks for after a successful tenant move. Wraps
// the same plat.ServiceReload path the host bootstrap uses for the
// initial Dovecot/Postfix kick.
type platformReloader struct {
	plat platform.Platform
}

func (p *platformReloader) ReloadDovecot(ctx context.Context) error {
	if p == nil || p.plat == nil {
		return nil
	}
	return p.plat.ServiceReload(ctx, "dovecot")
}

func (p *platformReloader) ReloadPostfix(ctx context.Context) error {
	if p == nil || p.plat == nil {
		return nil
	}
	return p.plat.ServiceReload(ctx, "postfix")
}

type maildirMigrationRunner interface {
	ListLegacyMaildirs(ctx context.Context) ([]migrate.LegacyMaildir, error)
	Migrate(ctx context.Context, id state.TenantIdentity, mailboxes []migrate.MailboxRef) migrate.Result
}

// runMaildirMigration walks persisted desired-state email ownership and asks
// the migration runner to relocate matching tenant Maildirs from the legacy
// `/var/mail/vhosts` layout to the new `/home/<tenant>` one. The
// cross-reference between legacy mailboxes on disk and the tenant's known
// addresses lives here so the migrate package stays orthogonal to desired
// state.
//
// Failures per tenant log a warning and the loop continues; one
// broken tenant must not block the rest. Once every tenant resolves,
// either to "migrated" or "already_migrated" or "no_legacy_maildir",
// the function returns. Subsequent agent restarts re-run cheaply
// because all three terminal outcomes short-circuit on the next pass.
func runMaildirMigration(ctx context.Context, store *state.Store, plat platform.Platform) {
	runMaildirMigrationWithRunner(ctx, store, migrate.New(&platformReloader{plat: plat}))
}

func runMaildirMigrationWithRunner(ctx context.Context, store *state.Store, runner maildirMigrationRunner) {
	if store == nil {
		slog.Warn("mail-home migration: state store unavailable, skipping")
		return
	}
	if runner == nil {
		slog.Warn("mail-home migration: runner unavailable, skipping")
		return
	}
	legacy, err := runner.ListLegacyMaildirs(ctx)
	if err != nil {
		slog.Warn("mail-home migration: list legacy maildirs failed", "error", err)
		return
	}
	if len(legacy) == 0 {
		slog.Info("mail-home migration: no legacy maildirs found")
		return
	}

	desired, err := orchestrator.LoadDesiredState(store)
	if err != nil {
		slog.Warn("mail-home migration: load desired state failed", "error", err)
		return
	}
	if desired == nil || len(desired.Tenants) == 0 {
		slog.Info("mail-home migration: no desired tenant state found; skipping")
		return
	}
	refsByTenant, err := maildirMigrationRefsByTenant(desired, legacy)
	if err != nil {
		slog.Warn("mail-home migration: desired mailbox ownership is ambiguous; skipping", "error", err)
		return
	}

	migrated := 0
	skipped := 0
	failed := 0
	seenTenants := map[string]struct{}{}
	for _, tenant := range desired.Tenants {
		if tenant == nil || tenant.GetStatus() == "deprovisioned" {
			continue
		}
		tenantID := strings.TrimSpace(tenant.GetId())
		if _, ok := seenTenants[tenantID]; ok {
			slog.Warn("mail-home migration: duplicate tenant id in desired state; skipping duplicate",
				"tenant_id", tenantID, "username", tenant.Username)
			continue
		}
		seenTenants[tenantID] = struct{}{}
		refs := refsByTenant[tenantID]
		if len(refs) == 0 {
			continue
		}
		id, err := store.LoadTenantIdentity(tenantID, tenant.Username)
		if err != nil {
			failed++
			slog.Warn("mail-home migration: tenant identity unavailable; will retry on next agent restart",
				"tenant_id", tenantID, "username", tenant.Username, "error", err)
			continue
		}
		res := runner.Migrate(ctx, id, refs)
		switch res.Outcome {
		case migrate.OutcomeMigrated:
			migrated++
			slog.Info("mail-home migration: tenant migrated",
				"tenant_id", id.TenantID, "username", id.Username,
				"moved_count", len(res.Moved))
		case migrate.OutcomeAlreadyMigrated:
			skipped++
		case migrate.OutcomeNoLegacyMaildir:
			skipped++
		case migrate.OutcomeFailed:
			failed++
			slog.Warn("mail-home migration: tenant failed; will retry on next agent restart",
				"tenant_id", id.TenantID, "username", id.Username, "error", res.Err)
		}
	}
	slog.Info("mail-home migration: pass complete",
		"migrated", migrated, "skipped", skipped, "failed", failed)
}

type maildirMailboxKey struct {
	domain string
	local  string
}

func maildirMigrationRefsByTenant(desired *agentv1.DesiredState, legacy []migrate.LegacyMaildir) (map[string][]migrate.MailboxRef, error) {
	legacyByKey := make(map[maildirMailboxKey]migrate.LegacyMaildir, len(legacy))
	for _, candidate := range legacy {
		key, err := maildirMailboxKeyFromParts(candidate.Domain, candidate.LocalPart)
		if err != nil {
			return nil, fmt.Errorf("legacy mailbox %s/%s: %w", candidate.Domain, candidate.LocalPart, err)
		}
		if previous, ok := legacyByKey[key]; ok {
			return nil, fmt.Errorf("legacy mailbox %s/%s duplicates %s/%s after normalization",
				candidate.Domain, candidate.LocalPart, previous.Domain, previous.LocalPart)
		}
		legacyByKey[key] = candidate
	}

	owners := make(map[maildirMailboxKey]string)
	seenByTenant := make(map[string]map[maildirMailboxKey]struct{})
	refsByTenant := make(map[string][]migrate.MailboxRef)
	tenantIDs := make(map[string]string)
	for _, tenant := range desired.GetTenants() {
		if tenant == nil || tenant.GetStatus() == "deprovisioned" {
			continue
		}
		tenantID := strings.TrimSpace(tenant.GetId())
		if tenantID == "" {
			if len(tenant.GetEmails()) == 0 {
				continue
			}
			return nil, fmt.Errorf("desired tenant with mailboxes has empty tenant id")
		}
		if previousUsername, ok := tenantIDs[tenantID]; ok {
			return nil, fmt.Errorf("tenant id %s appears more than once in desired state (%q and %q)",
				tenantID, previousUsername, tenant.GetUsername())
		}
		tenantIDs[tenantID] = tenant.GetUsername()
		for _, email := range tenant.GetEmails() {
			if email == nil {
				continue
			}
			key, err := maildirMailboxKeyFromAddress(email.GetAddress())
			if err != nil {
				return nil, fmt.Errorf("desired tenant %s mailbox %q: %w", tenantID, email.GetAddress(), err)
			}
			if owner, ok := owners[key]; ok && owner != tenantID {
				return nil, fmt.Errorf("mailbox %s@%s is claimed by tenants %s and %s",
					key.local, key.domain, owner, tenantID)
			}
			owners[key] = tenantID

			candidate, ok := legacyByKey[key]
			if !ok {
				continue
			}
			tenantSeen := seenByTenant[tenantID]
			if tenantSeen == nil {
				tenantSeen = map[maildirMailboxKey]struct{}{}
				seenByTenant[tenantID] = tenantSeen
			}
			if _, ok := tenantSeen[key]; ok {
				continue
			}
			tenantSeen[key] = struct{}{}
			refsByTenant[tenantID] = append(refsByTenant[tenantID], migrate.MailboxRef{
				Domain:    candidate.Domain,
				LocalPart: candidate.LocalPart,
			})
		}
	}
	return refsByTenant, nil
}

func maildirMailboxKeyFromAddress(address string) (maildirMailboxKey, error) {
	trimmed := strings.TrimSpace(address)
	if address != trimmed {
		return maildirMailboxKey{}, fmt.Errorf("address must not contain surrounding whitespace")
	}
	address = strings.ToLower(address)
	if strings.Count(address, "@") != 1 {
		return maildirMailboxKey{}, fmt.Errorf("address must contain exactly one @")
	}
	local, domain, ok := strings.Cut(address, "@")
	if !ok {
		return maildirMailboxKey{}, fmt.Errorf("address must contain exactly one @")
	}
	return maildirMailboxKeyFromParts(domain, local)
}

func maildirMailboxKeyFromParts(domain, local string) (maildirMailboxKey, error) {
	if domain != strings.TrimSpace(domain) || local != strings.TrimSpace(local) {
		return maildirMailboxKey{}, fmt.Errorf("domain and local part must not contain surrounding whitespace")
	}
	domain = strings.ToLower(domain)
	local = strings.ToLower(local)
	if !safeMaildirMigrationSegment(domain) {
		return maildirMailboxKey{}, fmt.Errorf("invalid domain")
	}
	if !safeMaildirMigrationSegment(local) {
		return maildirMailboxKey{}, fmt.Errorf("invalid local part")
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") ||
		strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") {
		return maildirMailboxKey{}, fmt.Errorf("domain and local part must not start or end with a dot")
	}
	return maildirMailboxKey{domain: domain, local: local}, nil
}

func safeMaildirMigrationSegment(value string) bool {
	if value == "" || value == "." || value == ".." {
		return false
	}
	if strings.ContainsAny(value, "/\\:\x00") {
		return false
	}
	lower := strings.ToLower(value)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(lower, "%00") {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

// buildDraftHTTPHandler wires the agent draft IMAP path end to end
// (Phase 6.1 B2/B3 follow-up). Steps:
//
//  1. Ensure the Dovecot master credential is provisioned + rendered.
//  2. Build the production IMAP Dialer with the master credential.
//  3. Build the per-tenant Wrapper Manager and the drafthttp Handler.
//
// The function returns an http.Handler ready to mount on
// listener.ExtraRoutes[drafthttp.RoutePrefix]. Callers that disable
// the draft path (cfg.DAV.Draft.Enabled == false) must skip the
// call; this helper does not gate on the flag itself.
func buildDraftHTTPHandler(ctx context.Context, cfg *config.Config, st *state.Store, enc *state.Encryptor, eventEmitter *control.Emitter) (http.Handler, error) {
	mgr, err := buildDraftIMAPManager(ctx, cfg, st, enc, eventEmitter)
	if err != nil {
		return nil, err
	}
	return buildDraftHTTPHandlerFromManager(cfg, mgr)
}

func buildDraftHTTPHandlerFromManager(cfg *config.Config, mgr *draftimap.Manager) (http.Handler, error) {
	adapter, err := drafthttp.NewDraftIMAPManager(mgr)
	if err != nil {
		return nil, fmt.Errorf("draft handler adapter: %w", err)
	}
	handler, err := drafthttp.New(adapter, slog.Default(), cfg.DAV.Draft.MaxBodyBytes)
	if err != nil {
		return nil, fmt.Errorf("draft handler: %w", err)
	}
	return handler, nil
}

// buildDraftIMAPManager constructs the per-tenant draftimap.Wrapper
// manager shared by the runtime drafthttp PUT handler and the
// Phase 7-B4 ImportDraft RPC. Provisions the Dovecot master
// credential, builds the production IMAP dialer, and wraps a control-
// channel emitter as the event sink. enc seals the master credential;
// a nil enc (openStateEncryptor failed) yields errStateEncryptorUnavailable.
// That error and ErrDovecotUnavailable stay matchable with
// draftBackendUnavailable so callers (drafthttp init, importsvc wiring)
// can skip the manager when either is missing.
func buildDraftIMAPManager(ctx context.Context, cfg *config.Config, st *state.Store, enc *state.Encryptor, eventEmitter *control.Emitter) (*draftimap.Manager, error) {
	plat, err := detectDraftPlatform()
	if err != nil {
		return nil, fmt.Errorf("detect platform for draft route: %w", err)
	}
	if enc == nil {
		return nil, fmt.Errorf("draft route: %w", errStateEncryptorUnavailable)
	}
	exec := platform.NewRealExecutor()
	provisioner, err := mail.NewMasterCredentialProvisioner(st, enc, exec, plat)
	if err != nil {
		return nil, fmt.Errorf("master credential provisioner: %w", err)
	}
	if err := provisioner.Ensure(ctx); err != nil {
		if errors.Is(err, mail.ErrDovecotUnavailable) {
			return nil, fmt.Errorf("draft route: %w", err)
		}
		return nil, fmt.Errorf("provision master credential: %w", err)
	}

	dialerCfg := draftimap.ProductionDialerConfig{
		Provider:      provisioner,
		Host:          cfg.DAV.Draft.IMAPHost,
		Port:          cfg.DAV.Draft.IMAPPort,
		MasterUser:    cfg.DAV.Draft.IMAPMasterUser,
		Timeout:       cfg.DAV.Draft.IMAPTimeout,
		TLSServerName: cfg.DAV.Draft.IMAPTLSServerName,
		RootCAFile:    cfg.DAV.Draft.IMAPRootCAFile,
	}
	dialer, err := draftimap.NewProductionDialer(dialerCfg)
	if err != nil {
		return nil, fmt.Errorf("production dialer: %w", err)
	}

	sink, err := draftimap.NewEmitterSink(emitter.New(eventEmitter))
	if err != nil {
		return nil, fmt.Errorf("draft sink: %w", err)
	}
	mgr, err := draftimap.NewManager(dialer, sink)
	if err != nil {
		return nil, fmt.Errorf("draft manager: %w", err)
	}
	return mgr, nil
}
