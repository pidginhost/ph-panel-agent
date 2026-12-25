package server

import (
	"context"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/apps"
	"github.com/pidginhost/ph-panel-agent/internal/backup"
	"github.com/pidginhost/ph-panel-agent/internal/backup/restore"
	"github.com/pidginhost/ph-panel-agent/internal/backupcfg"
	"github.com/pidginhost/ph-panel-agent/internal/fleetcfg"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

type Info struct {
	AgentID  string
	Hostname string
	OS       string
	Version  string
}

// Services holds optional service implementations to register on the gRPC server.
type Services struct {
	File          agentv1.FileServiceServer
	Log           agentv1.LogServiceServer
	Update        agentv1.UpdateServiceServer
	DNS           agentv1.DNSServiceServer
	Database      agentv1.DatabaseServiceServer
	Mail          agentv1.MailServiceServer
	DAV           agentv1.AgentDAVServiceServer
	WebmailImport agentv1.AgentWebmailImportServiceServer
	// ClusterBootstrap stands up Patroni/etcd HA cluster roles on a member
	// node from panel-pushed desired state. Registered only on cluster
	// members; nil on standalone nodes.
	ClusterBootstrap agentv1.ClusterBootstrapServiceServer
	Migration        agentv1.MigrationServiceServer
	// CSM lists and lifts node-local CSM firewall blocks. It answers
	// FailedPrecondition itself when CSM is not enabled, so it is always set
	// in production.
	CSM agentv1.CSMServiceServer
	// Site serves static sites; nil on nodes without the nginx provisioner.
	Site agentv1.SiteServiceServer
	// Cache purges page caches; nil on nodes without the nginx provisioner.
	// WordPress updates purge through it too.
	Cache *CacheService
}

type Server struct {
	*grpc.Server
}

type Option func(*serverOptions)

type serverOptions struct {
	unaryInterceptors  []grpc.UnaryServerInterceptor
	streamInterceptors []grpc.StreamServerInterceptor
	baseCtx            context.Context
	tenantCgroupBase   string
}

func WithUnaryInterceptor(interceptor grpc.UnaryServerInterceptor) Option {
	return func(o *serverOptions) {
		if interceptor != nil {
			o.unaryInterceptors = append(o.unaryInterceptors, interceptor)
		}
	}
}

// WithBaseContext supplies the agent lifetime context. The provisioning
// service uses it to bound detached provisioning work so a shutdown (SIGTERM)
// cancels in-flight Sync rather than letting GracefulStop wait out
// provisionWorkTimeout. Without it, detached work falls back to
// context.Background() and is bounded only by that timeout.
func WithBaseContext(ctx context.Context) Option {
	return func(o *serverOptions) {
		o.baseCtx = ctx
	}
}

// WithTenantCgroupBase runs every command the agent runs as a tenant (wp-cli,
// git, app setup scripts) in a cgroup below the tenant's leaf under base,
// the same base the system stage creates tenant cgroups in. Without it they
// stay in the agent's cgroup, for hosts where the agent does not manage
// tenant cgroups.
func WithTenantCgroupBase(base string) Option {
	return func(o *serverOptions) {
		o.tenantCgroupBase = base
	}
}

// NewWithCertStore creates a gRPC server using a CertStore for dynamic TLS.
// All services are registered upfront; the mode interceptor gates access.
//
// The idempotency parameter is optional. When non-nil, ApplyChange
// deduplicates panel retries that share an operation_id; when nil, the
// pre-Phase-2 behaviour of executing every call is preserved.
//
// plat + homeBase wire the AppInstallerService — the WordPress
// installer needs to know the platform's user-lookup surface and
// where tenant home dirs live to resolve the docroot fallback.
// Either may be nil/empty in test paths; the installer is only
// registered when both are present.
func NewWithCertStore(
	info Info,
	cs *CertStore,
	orch *orchestrator.Orchestrator,
	store *state.Store,
	idempotency *state.Idempotency,
	svc *Services,
	bootstrapSvc agentv1.BootstrapServiceServer,
	alertSvc agentv1.AlertServiceServer,
	eventSvc agentv1.EventServiceServer,
	plat platform.Platform,
	homeBase string,
	appStore *apps.Store,
	appEngine *apps.Engine,
	sharedDB *apps.SharedDBManager,
	fleet *fleetcfg.Store,
	runtimes RuntimeReloader,
	backups *backupcfg.Store,
	backupRunner *backup.Runner,
	restoreClient *restore.CLIClient,
	restoreJobs *restore.JobStore,
	restorePool *restore.Pool,
	opts ...Option,
) *Server {
	o := &serverOptions{}
	for _, apply := range opts {
		apply(o)
	}
	modeInt := newModeInterceptor(cs)
	modeStreamInt := newModeStreamInterceptor(cs)
	unaryInterceptors := append([]grpc.UnaryServerInterceptor{recoveryUnaryInterceptor, loggingUnaryInterceptor, modeInt}, o.unaryInterceptors...)

	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(cs.TLSConfig())),
		grpc.StatsHandler(bootstrapStatsHandler{}),
		// The panel pings every 30 seconds. By default gRPC allows one ping per
		// five minutes and would cut a silent call, such as a backup, after two.
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 15 * time.Second, PermitWithoutStream: true}),
		grpc.ChainUnaryInterceptor(unaryInterceptors...),
		grpc.ChainStreamInterceptor(append([]grpc.StreamServerInterceptor{recoveryStreamInterceptor, modeStreamInt}, o.streamInterceptors...)...),
	)

	agentv1.RegisterBootstrapServiceServer(srv, bootstrapSvc)
	agentv1.RegisterHealthServiceServer(srv, newHealthService(info))
	agentv1.RegisterAlertServiceServer(srv, alertSvc)
	agentv1.RegisterEventServiceServer(srv, eventSvc)

	if orch != nil && store != nil {
		ps := newProvisioningService(orch, store, idempotency).withFleetStore(fleet)
		if o.baseCtx != nil {
			ps = ps.withBaseContext(o.baseCtx)
		}
		if runtimes != nil {
			ps = ps.withRuntimes(runtimes)
		}
		if backups != nil {
			ps = ps.withBackupStore(backups)
		}
		if backupRunner != nil {
			ps = ps.withBackupRunner(backupRunner)
		}
		if restoreClient != nil && restoreJobs != nil && restorePool != nil {
			ps = ps.withRestoreClient(restoreClient, restoreJobs, restorePool)
		}
		if appStore != nil {
			ps = ps.withAppStore(appStore)
		}
		agentv1.RegisterProvisioningServiceServer(srv, ps)
	}
	if store != nil && plat != nil && homeBase != "" {
		aps := newAppInstallerService(store, plat, homeBase)
		aps.tenants.CgroupBase = o.tenantCgroupBase
		if appStore != nil && appEngine != nil {
			aps = aps.withApps(appStore, appEngine)
		}
		if sharedDB != nil {
			aps = aps.withSharedDB(sharedDB)
		}
		if svc != nil && svc.Cache != nil {
			aps.pageCache = svc.Cache.purger
		}
		agentv1.RegisterAppInstallerServiceServer(srv, aps)
	}
	if store != nil && homeBase != "" {
		git := newGitService(store, plat, homeBase)
		git.tenants.CgroupBase = o.tenantCgroupBase
		agentv1.RegisterGitServiceServer(srv, git)
	}

	if svc != nil {
		if svc.File != nil {
			agentv1.RegisterFileServiceServer(srv, svc.File)
		}
		if svc.Log != nil {
			agentv1.RegisterLogServiceServer(srv, svc.Log)
		}
		if svc.Update != nil {
			agentv1.RegisterUpdateServiceServer(srv, svc.Update)
		}
		if svc.DNS != nil {
			agentv1.RegisterDNSServiceServer(srv, svc.DNS)
		}
		if svc.Database != nil {
			agentv1.RegisterDatabaseServiceServer(srv, svc.Database)
		}
		if svc.Mail != nil {
			agentv1.RegisterMailServiceServer(srv, svc.Mail)
		}
		if svc.DAV != nil {
			agentv1.RegisterAgentDAVServiceServer(srv, svc.DAV)
		}
		if svc.WebmailImport != nil {
			agentv1.RegisterAgentWebmailImportServiceServer(srv, svc.WebmailImport)
		}
		if svc.ClusterBootstrap != nil {
			agentv1.RegisterClusterBootstrapServiceServer(srv, svc.ClusterBootstrap)
		}
		if svc.Migration != nil {
			agentv1.RegisterMigrationServiceServer(srv, svc.Migration)
		}
		if svc.CSM != nil {
			agentv1.RegisterCSMServiceServer(srv, svc.CSM)
		}
		if svc.Site != nil {
			agentv1.RegisterSiteServiceServer(srv, svc.Site)
		}
		if svc.Cache != nil {
			agentv1.RegisterCacheServiceServer(srv, svc.Cache)
		}
	}

	return &Server{Server: srv}
}

func NewInsecure(info Info, svc *Services, opts ...Option) *Server {
	o := &serverOptions{}
	for _, apply := range opts {
		apply(o)
	}
	unaryInterceptors := append([]grpc.UnaryServerInterceptor{recoveryUnaryInterceptor, loggingUnaryInterceptor}, o.unaryInterceptors...)
	srv := grpc.NewServer(
		grpc.ChainUnaryInterceptor(unaryInterceptors...),
		grpc.ChainStreamInterceptor(append([]grpc.StreamServerInterceptor{recoveryStreamInterceptor}, o.streamInterceptors...)...),
	)
	agentv1.RegisterHealthServiceServer(srv, newHealthService(info))
	if svc != nil {
		if svc.File != nil {
			agentv1.RegisterFileServiceServer(srv, svc.File)
		}
		if svc.Log != nil {
			agentv1.RegisterLogServiceServer(srv, svc.Log)
		}
		if svc.Update != nil {
			agentv1.RegisterUpdateServiceServer(srv, svc.Update)
		}
		if svc.DNS != nil {
			agentv1.RegisterDNSServiceServer(srv, svc.DNS)
		}
		if svc.Database != nil {
			agentv1.RegisterDatabaseServiceServer(srv, svc.Database)
		}
		if svc.Mail != nil {
			agentv1.RegisterMailServiceServer(srv, svc.Mail)
		}
		if svc.DAV != nil {
			agentv1.RegisterAgentDAVServiceServer(srv, svc.DAV)
		}
	}
	return &Server{Server: srv}
}

// NewInsecureWithProvisioning is a test-oriented constructor (no mTLS).
// Pass a non-nil idempotency to exercise the dedup path; pass nil to
// disable it — the latter is the usual choice for tests that want every
// ApplyChange to execute unconditionally.
func NewInsecureWithProvisioning(info Info, orch *orchestrator.Orchestrator, store *state.Store, idempotency *state.Idempotency, opts ...Option) *Server {
	o := &serverOptions{}
	for _, apply := range opts {
		apply(o)
	}
	unaryInterceptors := append([]grpc.UnaryServerInterceptor{recoveryUnaryInterceptor, loggingUnaryInterceptor}, o.unaryInterceptors...)
	srv := grpc.NewServer(
		grpc.ChainUnaryInterceptor(unaryInterceptors...),
		grpc.ChainStreamInterceptor(append([]grpc.StreamServerInterceptor{recoveryStreamInterceptor}, o.streamInterceptors...)...),
	)
	agentv1.RegisterHealthServiceServer(srv, newHealthService(info))
	ps := newProvisioningService(orch, store, idempotency)
	if o.baseCtx != nil {
		ps = ps.withBaseContext(o.baseCtx)
	}
	agentv1.RegisterProvisioningServiceServer(srv, ps)
	return &Server{Server: srv}
}
