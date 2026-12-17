package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
)

type ProgressEvent struct {
	Operation string
	Step      string
	Status    string
	TenantID  string
	Username  string
	Runtime   string
	Version   string
	Message   string
	Error     string
}

// Runtime health event types. runtime_degraded: a pool's supervisor gave
// up restarting it, so the tenant's site is down until the next reconcile
// relaunches it. runtime_recovered: the tenant's runtime is back in its
// desired state (running again, suspended, removed, or static).
const (
	EventRuntimeDegraded  = "runtime_degraded"
	EventRuntimeRecovered = "runtime_recovered"
)

// HealthEvent reports a runtime_degraded or runtime_recovered transition
// for one tenant.
type HealthEvent struct {
	Type     string
	TenantID string
	Username string
	Runtime  string
	Version  string
	Message  string
}

type EventEmitter interface {
	EmitRuntimeProgress(event ProgressEvent)
	// EmitRuntimeHealth returns true only after the event is durably queued.
	EmitRuntimeHealth(event HealthEvent) bool
}

// degradedBucket holds one key per tenant whose runtime was reported
// degraded and has not been reported recovered since. It is persisted so
// an agent restart, often the very action that fixes the runtime, still
// ends with a runtime_recovered event.
const degradedBucket = "runtime_degraded"

// Provisioner implements provisioner.Provisioner for application runtimes.
// It ties together package installation, UID/GID resolution, launch-spec
// rendering, cgroup limits, nsjail sandboxing, and process supervision.
type Provisioner struct {
	defs              map[string]*Definition
	socketDir         string
	runtimeConfigBase string
	cgroupBase        string
	nsjailProfilesDir string
	plat              platform.Platform
	launcher          Launcher
	store             *state.Store // degraded records; nil disables recovery reports
	emitter           EventEmitter

	// defsDir is the parent dir LoadLayered re-scans on hot-reload
	// (e.g. /etc/phpanel/runtimes). Operator-pushed YAMLs live in
	// <defsDir>/operator/. Empty disables hot-reload — the registry
	// stays at whatever was passed to NewProvisioner.
	defsDir string

	// requireNsjail mirrors cfg.Runtimes.RequireNsjail. When set, a
	// runtime that declares a seccomp profile whose file is absent is a
	// fail-closed condition: Provision refuses rather than launching the
	// tenant without a syscall filter. See resolveSeccomp.
	requireNsjail bool

	// useCoreScheduling mirrors cfg.Runtimes.UseCoreScheduling after the
	// agent has confirmed kernel and nsjail support. It only ever adds
	// the use_core_scheduling field to rendered jails; see
	// WithCoreScheduling.
	useCoreScheduling bool

	mu          sync.Mutex
	supervisors map[string]map[string]*poolEntry // tenantID -> poolKey -> entry
	tenantOps   map[string]*tenantOperation

	// degradedMu orders degraded records against recovery checks. Lock
	// order: degradedMu, then mu, then a supervisor's own lock.
	degradedMu sync.Mutex
}

// singlePoolKey is the pool key for runtime families that run exactly
// one process per tenant (python, node). PHP tenants key their pools
// by effective version instead. A php version can never collide with
// this key because the two families never share a tenant entry.
const singlePoolKey = "runtime"

// poolEntry tracks one supervised pool and the on-disk artifacts it
// owns, so stale-pool cleanup can remove exactly what the pool
// created.
type poolEntry struct {
	sv         *Supervisor
	confPath   string // generated fpm pool conf ("" when none)
	socketPath string
	// listener is the socket the agent bound at socketPath and passed to
	// the runtime; it stays open across supervisor restarts.
	listener *poolListener
	jailPath string
	// Only the child that answered the probe may skip it on reconcile.
	// Zero means probing was disabled. Protected by the tenant operation lock.
	probedGeneration uint64
	// jailDirty survives failed reconciles until this supervisor is replaced.
	// Its child may have read any intermediate config during a crash restart.
	jailDirty bool
}

// poolPlan is one desired pool for a Provision pass.
type poolPlan struct {
	key         string
	version     *VersionDef
	spec        *LaunchSpec
	patterns    []string // orphan-reap patterns; nil = username defaults
	jailPath    string
	jailContent []byte
}

// tenantOperation serializes lifecycle mutations for one tenant. The
// provisioner may reconcile different tenants concurrently, but two
// Provision/Suspend/Deprovision calls for the same tenant must never
// replace or delete each other's supervisors.
type tenantOperation struct {
	mu   sync.Mutex
	refs int
}

// NewProvisioner creates a runtime Provisioner.
//
// nsjailProfilesDir is where the agent persists per-runtime Kafel
// seccomp policy files (`/etc/phpanel/nsjail` by default; populated
// at host bootstrap). When a declared profile is missing, seccomp is
// skipped (namespace + cgroup confinement still apply) unless
// WithRequireNsjail(true) is set, which makes the missing profile
// fail-closed.
func NewProvisioner(
	defs map[string]*Definition,
	socketDir string,
	runtimeConfigBase string,
	cgroupBase string,
	nsjailProfilesDir string,
	plat platform.Platform,
	launcher Launcher,
	store *state.Store,
) *Provisioner {
	return &Provisioner{
		defs:              defs,
		socketDir:         socketDir,
		runtimeConfigBase: runtimeConfigBase,
		cgroupBase:        cgroupBase,
		nsjailProfilesDir: nsjailProfilesDir,
		plat:              plat,
		launcher:          launcher,
		store:             store,
		supervisors:       make(map[string]map[string]*poolEntry),
		tenantOps:         make(map[string]*tenantOperation),
	}
}

func (p *Provisioner) lockTenant(tenantID string) func() {
	p.mu.Lock()
	op := p.tenantOps[tenantID]
	if op == nil {
		op = &tenantOperation{}
		p.tenantOps[tenantID] = op
	}
	op.refs++
	p.mu.Unlock()

	op.mu.Lock()
	return func() {
		op.mu.Unlock()
		p.mu.Lock()
		op.refs--
		if op.refs == 0 {
			delete(p.tenantOps, tenantID)
		}
		p.mu.Unlock()
	}
}

// Name returns the provisioner name.
func (p *Provisioner) Name() string { return "runtime" }

// SetDefinitions swaps the runtime registry for hot-reload.
// Called by SetRuntimes RPC after the panel pushes a new operator
// runtime layer. The next Provision / Reconcile pass picks up the
// new versions; existing supervisors keep running their previously
// resolved binary until the orchestrator's diff sees a tenant
// runtime version change and re-Provisions.
func (p *Provisioner) SetDefinitions(defs map[string]*Definition) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.defs = defs
}

// Definitions returns a copy of the current runtime registry. Used by
// the SetRuntimes handler to merge operator-pushed layer with the
// builtin / SSH-override layers without racing against in-flight
// Provision calls.
func (p *Provisioner) Definitions() map[string]*Definition {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]*Definition, len(p.defs))
	for k, v := range p.defs {
		out[k] = v
	}
	return out
}

// WithRequireNsjail sets the fail-closed seccomp policy. When true, a
// runtime that declares an nsjail_profile whose file is missing causes
// Provision to fail instead of silently dropping the seccomp layer.
// Default false preserves the dev/legacy fallback.
func (p *Provisioner) WithRequireNsjail(require bool) *Provisioner {
	p.requireNsjail = require
	return p
}

// WithCoreScheduling turns Linux core scheduling on for every rendered
// jail, so a tenant's threads never share an SMT sibling with another
// tenant's. The caller must have confirmed both kernel and nsjail
// support first: nsjail aborts the launch when the prctl fails, and an
// nsjail that predates the config field refuses to parse it. Default
// false leaves the field out of the rendered config entirely.
func (p *Provisioner) WithCoreScheduling(enabled bool) *Provisioner {
	p.useCoreScheduling = enabled
	return p
}

// WithDefsDir wires the on-disk runtime layer dir for hot-reload.
// Caller passes the parent dir (e.g. /etc/phpanel/runtimes); the
// SetRuntimes RPC writes the operator layer at <dir>/operator and
// the LoadAll path re-scans both layers + builtin embedded.
func (p *Provisioner) WithDefsDir(dir string) *Provisioner {
	p.defsDir = dir
	return p
}

// WithEventEmitter wires the agent->panel control event path for
// runtime progress and health. Nil is allowed and simply disables these
// events.
func (p *Provisioner) WithEventEmitter(emitter EventEmitter) *Provisioner {
	p.emitter = emitter
	return p
}

// OperatorDefsDir is the directory the SetRuntimes RPC writes
// panel-managed YAMLs into. Returns empty when no defsDir was
// configured, which disables the SetRuntimes RPC.
func (p *Provisioner) OperatorDefsDir() string {
	if p.defsDir == "" {
		return ""
	}
	return filepath.Join(p.defsDir, "operator")
}

// LoadAll re-scans all three runtime YAML layers and returns the
// merged registry. Used by the SetRuntimes handler after writing
// the operator layer to refresh the in-memory defs.
func (p *Provisioner) LoadAll() (map[string]*Definition, error) {
	if p.defsDir == "" {
		return BuiltinDefinitions()
	}
	return LoadLayered(p.defsDir)
}

// Provision starts (or restarts) the runtime process for a tenant.
func (p *Provisioner) Provision(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if tenant == nil {
		return nil, fmt.Errorf("provision runtime: tenant is nil")
	}
	unlockTenant := p.lockTenant(tenant.ID)
	defer unlockTenant()

	result := &provisioner.Result{}

	// Static runtimes — no process to manage.
	if tenant.Runtime.Runtime == "" || tenant.Runtime.Runtime == "static" {
		return p.provisionStatic(tenant)
	}
	p.emitRuntimeProgress(tenant, "provision", "provision", "started", "runtime provision started", nil)
	fail := func(step string, err error) (*provisioner.Result, error) {
		p.emitRuntimeProgress(tenant, "provision", step, "failed", err.Error(), err)
		return nil, err
	}

	// 1. Resolve runtime definition and build the desired pool set.
	// PHP tenants may run several pools (MultiPHP, one per effective
	// version in use); every other family runs exactly one.
	p.mu.Lock()
	def, ok := p.defs[tenant.Runtime.Runtime]
	p.mu.Unlock()
	if !ok {
		return fail("resolve", fmt.Errorf("unknown runtime: %s", tenant.Runtime.Runtime))
	}
	if err := platform.ValidateUsername(tenant.Username); err != nil {
		return fail("resolve", err)
	}
	// Without a jail the launched process is the runtime binary itself,
	// with no namespace or seccomp policy around it, and on a developer box
	// it runs as the agent. Tenant env has no safe destination there.
	if len(tenant.Runtime.Env) > 0 && !p.launcher.Sandboxed() {
		return fail("resolve", fmt.Errorf("runtime env for %s requires the nsjail launcher: the direct launcher runs the runtime without a jail", tenant.Username))
	}
	plans, poolErrs, err := p.buildPoolPlans(tenant, def)
	if err != nil {
		return fail("resolve", err)
	}
	if len(plans) == 0 {
		if len(poolErrs) > 0 {
			return fail("resolve", errors.Join(poolErrs...))
		}
		return p.provisionStatic(tenant)
	}
	// 2. Install packages for every distinct version in use.
	if p.plat != nil {
		installed := make(map[string]bool)
		for _, plan := range plans {
			if len(plan.version.Packages) == 0 || installed[plan.version.ID] {
				continue
			}
			installed[plan.version.ID] = true
			pkgs, supported := plan.version.PackagesForPlatform(p.plat.String(), p.plat.ID())
			if !supported {
				return fail("resolve", fmt.Errorf("runtime %s version %s is not supported on %s", def.Name, plan.version.ID, p.plat.String()))
			}
			if len(pkgs) > 0 {
				p.emitRuntimeProgress(tenant, "provision", "package_install", "started", "installing runtime packages", nil)
				if err := p.plat.InstallPackages(ctx, pkgs...); err != nil {
					return fail("package_install", fmt.Errorf("install runtime packages: %w", err))
				}
				p.emitRuntimeProgress(tenant, "provision", "package_install", "completed", "runtime packages installed", nil)
			}
		}
	}

	// 3. Resolve UID/GID. The system stage normally supplies them; a
	// direct call resolves the name. Either way the ids become the jail's
	// uid_map/gid_map, so they must clear the tenant floor: 0 would map
	// root, and a system id would run the tenant as a host service.
	uid, gid := tenant.UID, tenant.GID
	if (uid <= 0 || gid <= 0) && p.plat != nil {
		resolved, resolvedGID, err := p.plat.LookupUserIDs(ctx, tenant.Username)
		if err != nil {
			return fail("lookup_user", fmt.Errorf("lookup user %s: %w", tenant.Username, err))
		}
		uid, gid = resolved, resolvedGID
	}
	if err := platform.CheckTenantIDs(uid, gid); err != nil {
		return fail("lookup_user", fmt.Errorf("tenant %s: %w", tenant.Username, err))
	}

	// 3b. Prepare the tenant's socket directory. The agent owns it and binds
	// every pool socket in it, so the tenant can never replace the name
	// nginx proxies to; the runtime gets the listening descriptor instead.
	socketGID, err := p.prepareTenantSocketDir(tenant.Username, gid)
	if err != nil {
		return fail("socket_dir", err)
	}
	account := tenantcmd.Credential{UID: uid, GID: gid}

	// 4. Render one jail config per pool. Version definitions may carry
	// different seccomp profiles, so sharing the first version's jail
	// config would silently run sibling versions under the wrong policy.
	configDir := filepath.Join(p.runtimeConfigBase, tenant.Username)
	// Direct runtimes use the host resolver. A snapshot failure or change
	// must not block or restart those pools.
	var hostFiles JailHostFiles
	if p.launcher.Sandboxed() {
		hostFiles, err = readJailHostFiles("/etc")
		if err != nil {
			return fail("render", fmt.Errorf("read host files for the jail: %w", err))
		}
	}
	for i := range plans {
		seccompPath, resolveErr := p.resolveSeccomp(plans[i].version.NsjailProfile)
		if resolveErr != nil {
			return fail("seccomp", fmt.Errorf("resolve seccomp for %s %s: %w", def.Name, plans[i].version.ID, resolveErr))
		}
		nsjailContent, renderErr := RenderNsjailConfig(NsjailConfig{
			TenantName:        tenant.Username,
			UID:               uid,
			GID:               gid,
			HomeDir:           tenant.HomeDir,
			RuntimeBinary:     plans[i].spec.Binary,
			SeccompPolicyFile: seccompPath,
			UseCoreScheduling: p.useCoreScheduling,
			Env:               plans[i].spec.Env,
			RuntimeConfigDir:  configDir,
			HostFiles:         hostFiles,
		})
		if renderErr != nil {
			return fail("render", fmt.Errorf("render nsjail config for %s %s: %w", def.Name, plans[i].version.ID, renderErr))
		}
		plans[i].jailPath = poolJailPath(configDir, tenant, plans[i])
		plans[i].jailContent = []byte(nsjailContent)
	}
	// A partial catalog plan preserves unresolved pools. Exclude any valid
	// sibling whose desired artifacts are still owned by one of those pools
	// before writing files: checking only at launch time would leave the
	// preserved process running against configuration already rewritten for a
	// different version.
	if len(poolErrs) > 0 {
		availablePlans := make([]poolPlan, 0, len(plans))
		for _, plan := range plans {
			if availableErr := p.ensurePoolArtifactsAvailable(tenant.ID, plan); availableErr != nil {
				poolErrs = append(poolErrs, availableErr)
				continue
			}
			availablePlans = append(availablePlans, plan)
		}
		plans = availablePlans
		if len(plans) == 0 {
			return fail("resolve", errors.Join(poolErrs...))
		}
	}

	// 5. Persist generated runtime files. Content-compare before
	// writing so an unchanged pool can skip its restart below.
	if err := os.MkdirAll(configDir, 0755); err != nil { // #nosec G301 -- runtime config dir; tenant process must read
		return fail("render", fmt.Errorf("create config dir: %w", err))
	}
	filesChanged := make(map[string]bool, len(plans))
	for _, plan := range plans {
		for _, generated := range plan.spec.GeneratedFiles {
			existing, readErr := os.ReadFile(generated.Path)
			if readErr == nil && bytes.Equal(existing, generated.Content) {
				continue
			}
			filesChanged[plan.key] = true
			if err := os.WriteFile(generated.Path, generated.Content, 0644); err != nil { // #nosec G306 -- tenant process must read the generated runtime config
				return fail("render", fmt.Errorf("write generated runtime file %s: %w", generated.Path, err))
			}
		}
		existing, readErr := os.ReadFile(plan.jailPath) // #nosec G304 -- path is agent-composed under runtimeConfigBase from validated tenant and version components
		if readErr != nil || !bytes.Equal(existing, plan.jailContent) {
			// Record pending restarts before writing. A later failure must
			// not let the next reconcile confuse the saved config with the
			// running process's env. Match by path: a MultiPHP default switch
			// can reuse another pool's jail file before that pool is stopped.
			p.mu.Lock()
			for _, entry := range p.supervisors[tenant.ID] {
				if entry.jailPath == plan.jailPath {
					entry.jailDirty = true
				}
			}
			p.mu.Unlock()
		}
		// Root-only: the envar entries can carry tenant secrets, and other
		// tenants' cron jobs run on the host. nsjail reads it as root. A
		// mode-only repair (an older 0644 file) rewrites without a restart.
		if _, err := provisioner.WriteFileIfChanged(plan.jailPath, plan.jailContent, 0o600); err != nil {
			return fail("render", fmt.Errorf("write nsjail config for %s %s: %w", def.Name, plan.version.ID, err))
		}
	}

	// 6. Write cgroup limits. The system stage already created the leaf
	// for every tenant; repeating it here keeps a direct runtime call (and
	// a resume after a reboot emptied cgroupfs) from launching unconfined.
	tenantCgroup := provisioner.TenantCgroupName(tenant.Username)
	if err := provisioner.EnsureTenantCgroup(p.cgroupBase, tenant); err != nil {
		return fail("cgroup", fmt.Errorf("write cgroup limits: %w", err))
	}

	// 7. Stop pools that are no longer desired (stale versions,
	// removed domains, runtime family switches) BEFORE starting new
	// ones — a default-version change reuses the unsuffixed socket
	// path, so the old master must release it first. If any desired
	// pool failed to resolve, preserve existing pools and files: they
	// are still desired and may be the last healthy service instance.
	if len(poolErrs) == 0 {
		if err := p.stopStalePools(tenant, plans); err != nil {
			return fail("cleanup", err)
		}
		if err := p.stopConflictingPoolOwners(tenant, plans); err != nil {
			return fail("cleanup", err)
		}
		if err := p.sweepStalePoolFiles(tenant, configDir, plans); err != nil {
			return fail("cleanup", err)
		}
	}

	// 8. Start (or leave running) each desired pool.
	var errs []error
	errs = append(errs, poolErrs...)
	for _, plan := range plans {
		changed, err := p.startPool(ctx, tenant, tenantCgroup, plan, filesChanged[plan.key], socketGID, account)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := linkLegacySocketName(p.socketDir, tenant.Username, plan.spec.SocketPath); err != nil {
			errs = append(errs, fmt.Errorf("keep legacy socket name for pool %s: %w", plan.key, err))
		}
		if changed {
			result.Changed++
			result.Messages = append(result.Messages, fmt.Sprintf("runtime started: %s %s", tenant.Runtime.Runtime, plan.version.ID))
		}
	}

	if len(errs) > 0 {
		err := errors.Join(errs...)
		p.emitRuntimeProgress(tenant, "provision", "provision", "failed", err.Error(), err)
		return result, err
	}
	if err := p.clearDegraded(tenant, true, fmt.Sprintf("%s runtime for %s is running again", tenant.Runtime.Runtime, tenant.Username)); err != nil {
		p.emitRuntimeProgress(tenant, "provision", "health_report", "failed", "runtime health report failed", err)
		return result, err
	}
	p.emitRuntimeProgress(tenant, "provision", "provision", "completed", "runtime provision completed", nil)
	return result, nil
}

// provisionStatic is called with the tenant operation lock held. A static
// runtime is converged only after every old supervisor and its artifacts stop.
func (p *Provisioner) provisionStatic(tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	p.mu.Lock()
	before := len(p.supervisors[tenant.ID])
	p.mu.Unlock()
	err := p.stopStalePools(tenant, nil)
	p.mu.Lock()
	result := &provisioner.Result{Changed: before - len(p.supervisors[tenant.ID])}
	p.mu.Unlock()
	if err != nil {
		return result, err
	}
	return result, p.clearDegraded(tenant, false, fmt.Sprintf("%s no longer runs an application runtime", tenant.Username))
}

// buildPoolPlans resolves the desired pool set for a tenant. The
// returned poolErrs are per-pool resolution failures (unknown version)
// that must not block sibling pools; a nil plans slice with an error
// means the whole tenant fails.
func (p *Provisioner) buildPoolPlans(tenant *provisioner.TenantInfo, def *Definition) ([]poolPlan, []error, error) {
	if def.Name == provisioner.PHPRuntimeName {
		versions, err := provisioner.PHPPoolVersions(tenant)
		if err != nil {
			return nil, nil, err
		}
		budget := tenant.Limits.MaxEntryProcs
		if budget == 0 {
			budget = defaultPHPMaxChildren
		}
		if uint64(len(versions)) > uint64(budget) {
			return nil, nil, fmt.Errorf("max entry processes %d cannot serve %d PHP pools", budget, len(versions))
		}
		var plans []poolPlan
		var poolErrs []error
		for _, v := range versions {
			vd, err := def.GetVersion(v)
			if err != nil {
				poolErrs = append(poolErrs, err)
				continue
			}
			resolved := *vd
			if p.plat != nil {
				resolved.Binary = vd.BinaryForPlatform(def.Name, p.plat.ID())
			}
			spec, err := RenderPHPPoolSpec(tenant, def, &resolved, p.socketDir, p.runtimeConfigBase, v, len(versions))
			if err != nil {
				poolErrs = append(poolErrs, fmt.Errorf("render pool %s: %w", v, err))
				continue
			}
			if spec.Binary == "" {
				continue
			}
			plans = append(plans, poolPlan{
				key:      v,
				version:  &resolved,
				spec:     spec,
				patterns: phpPoolOrphanPatterns(tenant.Username, tenant.Runtime.Version, v),
			})
		}
		return plans, poolErrs, nil
	}

	vd, err := def.GetVersion(tenant.Runtime.Version)
	if err != nil {
		return nil, nil, err
	}
	resolved := *vd
	if p.plat != nil {
		resolved.Binary = vd.BinaryForPlatform(def.Name, p.plat.ID())
	}
	spec, err := RenderLaunchSpec(tenant, def, &resolved, p.socketDir, p.runtimeConfigBase)
	if err != nil {
		return nil, nil, fmt.Errorf("render launch spec: %w", err)
	}
	if spec.Binary == "" {
		return nil, nil, nil
	}
	return []poolPlan{{key: singlePoolKey, version: &resolved, spec: spec}}, nil, nil
}

// startPool launches one pool's supervisor unless the running one is
// already serving an identical spec. Returns whether anything changed.
func (p *Provisioner) startPool(
	ctx context.Context,
	tenant *provisioner.TenantInfo,
	tenantCgroup string,
	plan poolPlan,
	filesChanged bool,
	socketGID int,
	account tenantcmd.Credential,
) (bool, error) {
	spec := plan.spec
	if err := p.ensurePoolArtifactsAvailable(tenant.ID, plan); err != nil {
		return false, err
	}

	var launchCmd []string
	if p.launcher.Sandboxed() {
		launchCmd = append([]string{plan.jailPath, spec.Binary}, spec.Args...)
	} else {
		launchCmd = append([]string{spec.Binary}, spec.Args...)
	}
	launchReq := LaunchRequest{
		Command: launchCmd,
		Dir:     spec.WorkDir,
	}
	// A jailed runtime gets its env from the jail config's envar entries
	// and its ids from the jail's uid and gid maps. The direct launcher,
	// which has no jail, sets the env on the process and drops a root
	// launch to the tenant account; Provision has refused tenant env for
	// it, so that env is definition env.
	if !p.launcher.Sandboxed() {
		launchReq.Env = spec.Env
		launchReq.Tenant = &account
	}
	// Linux clone3 places the process in the tenant cgroup atomically, before
	// either nsjail or a direct runtime can fork. Nsjail's own cgroup manager
	// stays disabled, so all descendants inherit the same accounting leaf.
	if !IsDarwin() {
		launchReq.CgroupDir = filepath.Join(p.cgroupBase, tenantCgroup)
	}

	// Skip guard: a healthy supervisor whose launch request and
	// generated files are unchanged keeps running. Without this every
	// reconcile tick restarted every tenant's runtime — the reconciler
	// assumes provisioner idempotence.
	p.mu.Lock()
	existing := p.supervisors[tenant.ID][plan.key]
	p.mu.Unlock()
	if existing != nil && !existing.sv.IsStopped() && !filesChanged && !existing.jailDirty &&
		existing.socketPath == spec.SocketPath && launchRequestEqual(existing.sv.Request(), launchReq) {
		select {
		case <-existing.sv.Done():
			// Restarts exhausted. Replace the stopped pool below.
		default:
			generation := existing.sv.runningGeneration()
			if generation == 0 {
				// Keep the listener and queued connections through crash backoff.
				return false, fmt.Errorf("runtime pool %s is restarting", plan.key)
			}
			if err := existing.checkReady(ctx, plan, generation); err != nil {
				// Cancellation and a concurrent restart say nothing about
				// the next child's health. Keep the listener and its queue.
				// Neither does silence: a restarted process can be busy with
				// the backlog queued while it was down.
				if errors.Is(err, ctx.Err()) || errors.Is(err, errPoolNoAnswer) ||
					existing.sv.runningGeneration() != generation {
					return false, err
				}
				return false, errors.Join(err, p.cleanFailedPool(tenant.ID, plan.key, existing))
			}
			return false, existing.confirmGeneration(plan.key, generation)
		}
	}

	if existing != nil {
		if err := stopPoolEntry(existing); err != nil {
			return false, fmt.Errorf("stop existing supervisor for pool %s: %w", plan.key, err)
		}
		if err := p.removeReplacedPoolArtifacts(existing, plan); err != nil {
			return false, err
		}
		p.deletePoolEntryIf(tenant.ID, plan.key, existing)
	}

	if !p.launcher.Sandboxed() && os.Geteuid() == 0 && plan.version.ConfigTemplate == phpFPMPoolTemplate {
		if err := archiveRootPHPLog(tenant.HomeDir); err != nil {
			return false, fmt.Errorf("prepare direct PHP log for pool %s: %w", plan.key, err)
		}
	}

	var listener *poolListener
	if spec.SocketPath != "" {
		var err error
		listener, err = openPoolListener(p.socketDir, tenant.Username, spec.SocketPath, socketGID)
		if err != nil {
			return false, fmt.Errorf("open socket for pool %s: %w", plan.key, err)
		}
		launchReq.ExtraFiles = []*os.File{listener.file}
	}

	tenantID, username, runtimeName, version := tenant.ID, tenant.Username, tenant.Runtime.Runtime, plan.version.ID
	onDegraded := func() {
		// No process or future launch can use this listener. Release its
		// backlog now. stopPoolEntry joins this callback before cleanup.
		if err := listener.Close(); err != nil {
			slog.Error("close degraded pool listener", "tenant", tenantID, "pool", plan.key, "error", err)
		}
		p.markDegraded(tenantID, username, runtimeName, version)
	}
	sv := NewSupervisor(p.launcher, onDegraded, tenantID, username, runtimeName, version, launchReq)
	if len(plan.patterns) > 0 {
		sv.SetOrphanPatterns(plan.patterns)
	}
	entry := &poolEntry{sv: sv, socketPath: spec.SocketPath, listener: listener, jailPath: plan.jailPath}
	if len(spec.GeneratedFiles) > 0 {
		entry.confPath = spec.GeneratedFiles[0].Path
	}

	p.mu.Lock()
	if p.supervisors[tenant.ID] == nil {
		p.supervisors[tenant.ID] = make(map[string]*poolEntry)
	}
	p.supervisors[tenant.ID][plan.key] = entry
	p.mu.Unlock()

	go func() { // #nosec G118 -- supervisor runs for the tenant's lifetime; request-scoped ctx would cancel on response return
		if err := sv.Start(context.Background()); err != nil {
			slog.Warn("supervisor exited", "tenant", tenantID, "pool", plan.key, "error", err)
		}
	}()

	// Wait until the supervisor has actually launched a process even
	// when no socket health check is configured. Returning while Start
	// is still in flight lets a concurrent reconcile see IsRunning=false
	// and replace the supervisor, producing duplicate processes.
	select {
	case <-sv.Started():
	case <-ctx.Done():
		cleanupErr := p.cleanFailedPool(tenant.ID, plan.key, entry)
		return false, errors.Join(fmt.Errorf("runtime launch canceled: %w", ctx.Err()), cleanupErr)
	}
	generation := sv.runningGeneration()
	if generation == 0 {
		cleanupErr := p.cleanFailedPool(tenant.ID, plan.key, entry)
		return false, errors.Join(
			fmt.Errorf("runtime failed to start for %s %s", tenant.Runtime.Runtime, plan.version.ID),
			cleanupErr,
		)
	}
	p.emitRuntimeProgress(tenant, "provision", "launch", "completed", "runtime supervisor launched", nil)

	if spec.HealthCheck.Type == "socket_connect" {
		p.emitRuntimeProgress(tenant, "provision", "health_check", "started", "waiting for runtime socket", nil)
	}
	if err := entry.checkReady(ctx, plan, generation); err != nil {
		return false, errors.Join(err, p.cleanFailedPool(tenant.ID, plan.key, entry))
	}
	if err := entry.confirmGeneration(plan.key, generation); err != nil {
		return false, err
	}
	if spec.HealthCheck.Type == "socket_connect" {
		p.emitRuntimeProgress(tenant, "provision", "health_check", "completed", "runtime socket ready", nil)
	}
	return true, nil
}

// checkReady validates the name even when protocol checks are disabled.
// Never send a probe to a replacement socket.
func (entry *poolEntry) checkReady(ctx context.Context, plan poolPlan, generation uint64) error {
	spec := plan.spec
	if err := entry.listener.verify(spec.SocketPath); err != nil {
		return fmt.Errorf("runtime socket identity for pool %s: %w", plan.key, err)
	}
	if spec.HealthCheck.Type != "socket_connect" {
		entry.probedGeneration = 0
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("check runtime pool %s: %w", plan.key, err)
	}
	// Busy workers may leave probes queued. Reuse a successful answer only
	// while the same process is serving this listener.
	if entry.probedGeneration != generation {
		timeout, err := time.ParseDuration(spec.HealthCheck.Timeout)
		if err != nil {
			timeout = 10 * time.Second
		}
		if err := waitForPool(ctx, spec.SocketPath, timeout, probeFor(plan.version), entry.listener); err != nil {
			return fmt.Errorf("runtime health check failed for pool %s: %w", plan.key, err)
		}
	}
	entry.probedGeneration = generation
	return nil
}

// A reply racing a restart cannot prove readiness for the replacement.
// Leave its listener in place and retry on the next reconciliation.
func (entry *poolEntry) confirmGeneration(key string, generation uint64) error {
	if entry.sv.runningGeneration() != generation {
		return fmt.Errorf("runtime pool %s is restarting", key)
	}
	return nil
}

func stopSupervisor(sv *Supervisor) error {
	if err := sv.Stop(); err != nil {
		return err
	}
	return sv.WaitStopped()
}

// stopPoolEntry stops a pool's supervisor, then releases the agent's
// listening socket. A pool whose process could not be stopped keeps it, since
// that process may still be serving it.
func stopPoolEntry(entry *poolEntry) error {
	if err := stopSupervisor(entry.sv); err != nil {
		return err
	}
	if err := entry.listener.Close(); err != nil {
		return fmt.Errorf("close socket %s: %w", entry.socketPath, err)
	}
	return nil
}

func (p *Provisioner) cleanFailedPool(tenantID, key string, entry *poolEntry) error {
	if err := stopPoolEntry(entry); err != nil {
		return err
	}
	if entry.socketPath != "" {
		if err := p.removePoolSocket(entry.socketPath); err != nil {
			return fmt.Errorf("remove socket %s after failed launch: %w", entry.socketPath, err)
		}
	}
	p.deletePoolEntryIf(tenantID, key, entry)
	return nil
}

func poolJailPath(configDir string, tenant *provisioner.TenantInfo, plan poolPlan) string {
	if tenant.Runtime.Runtime == provisioner.PHPRuntimeName && plan.key != tenant.Runtime.Version {
		return filepath.Join(configDir, "nsjail-php-"+plan.key+".cfg")
	}
	return filepath.Join(configDir, "nsjail.cfg")
}

func (p *Provisioner) removeReplacedPoolArtifacts(existing *poolEntry, plan poolPlan) error {
	newConfPath := ""
	if len(plan.spec.GeneratedFiles) > 0 {
		newConfPath = plan.spec.GeneratedFiles[0].Path
	}
	var errs []error
	for _, artifact := range []struct {
		kind   string
		path   string
		keep   string
		always bool
	}{
		{kind: "config", path: existing.confPath, keep: newConfPath},
		{kind: "jail config", path: existing.jailPath, keep: plan.jailPath},
		// A killed process can leave its Unix socket inode behind. Remove
		// it even when the replacement reuses the same path.
		{kind: "socket", path: existing.socketPath, always: true},
	} {
		if artifact.path == "" || (!artifact.always && artifact.path == artifact.keep) {
			continue
		}
		remove := os.Remove
		if artifact.kind == "socket" {
			remove = p.removePoolSocket
		}
		if err := remove(artifact.path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove replaced pool %s %s: %w", artifact.kind, artifact.path, err))
		}
	}
	return errors.Join(errs...)
}

func poolPlanArtifactPaths(plan poolPlan) []string {
	paths := []string{plan.spec.SocketPath, plan.jailPath}
	for _, generated := range plan.spec.GeneratedFiles {
		paths = append(paths, generated.Path)
	}
	return paths
}

func desiredPoolArtifactOwners(plans []poolPlan) map[string]string {
	owners := make(map[string]string, len(plans)*3)
	for _, plan := range plans {
		for _, path := range poolPlanArtifactPaths(plan) {
			if path != "" {
				owners[path] = plan.key
			}
		}
	}
	return owners
}

func poolEntryArtifactPaths(entry *poolEntry) []string {
	return []string{entry.socketPath, entry.jailPath, entry.confPath}
}

// removeStoppedPoolArtifacts removes every artifact owned by a stopped
// process except config files already rendered for a desired successor.
// Socket inodes are always unlinked: even when the name transfers to a
// successor, the old listener's inode must be released before launch.
func (p *Provisioner) removeStoppedPoolArtifacts(entry *poolEntry, claimedBy map[string]string) error {
	var errs []error
	for _, artifact := range []struct {
		kind              string
		path              string
		preserveIfClaimed bool
	}{
		{kind: "config", path: entry.confPath, preserveIfClaimed: true},
		{kind: "jail config", path: entry.jailPath, preserveIfClaimed: true},
		{kind: "socket", path: entry.socketPath},
	} {
		if artifact.path == "" || (artifact.preserveIfClaimed && claimedBy[artifact.path] != "") {
			continue
		}
		remove := os.Remove
		if artifact.kind == "socket" {
			remove = p.removePoolSocket
		}
		if err := remove(artifact.path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove stopped pool %s %s: %w", artifact.kind, artifact.path, err))
		}
	}
	return errors.Join(errs...)
}

// stopConflictingPoolOwners handles path transfers between desired keys.
// A default-version change can make two still-desired PHP versions exchange
// the unsuffixed and versioned paths. Stop every incumbent involved in that
// transfer before any replacement launches, preventing live socket owners
// from racing the new process.
func (p *Provisioner) stopConflictingPoolOwners(tenant *provisioner.TenantInfo, plans []poolPlan) error {
	claimedBy := desiredPoolArtifactOwners(plans)
	p.mu.Lock()
	conflicting := make(map[string]*poolEntry)
	for key, entry := range p.supervisors[tenant.ID] {
		for _, path := range poolEntryArtifactPaths(entry) {
			if owner := claimedBy[path]; path != "" && owner != "" && owner != key {
				conflicting[key] = entry
				break
			}
		}
	}
	p.mu.Unlock()

	var errs []error
	for key, entry := range conflicting {
		if err := stopPoolEntry(entry); err != nil {
			errs = append(errs, fmt.Errorf("stop pool %s before artifact handoff for tenant %s: %w", key, tenant.ID, err))
			continue
		}
		if err := p.removeStoppedPoolArtifacts(entry, claimedBy); err != nil {
			errs = append(errs, fmt.Errorf("clean pool %s before artifact handoff for tenant %s: %w", key, tenant.ID, err))
			continue
		}
		p.deletePoolEntryIf(tenant.ID, key, entry)
	}
	return errors.Join(errs...)
}

// ensurePoolArtifactsAvailable is a fail-safe for partial plans. Cleanup is
// intentionally skipped when another desired version cannot resolve, but a
// valid sibling must not launch onto paths still owned by the preserved pool.
func (p *Provisioner) ensurePoolArtifactsAvailable(tenantID string, plan poolPlan) error {
	desired := make(map[string]bool, len(plan.spec.GeneratedFiles)+2)
	for _, path := range poolPlanArtifactPaths(plan) {
		if path != "" {
			desired[path] = true
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, entry := range p.supervisors[tenantID] {
		if key == plan.key {
			continue
		}
		for _, path := range poolEntryArtifactPaths(entry) {
			if desired[path] {
				return fmt.Errorf("pool %s cannot use artifact %s while it is owned by pool %s", plan.key, path, key)
			}
		}
	}
	return nil
}

// stopStalePools stops supervised pools that are not in the desired plan set.
// Config and jail files already rendered for a successor are preserved, while
// socket inodes are always unlinked before a successor can reuse their names.
func (p *Provisioner) stopStalePools(tenant *provisioner.TenantInfo, plans []poolPlan) error {
	desired := make(map[string]bool, len(plans))
	claimedBy := desiredPoolArtifactOwners(plans)
	for _, plan := range plans {
		desired[plan.key] = true
	}

	p.mu.Lock()
	stale := make(map[string]*poolEntry)
	for key, entry := range p.supervisors[tenant.ID] {
		if desired[key] {
			continue
		}
		stale[key] = entry
	}
	p.mu.Unlock()

	var errs []error
	for key, entry := range stale {
		if err := stopPoolEntry(entry); err != nil {
			errs = append(errs, fmt.Errorf("stop stale pool %s for tenant %s: %w", key, tenant.ID, err))
			continue
		}
		if err := p.removeStoppedPoolArtifacts(entry, claimedBy); err != nil {
			errs = append(errs, fmt.Errorf("clean stale pool %s for tenant %s: %w", key, tenant.ID, err))
			continue
		}
		p.deletePoolEntryIf(tenant.ID, key, entry)
	}
	return errors.Join(errs...)
}

// sweepStalePoolFiles removes default and per-version PHP configs, jail
// configs, and sockets that no supervised entry owns — leftovers from
// a previous agent process whose in-memory registry died with it. It also
// runs for non-PHP runtimes so a family switch cannot strand the previous
// PHP pool artifacts or leave a stale default socket blocking the new runtime.
// Deterministic naming makes every managed artifact discoverable.
func (p *Provisioner) sweepStalePoolFiles(tenant *provisioner.TenantInfo, configDir string, plans []poolPlan) error {
	keepFiles := make(map[string]bool, len(plans)*2)
	for _, plan := range plans {
		keepFiles[plan.jailPath] = true
		for _, generated := range plan.spec.GeneratedFiles {
			keepFiles[generated.Path] = true
		}
	}
	// A tracked pool owns the name even while its supervisor backs off.
	// Replacement cleanup removes it after joining the supervisor.
	keepSockets := make(map[string]bool, len(plans))
	p.mu.Lock()
	for _, entry := range p.supervisors[tenant.ID] {
		if entry.socketPath != "" {
			keepSockets[entry.socketPath] = true
		}
	}
	p.mu.Unlock()
	type staleTarget struct {
		pattern string
		keep    map[string]bool
	}
	targets := []staleTarget{
		{pattern: filepath.Join(configDir, tenant.Username+".conf"), keep: keepFiles},
		{pattern: filepath.Join(configDir, "php-*.conf"), keep: keepFiles},
		{pattern: filepath.Join(configDir, "nsjail.cfg"), keep: keepFiles},
		{pattern: filepath.Join(configDir, "nsjail-php-*.cfg"), keep: keepFiles},
	}
	keepLegacy := make(map[string]bool, len(plans))
	for _, plan := range plans {
		if plan.spec.SocketPath != "" {
			keepLegacy[filepath.Join(p.socketDir, filepath.Base(plan.spec.SocketPath))] = true
		}
	}
	var errs []error
	for _, target := range targets {
		matches, err := filepath.Glob(target.pattern)
		if err != nil {
			errs = append(errs, fmt.Errorf("resolve stale pool file pattern %s: %w", target.pattern, err))
			continue
		}
		for _, match := range matches {
			if target.keep[match] {
				continue
			}
			if err := os.Remove(match); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("remove stale pool file %s for tenant %s: %w", match, tenant.ID, err))
			}
		}
	}
	return errors.Join(errors.Join(errs...), p.sweepSocketEntries(tenant.Username, keepSockets, keepLegacy))
}

// sweepTenantSocketFiles removes tenant-local sockets and legacy aliases even
// after an agent restart has lost the in-memory supervisor registry.
func (p *Provisioner) sweepTenantSocketFiles(username string) error {
	return p.sweepSocketEntries(username, nil, nil)
}

func (p *Provisioner) deletePoolEntryIf(tenantID, key string, expected *poolEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if pools, ok := p.supervisors[tenantID]; ok {
		if pools[key] != expected {
			return
		}
		delete(pools, key)
		if len(pools) == 0 {
			delete(p.supervisors, tenantID)
		}
	}
}

// launchRequestEqual reports whether two launch requests would spawn
// an identical process. Env is rendered sorted, so slice equality is
// exact.
func launchRequestEqual(a, b LaunchRequest) bool {
	return slices.Equal(a.Command, b.Command) &&
		slices.Equal(a.Env, b.Env) &&
		a.Dir == b.Dir &&
		a.CgroupDir == b.CgroupDir &&
		sameAccount(a.Tenant, b.Tenant)
}

// sameAccount reports whether two launch accounts name the same ids.
func sameAccount(a, b *tenantcmd.Credential) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// phpPoolOrphanPatterns scopes orphan reaping to one pool. The
// default pool keeps the historical username patterns; override pools
// match their own conf path and pool title so reaping can never kill
// a sibling pool's master or workers.
func phpPoolOrphanPatterns(username, tenantVersion, effective string) []string {
	if effective == tenantVersion {
		return orphanKillPatterns(username)
	}
	quotedUser := regexp.QuoteMeta(username)
	quotedVer := regexp.QuoteMeta(effective)
	return []string{
		// Master: "php-fpm: master process (.../<user>/php-<ver>.conf)".
		fmt.Sprintf("/%s/php-%s\\.conf", quotedUser, quotedVer),
		// Workers: "php-fpm: pool <user>.php-<ver>".
		fmt.Sprintf("php-fpm: pool %s\\.php-%s($|[[:space:]])", quotedUser, quotedVer),
	}
}

// Deprovision stops the runtime process and cleans up config/cgroup
// state. Every step is attempted; failures are joined and returned so
// the orchestrator reports the tenant unconverged and the idempotent
// retry re-runs the cleanup — warn-only teardown left orphaned config
// dirs and cgroups behind a "successful" delete.
func (p *Provisioner) Deprovision(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if tenant == nil {
		return nil, fmt.Errorf("deprovision runtime: tenant is nil")
	}
	// Teardown only needs a path-safe name, so it still reaches state left
	// by a tenant whose name is now reserved.
	if err := platform.ValidateAccountName(tenant.Username); err != nil {
		return nil, err
	}
	unlockTenant := p.lockTenant(tenant.ID)
	defer unlockTenant()

	result := &provisioner.Result{}
	p.emitRuntimeProgress(tenant, "deprovision", "deprovision", "started", "runtime deprovision started", nil)

	var errs []error
	allSupervisorsStopped := true

	// Stop every pool supervisor and remove its socket file.
	p.mu.Lock()
	pools := p.supervisors[tenant.ID]
	p.mu.Unlock()
	for key, entry := range pools {
		if err := stopPoolEntry(entry); err != nil {
			errs = append(errs, fmt.Errorf("stop supervisor %s for %s: %w", key, tenant.Username, err))
			allSupervisorsStopped = false
			continue
		}
		if entry.socketPath != "" {
			if err := p.removePoolSocket(entry.socketPath); err != nil {
				errs = append(errs, fmt.Errorf("remove socket %s: %w", entry.socketPath, err))
				continue
			}
		}
		p.deletePoolEntryIf(tenant.ID, key, entry)
	}
	// Config and cgroup state is shared by every pool. If even one process
	// could not be stopped, preserve those resources (and its socket) so the
	// next idempotent deprovision can retry without stranding a live process.
	if allSupervisorsStopped {
		if err := p.sweepTenantSocketFiles(tenant.Username); err != nil {
			errs = append(errs, err)
		}
		if err := p.removeTenantSocketDir(tenant.Username); err != nil {
			errs = append(errs, err)
		}

		// Remove generated config files.
		configDir := filepath.Join(p.runtimeConfigBase, tenant.Username)
		if err := os.RemoveAll(configDir); err != nil {
			errs = append(errs, fmt.Errorf("remove runtime config dir %s: %w", configDir, err))
		}

		// Remove cgroup.
		tenantCgroup := provisioner.TenantCgroupName(tenant.Username)
		if err := provisioner.RemoveCgroup(p.cgroupBase, tenantCgroup); err != nil {
			errs = append(errs, fmt.Errorf("remove cgroup %s: %w", tenantCgroup, err))
		}
	}

	if len(errs) > 0 {
		err := errors.Join(errs...)
		p.emitRuntimeProgress(tenant, "deprovision", "deprovision", "failed", "runtime deprovision failed", err)
		return result, err
	}

	result.Changed++
	result.Messages = append(result.Messages, "runtime stopped: "+tenant.Username)
	if err := p.clearDegraded(tenant, false, fmt.Sprintf("runtime for %s was removed", tenant.Username)); err != nil {
		p.emitRuntimeProgress(tenant, "deprovision", "health_report", "failed", "runtime health report failed", err)
		return result, err
	}
	p.emitRuntimeProgress(tenant, "deprovision", "deprovision", "completed", "runtime deprovision completed", nil)
	return result, nil
}

// Suspend stops the runtime processes without cleaning up config.
func (p *Provisioner) Suspend(_ context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	if tenant == nil {
		return nil, fmt.Errorf("suspend runtime: tenant is nil")
	}
	// See Deprovision: stopping processes needs only a path-safe name.
	if err := platform.ValidateAccountName(tenant.Username); err != nil {
		return nil, err
	}
	unlockTenant := p.lockTenant(tenant.ID)
	defer unlockTenant()

	p.emitRuntimeProgress(tenant, "suspend", "suspend", "started", "runtime suspend started", nil)
	p.mu.Lock()
	pools := p.supervisors[tenant.ID]
	p.mu.Unlock()
	var errs []error
	allSupervisorsStopped := true
	for key, entry := range pools {
		if err := stopPoolEntry(entry); err != nil {
			errs = append(errs, fmt.Errorf("stop supervisor %s for %s: %w", key, tenant.Username, err))
			allSupervisorsStopped = false
			continue
		}
		if entry.socketPath != "" {
			if err := p.removePoolSocket(entry.socketPath); err != nil {
				errs = append(errs, fmt.Errorf("remove socket %s on suspend: %w", entry.socketPath, err))
				continue
			}
		}
		p.deletePoolEntryIf(tenant.ID, key, entry)
	}
	// A failed supervisor may still be serving its socket. Sweep only after
	// every tracked process is known stopped; successful entries already had
	// their exact socket removed above.
	if allSupervisorsStopped {
		if err := p.sweepTenantSocketFiles(tenant.Username); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		err := errors.Join(errs...)
		p.emitRuntimeProgress(tenant, "suspend", "suspend", "failed", "runtime suspend failed", err)
		return &provisioner.Result{}, err
	}
	result := &provisioner.Result{Changed: 1, Messages: []string{"runtime suspended: " + tenant.Username}}
	if err := p.clearDegraded(tenant, false, fmt.Sprintf("runtime for %s is stopped: tenant suspended", tenant.Username)); err != nil {
		p.emitRuntimeProgress(tenant, "suspend", "health_report", "failed", "runtime health report failed", err)
		return result, err
	}
	p.emitRuntimeProgress(tenant, "suspend", "suspend", "completed", "runtime suspend completed", nil)
	return result, nil
}

// Resume restarts the runtime process (delegates to Provision).
func (p *Provisioner) Resume(ctx context.Context, tenant *provisioner.TenantInfo) (*provisioner.Result, error) {
	return p.Provision(ctx, tenant)
}

// Validate checks that runtime definitions were loaded.
func (p *Provisioner) Validate(_ context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.defs) == 0 {
		return fmt.Errorf("no runtime definitions loaded")
	}
	return nil
}

// resolveSeccomp maps a runtime def's nsjail_profile (e.g. "php.cfg")
// to a Kafel policy file path under the agent's profiles dir.
//
// A def that declares no profile yields "" with no error: that runtime
// has no seccomp policy by design and still runs under namespace +
// cgroup confinement.
//
// A def that declares a profile whose path is invalid, whose file is
// absent, or whose directory entry is not a regular file depends on
// require_nsjail.
// With it set, this is fail-closed: Provision refuses rather than
// silently dropping the seccomp layer while the operator believes
// isolation is mandatory. With it unset (dev/legacy), the profile is
// tolerated and seccomp is skipped — a fresh node whose bootstrap has
// not yet written profiles still launches tenants with namespace +
// cgroup confinement.
func (p *Provisioner) resolveSeccomp(profile string) (string, error) {
	profile = strings.TrimSpace(profile)
	if profile == "" {
		return "", nil
	}
	cleanProfile := filepath.Clean(profile)
	if filepath.IsAbs(cleanProfile) || cleanProfile == "." || cleanProfile == ".." || strings.HasPrefix(cleanProfile, ".."+string(filepath.Separator)) {
		if p.requireNsjail {
			return "", fmt.Errorf("invalid seccomp profile %q: must be a relative path under nsjail profiles dir and runtimes.require_nsjail is set", profile)
		}
		return "", nil
	}
	if p.nsjailProfilesDir == "" {
		if p.requireNsjail {
			return "", fmt.Errorf("runtime declares seccomp profile %q but no nsjail profiles dir is configured and runtimes.require_nsjail is set", cleanProfile)
		}
		return "", nil
	}
	path := filepath.Join(p.nsjailProfilesDir, cleanProfile)
	info, err := os.Lstat(path)
	if err != nil {
		if p.requireNsjail {
			return "", fmt.Errorf("seccomp profile %q not found at %s and runtimes.require_nsjail is set; refusing to launch runtime without seccomp filter: %w", cleanProfile, path, err)
		}
		return "", nil
	}
	if !info.Mode().IsRegular() {
		if p.requireNsjail {
			return "", fmt.Errorf("seccomp profile %q at %s is not a regular file and runtimes.require_nsjail is set; refusing to launch runtime without seccomp filter", cleanProfile, path)
		}
		return "", nil
	}
	return path, nil
}

func (p *Provisioner) emitRuntimeProgress(tenant *provisioner.TenantInfo, operation, step, status, message string, err error) {
	if p.emitter == nil || tenant == nil {
		return
	}
	event := ProgressEvent{
		Operation: operation,
		Step:      step,
		Status:    status,
		TenantID:  tenant.ID,
		Username:  tenant.Username,
		Runtime:   tenant.Runtime.Runtime,
		Version:   tenant.Runtime.Version,
		Message:   message,
	}
	if err != nil {
		event.Error = err.Error()
	}
	p.emitter.EmitRuntimeProgress(event)
}

// markDegraded records that a supervisor of tenantID gave up and reports
// runtime_degraded. It runs on the supervisor's goroutine.
func (p *Provisioner) markDegraded(tenantID, username, runtimeName, version string) {
	p.degradedMu.Lock()
	defer p.degradedMu.Unlock()
	if p.store == nil {
		return
	}
	if err := p.store.Set(degradedBucket, tenantID, []byte(time.Now().UTC().Format(time.RFC3339))); err != nil {
		slog.Error("record degraded runtime", "tenant_id", tenantID, "error", err)
		return
	}
	if !p.emitHealth(HealthEvent{
		Type:     EventRuntimeDegraded,
		TenantID: tenantID,
		Username: username,
		Runtime:  runtimeName,
		Version:  version,
		Message: fmt.Sprintf("%s %s runtime for %s stopped restarting after %d consecutive failures",
			runtimeName, version, username, defaultMaxFailures),
	}) {
		slog.Warn("degraded runtime event not queued", "tenant_id", tenantID)
	}
}

// clearDegraded reports runtime_recovered once for a tenant recorded as
// degraded, now that its runtime is in the desired state. Provision passes
// requireRunning: the check runs under degradedMu, so a pool that gives up
// at the same moment is recorded after this recovery, never before it.
func (p *Provisioner) clearDegraded(tenant *provisioner.TenantInfo, requireRunning bool, message string) error {
	if p.store == nil || p.emitter == nil {
		return nil
	}
	p.degradedMu.Lock()
	defer p.degradedMu.Unlock()
	marked, err := p.store.Get(degradedBucket, tenant.ID)
	if err != nil {
		return fmt.Errorf("read degraded runtime record for %s: %w", tenant.ID, err)
	}
	if marked == nil || (requireRunning && !p.poolsRunning(tenant.ID)) {
		return nil
	}
	// Keep the recovery record until the event is durably queued. A crash
	// between enqueue and delete may repeat a recovery, but cannot lose it.
	if !p.emitHealth(HealthEvent{
		Type:     EventRuntimeRecovered,
		TenantID: tenant.ID,
		Username: tenant.Username,
		Runtime:  tenant.Runtime.Runtime,
		Message:  message,
	}) {
		return fmt.Errorf("queue recovered runtime event for %s", tenant.ID)
	}
	if err := p.store.Delete(degradedBucket, tenant.ID); err != nil {
		return fmt.Errorf("clear degraded runtime record for %s: %w", tenant.ID, err)
	}
	return nil
}

// poolsRunning checks every pool again before reporting recovery. A process
// can restart while a sibling is being provisioned.
func (p *Provisioner) poolsRunning(tenantID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pools := p.supervisors[tenantID]
	if len(pools) == 0 {
		return false
	}
	for _, entry := range pools {
		generation := entry.sv.runningGeneration()
		if entry.sv.IsStopped() || generation == 0 || (entry.probedGeneration != 0 && entry.probedGeneration != generation) {
			return false
		}
	}
	return true
}

func (p *Provisioner) emitHealth(event HealthEvent) bool {
	if p.emitter == nil {
		return false
	}
	return p.emitter.EmitRuntimeHealth(event)
}
