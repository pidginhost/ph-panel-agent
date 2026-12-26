// Package sites serves SiteService: it takes a static site's archive, makes
// its versions live and removes them. The file worker does everything inside
// a home, as the tenant; the web provisioner writes the rules and reloads
// nginx. This package puts the two in order.
//
// Locks are taken in one order: the account's (state.TenantLocks), the
// site's, the node's nginx config lock. A deploy holds its site's lock for
// minutes, so it never waits for the account's while it does; a caller that
// holds the account's lock waits only briefly for a site's.
package sites

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
	"github.com/pidginhost/ph-panel-agent/internal/staging"
	"github.com/pidginhost/ph-panel-agent/internal/state"
)

const (
	// sweepInterval is how often expired upload slots are removed, and
	// pruneInterval how often the leftovers of killed workers are.
	sweepInterval = 15 * time.Minute
	pruneInterval = time.Hour
	// pruneTimeout bounds the prune of one site, cleanupTimeout the removal
	// of a version that did not go live, which goes on when its caller is
	// gone, and removeTimeout the removal of a whole site.
	pruneTimeout   = 2 * time.Minute
	cleanupTimeout = 30 * time.Second
	removeTimeout  = 2 * time.Minute
	// accountSiteWait is how long a caller that holds the account's lock
	// waits for a site at work, and idleSiteWait how long the hourly prune
	// does before it leaves the site to the next hour.
	accountSiteWait = 5 * time.Second
	idleSiteWait    = 100 * time.Millisecond
	// extractWait is how long a deploy waits for its turn to unpack, and
	// extractTimeout how long it may take then. 2 GiB in 50,000 files takes
	// a slow disk minutes.
	extractWait    = 2 * time.Minute
	extractTimeout = 15 * time.Minute
)

// extractionPlaces is how many archives a node with cpus processors unpacks
// at the same time. Each keeps one busy and the disk too, and takes up to
// some 200 MB of memory outside the account's limits, so half the processors
// and at most four. Two at least: one account must not hold up the others.
func extractionPlaces(cpus int) int { return min(max(cpus/2, 2), 4) }

// Worker runs one operation in a tenant's home, as the tenant.
type Worker interface {
	Site(ctx context.Context, t *files.TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error)
}

// WebServer is what the service needs of the web provisioner.
type WebServer interface {
	LoadedAccount(id string) map[string]bool
	ActivateStatic(ctx context.Context, a nginx.StaticActivation) error
	StaticStatus(domain string) nginx.StaticStatus
	StaticRouting(id, user string, names []string) []nginx.Routing
	// StaticSiteInUse reports whether nginx may serve a site. An error
	// means that nobody knows.
	StaticSiteInUse(site string) (bool, error)
}

// Tenants finds the home and the system user of an account: Resolve by its id
// in the stored desired state, Info from a desired state the caller has read.
type Tenants interface {
	Resolve(tenantID string) (*files.TenantInfo, error)
	Info(t *agentv1.Tenant) (*files.TenantInfo, error)
}

// Deps is what a Service works with.
type Deps struct {
	DiskLimitMB func(context.Context, string) (uint64, error)
	Store       *state.Store
	Tenants     Tenants
	Worker      Worker
	Web         WebServer
	// StagingRoot is the agent-owned directory of the upload slots.
	StagingRoot string
	// ReleaseRoot is the optional parent of independently limited tenant storage.
	ReleaseRoot string
	// Reapply asks for a provisioning pass of an account. It must not block.
	Reapply func(tenantID string)
	Logger  *slog.Logger
}

// Service implements SiteService.
type Service struct {
	agentv1.UnimplementedSiteServiceServer

	diskLimitMB  func(context.Context, string) (uint64, error)
	store        *state.Store
	tenants      Tenants
	worker       Worker
	web          WebServer
	staging      *staging.Staging
	releaseRoot  string
	volumeWrites state.TenantLocks
	reapply      func(tenantID string)
	log          *slog.Logger

	// sites holds one lock per site, by the site's name: around a deploy,
	// an activation, a prune, a removal and the linking done for a pass.
	// Every ActivateStatic runs inside it, so two never wait for one site.
	sites    state.TenantLocks
	results  *results
	checks   chan modeCheck
	linkWait time.Duration
	// removeLimit bounds the worker of one removal.
	removeLimit time.Duration
	// extractions has a place for each archive unpacked at the same time,
	// unpacking a lock per account: a customer takes one place at most.
	// extractWait is how long a deploy waits for them, and extractLimit
	// bounds the worker of one extraction.
	extractions  chan struct{}
	unpacking    state.TenantLocks
	extractWait  time.Duration
	extractLimit time.Duration
	// spare reports how many bytes the disk of a folder can take with the
	// node's reserve kept free.
	spare func(dir string) (uint64, error)
}

// NewService returns a service that still needs Run for its background work.
func NewService(d Deps) *Service {
	return &Service{
		diskLimitMB: d.DiskLimitMB,
		store:       d.Store,
		tenants:     d.Tenants,
		worker:      d.Worker,
		web:         d.Web,
		releaseRoot: d.ReleaseRoot,
		staging:     staging.New(d.StagingRoot, archiveName),
		reapply:     d.Reapply,
		log:         d.Logger,
		results:     newResults(),
		checks:      make(chan modeCheck, 64),
		linkWait:    accountSiteWait,

		removeLimit:  removeTimeout,
		extractions:  make(chan struct{}, extractionPlaces(runtime.NumCPU())),
		extractWait:  extractWait,
		extractLimit: extractTimeout,
		spare:        staging.SpareBytes,
	}
}

// Run sweeps expired uploads, prunes every static site each hour and settles
// the routing choice of finished activations, until ctx ends. It returns once
// all of that has stopped.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.staging.RunSweeper(ctx, sweepInterval, s.log) })
	wg.Go(func() {
		ticker := time.NewTicker(pruneInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.pruneAll(ctx)
			}
		}
	})
	for {
		select {
		case <-ctx.Done():
			return
		case c := <-s.checks:
			// One account's long pass must not hold up the others' checks.
			wg.Go(func() { s.settleMode(ctx, c) })
		}
	}
}

// target is a domain as the stored desired state has it now.
type target struct {
	tenantID, username string
	suspended          bool
	// domain is the provisioned name, the only one used from here on, and
	// site the folder under sites/ that a deploy of it fills.
	domain, site string
	static       *agentv1.StaticSite
	// served are the sites the account's domains are served from.
	served map[string]bool
}

// follows returns the site a parked domain is served from, or "".
func (t *target) follows() string {
	if site := strings.ToLower(t.static.GetSite()); site != "" && site != t.site {
		return site
	}
	return ""
}

// mode is the panel's client-side routing choice. A domain is not static
// before its first deploy, so the choice is not known then.
func (t *target) mode() siteconfig.Mode {
	if m := t.static.GetSpaMode(); m != "" {
		return siteconfig.Mode(m)
	}
	return siteconfig.ModeAuto
}

// lookup finds a domain of an account in the stored desired state.
func (s *Service) lookup(tenantID, domain string) (*target, error) {
	if tenantID == "" {
		return nil, status.Error(codes.InvalidArgument, "no tenant id")
	}
	ds, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		return nil, fmt.Errorf("load desired state: %w", err)
	}
	for _, t := range ds.GetTenants() {
		if t.GetId() != tenantID {
			continue
		}
		if t.GetStatus() == orchestrator.Removing {
			return nil, status.Error(codes.FailedPrecondition, "account removal underway")
		}
		var found *target
		served := map[string]bool{}
		for _, d := range t.GetDomains() {
			if d.GetStaticSite() != nil {
				served[strings.ToLower(d.GetStaticSite().GetSite())] = true
			}
			if found == nil && strings.EqualFold(d.GetName(), domain) {
				found = targetOf(t, d)
			}
		}
		if found == nil {
			return nil, status.Errorf(codes.NotFound, "the account has no domain %q on this node", domain)
		}
		found.served = served
		return found, nil
	}
	return nil, status.Errorf(codes.NotFound, "no account %q on this node", tenantID)
}

// targetOf is the domain d of the account t, without what else it serves.
func targetOf(t *agentv1.Tenant, d *agentv1.Domain) *target {
	return &target{
		tenantID: t.GetId(), username: t.GetUsername(), suspended: t.GetStatus() == "suspended",
		domain: d.GetName(), site: strings.ToLower(d.GetName()), static: d.GetStaticSite(),
	}
}

// lockSite waits for the domain's site and returns the domain as it stands
// once the lock is held: the wait can outlast the account.
func (s *Service) lockSite(ctx context.Context, tenantID, domain string) (*target, func(), error) {
	var account func()
	if s.releaseRoot != "" {
		var err error
		account, err = s.store.TenantLocks().Lock(ctx, tenantID)
		if err != nil {
			return nil, nil, err
		}
		defer func() {
			if account != nil {
				account()
			}
		}()
	}
	t, err := s.lookup(tenantID, domain)
	if err != nil {
		return nil, nil, err
	}
	unlock, err := s.sites.Lock(ctx, t.site)
	if err != nil {
		return nil, nil, err
	}
	if t, err = s.lookup(tenantID, t.domain); err != nil {
		unlock()
		return nil, nil, err
	}
	if account != nil {
		release := account
		account = nil
		return t, func() { unlock(); release() }, nil
	}
	return t, unlock, nil
}

// ownSite refuses a parked domain: the versions it shows belong to the site
// it is served from.
func (t *target) ownSite() error {
	if site := t.follows(); site != "" {
		return status.Errorf(codes.FailedPrecondition, "%s is served from the site of %s", t.domain, site)
	}
	return nil
}

// publishable refuses a domain no version can be made live on now.
func (t *target) publishable() error {
	if err := t.ownSite(); err != nil {
		return err
	}
	if t.suspended {
		return status.Error(codes.FailedPrecondition, "the account is suspended")
	}
	return nil
}

func (s *Service) home(t *target) (*files.TenantInfo, error) {
	home, err := s.tenants.Resolve(t.tenantID)
	if err != nil {
		return nil, fmt.Errorf("resolve the account's home: %w", err)
	}
	return home, nil
}

// run gives the worker one operation. A customer mistake comes back as a
// *sitefs.Error, anything else is a failure worth a retry.
func (s *Service) run(ctx context.Context, home *files.TenantInfo, req sitefs.Request, archive *os.File) (*sitefs.Response, error) {
	if s.releaseRoot != "" {
		if !filepath.IsLocal(home.TenantID) || home.TenantID == "." || filepath.Base(home.TenantID) != home.TenantID {
			return nil, errors.New("invalid managed account identity")
		}
		req.ManagedRoot = filepath.Join(s.releaseRoot, home.TenantID)
		req.LiveLimit = home.DiskQuotaBytes
		if req.Op == sitefs.OpPrepare || req.Op == sitefs.OpExtract {
			// Serialize volume admission with the actual write so concurrent
			// accounts cannot both spend the node reserve.
			done, e := s.volumeWrites.Lock(ctx, s.releaseRoot)
			if e != nil {
				return nil, e
			}
			defer done()
			spare, e := s.spare(s.releaseRoot)
			if e != nil {
				return nil, e
			}
			req.Spare = &spare
		}
	}
	resp, err := s.worker.Site(ctx, home, req, archive)
	switch {
	case err != nil:
		return nil, err
	case resp.Error != nil:
		if resp.Unfinished != "" || len(resp.Removed) > 0 {
			// The caller gets only the message meant for the customer.
			s.log.Warn("static sites: operation refused", "operation", req.Op, "tenant", home.TenantID, "site", req.Domain,
				"release", req.ReleaseID, "error", resp.Error, "reason", resp.Unfinished, "removed", resp.Removed)
		}
		return nil, resp.Error
	case resp.NodeFull:
		if resp.Unfinished != "" || len(resp.Removed) > 0 {
			// The caller gets only that the node is full.
			s.log.Warn("static sites: operation found the node full", "operation", req.Op, "tenant", home.TenantID, "site", req.Domain,
				"release", req.ReleaseID, "reason", resp.Unfinished, "removed", resp.Removed)
		}
		return nil, fmt.Errorf("site operation %s: %w", req.Op, errNodeFull)
	case !resp.Done:
		return nil, fmt.Errorf("site operation %s did not finish", req.Op)
	}
	return resp, nil
}

func (s *Service) inspect(ctx context.Context, home *files.TenantInfo, site, releaseID string) (*sitefs.Release, error) {
	resp, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpInspect, Domain: site, ReleaseID: releaseID}, nil)
	if err != nil {
		return nil, err
	}
	return resp.Release, nil
}

// GetSite implements SiteService. A parked domain gets the version of the
// site it is served from, with the state of its own vhost.
func (s *Service) GetSite(ctx context.Context, req *agentv1.GetSiteRequest) (*agentv1.GetSiteResponse, error) {
	t, home, site, err := s.readable(req.GetTenantId(), req.GetDomain())
	if err != nil {
		return nil, s.failure(ctx, "read the site", err)
	}
	live, err := s.inspect(ctx, home, site, "")
	if err != nil {
		return nil, s.failure(ctx, "read the site", err)
	}
	st := s.web.StaticStatus(t.domain)
	resp := &agentv1.GetSiteResponse{VhostLoaded: st.Loaded, Warning: st.Warning}
	if live != nil {
		resp.Live = release(live)
	}
	effective := st.Effective
	if !st.Configured && live != nil {
		// No vhost serves the site yet: what its version would get.
		if l := liveRelease(live); l.ConfigErr == nil {
			effective = siteconfig.Resolve(l.Config, t.mode(), l.HTMLFiles)
		}
	}
	// Every settled choice has a source; without one nothing is known.
	if effective.SPASource != "" {
		resp.Settings = &agentv1.SiteSettings{
			Spa: effective.SPA, SpaSource: string(effective.SPASource), NotFound: effective.NotFound,
			Redirects: count(len(effective.Redirects)), HeaderRules: count(len(effective.Headers)),
			HasFile: live != nil && live.Config != nil,
		}
	}
	return resp, nil
}

// ListReleases implements SiteService.
func (s *Service) ListReleases(ctx context.Context, req *agentv1.ListSiteReleasesRequest) (*agentv1.ListSiteReleasesResponse, error) {
	t, home, site, err := s.readable(req.GetTenantId(), req.GetDomain())
	if err != nil {
		return nil, s.failure(ctx, "list the versions", err)
	}
	if req.GetInventoryOnly() {
		if err := t.publishable(); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, s.extractLimit)
		defer cancel()
		release, err := s.extractionTurn(ctx, t.tenantID)
		if err != nil {
			return nil, s.failure(ctx, "read inventory", err)
		}
		defer release()
		resp, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpInventory, Domain: site}, nil)
		if err != nil {
			return nil, s.failure(ctx, "read inventory", err)
		}
		if resp.Inventory == nil {
			return nil, status.Error(codes.Internal, "no static inventory")
		}
		return &agentv1.ListSiteReleasesResponse{InventoryFormat: "phd1", InventoryBase: resp.Inventory.Base, InventoryHashes: resp.Inventory.Hashes, InventoryComplete: resp.Inventory.Complete}, nil
	}
	got, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpList, Domain: site}, nil)
	if err != nil {
		return nil, s.failure(ctx, "list the versions", err)
	}
	resp := &agentv1.ListSiteReleasesResponse{}
	for i := range got.Releases {
		resp.Releases = append(resp.Releases, release(&got.Releases[i]))
	}
	return resp, nil
}

// readable finds what a call that only reads needs. Those take no lock: a
// worker sees the links before or after a switch.
func (s *Service) readable(tenantID, domain string) (*target, *files.TenantInfo, string, error) {
	t, err := s.lookup(tenantID, domain)
	if err != nil {
		return nil, nil, "", err
	}
	home, err := s.home(t)
	if err != nil {
		return nil, nil, "", err
	}
	if site := t.follows(); site != "" {
		return t, home, site, nil
	}
	return t, home, t.site, nil
}

// DeleteRelease implements SiteService. A version that is gone is deleted
// already.
func (s *Service) DeleteRelease(ctx context.Context, req *agentv1.DeleteSiteReleaseRequest) (*agentv1.DeleteSiteReleaseResponse, error) {
	if err := checkReleaseID(req.GetReleaseId()); err != nil {
		return nil, err
	}
	err := s.deleteRelease(ctx, req)
	var mistake *sitefs.Error
	if errors.As(err, &mistake) {
		return &agentv1.DeleteSiteReleaseResponse{Error: siteError(mistake)}, nil
	}
	if err != nil {
		return nil, s.failure(ctx, "delete the version", err)
	}
	return &agentv1.DeleteSiteReleaseResponse{}, nil
}

func (s *Service) deleteRelease(ctx context.Context, req *agentv1.DeleteSiteReleaseRequest) error {
	t, unlock, err := s.lockSite(ctx, req.GetTenantId(), req.GetDomain())
	if err != nil {
		return err
	}
	defer unlock()
	if err := t.ownSite(); err != nil {
		return err
	}
	home, err := s.home(t)
	if err != nil {
		return err
	}
	_, err = s.run(ctx, home, sitefs.Request{Op: sitefs.OpDeleteRelease, Domain: t.site, ReleaseID: req.GetReleaseId()}, nil)
	return err
}

// RemoveSite implements SiteService. It holds the account's lock, so no pass
// starts to serve the site while its files go.
func (s *Service) RemoveSite(ctx context.Context, req *agentv1.RemoveSiteRequest) (*agentv1.RemoveSiteResponse, error) {
	if err := s.removeSite(ctx, req); err != nil {
		return nil, s.failure(ctx, "remove the site", err)
	}
	return &agentv1.RemoveSiteResponse{}, nil
}

func (s *Service) removeSite(ctx context.Context, req *agentv1.RemoveSiteRequest) error {
	if _, err := s.lookup(req.GetTenantId(), req.GetDomain()); err != nil {
		return err
	}
	unlockTenant, err := s.store.TenantLocks().Lock(ctx, req.GetTenantId())
	if err != nil {
		return err
	}
	defer unlockTenant()
	t, err := s.lookup(req.GetTenantId(), req.GetDomain())
	if err != nil {
		return err
	}
	// A pass that failed halfway stores the new state and leaves an old
	// vhost: that of the domain, or of one that was parked on it.
	used := t.served[t.site]
	if !used {
		used, err = s.web.StaticSiteInUse(t.site)
		if errors.Is(err, nginx.ErrSiteUseUnknown) {
			// The first pass after a start may have failed, and the next one
			// can be half an hour away.
			s.reapply(t.tenantID)
			return status.Error(codes.Unavailable, "nginx was not reloaded yet since the agent started; call again once the account was applied")
		}
		if err != nil {
			return fmt.Errorf("look for vhosts of the site: %w", err)
		}
	}
	if used {
		return status.Errorf(codes.FailedPrecondition, "the site of %s is still served", t.domain)
	}
	unlock, err := s.lockBriefly(ctx, t.site, s.linkWait)
	if err != nil {
		return err
	}
	defer unlock()
	home, err := s.home(t)
	if err != nil {
		return err
	}
	// The tenant decides how much there is to remove, and nobody else gets
	// the account's lock meanwhile.
	runCtx, cancel := context.WithTimeout(ctx, s.removeLimit)
	defer cancel()
	_, err = s.run(runCtx, home, sitefs.Request{Op: sitefs.OpRemove, Domain: t.site}, nil)
	if err != nil && runCtx.Err() != nil && ctx.Err() == nil {
		s.log.Warn("static sites: a removal ran out of time", "tenant", t.tenantID, "site", t.site, "error", err)
		return status.Error(codes.Unavailable, "removing the site takes longer than one call may; call again to go on")
	}
	return err
}

// lockBriefly takes a site's lock for a caller that must not wait for a
// whole deploy.
func (s *Service) lockBriefly(ctx context.Context, site string, wait time.Duration) (func(), error) {
	lockCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	unlock, err := s.sites.Lock(lockCtx, site)
	if err != nil && ctx.Err() == nil {
		return nil, fmt.Errorf("%w: %w", errSiteBusy, err)
	}
	return unlock, err
}

// errNodeFull says that the file system of the homes has no room left for
// anybody, whatever the account's quota.
var errNodeFull = errors.New("the node has no disk space left")

// errSiteBusy says that another call works on the site.
var errSiteBusy = errors.New("another call is at work on the site")

// pruneAll prunes every static site of the desired state: a worker killed in
// the middle leaves files that only a later prune removes.
func (s *Service) pruneAll(ctx context.Context) {
	ds, err := orchestrator.LoadDesiredState(s.store)
	if err != nil {
		s.log.Error("static sites: hourly prune could not read the desired state", "error", err)
		return
	}
	for _, t := range ds.GetTenants() {
		for _, d := range t.GetDomains() {
			if d.GetStaticSite() == nil || !strings.EqualFold(d.GetStaticSite().GetSite(), d.GetName()) {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			s.pruneIdle(ctx, t, d)
		}
	}
}

// pruneIdle prunes one site unless a call is at work on it: a deploy prunes
// its site itself. The round read account and domain when it began, as one
// read per site would load the state of the whole node each time. That is
// recent enough: a prune removes nothing a site keeps, whoever has it now.
func (s *Service) pruneIdle(ctx context.Context, account *agentv1.Tenant, domain *agentv1.Domain) {
	if s.releaseRoot != "" {
		wait, cancel := context.WithTimeout(ctx, idleSiteWait)
		defer cancel()
		done, err := s.store.TenantLocks().Lock(wait, account.GetId())
		if err != nil {
			return
		}
		defer done()
	}
	t := targetOf(account, domain)
	unlock, err := s.lockBriefly(ctx, t.site, idleSiteWait)
	if err != nil {
		return
	}
	defer unlock()
	home, err := s.tenants.Info(account)
	if err != nil {
		s.log.Warn("static sites: hourly prune skipped a site", "tenant", t.tenantID, "site", t.site, "error", err)
		return
	}
	s.prune(ctx, home, t)
}

// prune removes the versions past the ones a site keeps, and leftovers. What
// it cannot do now, the next one does, so a failure is only logged. The
// caller holds the site's lock.
func (s *Service) prune(ctx context.Context, home *files.TenantInfo, t *target) {
	ctx, cancel := context.WithTimeout(ctx, pruneTimeout)
	defer cancel()
	log := s.log.With("tenant", t.tenantID, "site", t.site)
	resp, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpPrune, Domain: t.site}, nil)
	if err != nil {
		log.Warn("static sites: prune failed", "error", err)
		return
	}
	if len(resp.Removed) > 0 {
		log.Info("static sites: old versions removed", "releases", resp.Removed)
	}
	if resp.Unfinished != "" {
		log.Warn("static sites: prune could not remove everything", "reason", resp.Unfinished)
	}
}

// failure turns err into the gRPC error of a call that is worth a retry. A
// mistake gets here only from calls that have no SiteError to carry it. Other
// errors are logged and not sent: they can quote the node's configuration.
func (s *Service) failure(ctx context.Context, action string, err error) error {
	var mistake *sitefs.Error
	if errors.As(err, &mistake) {
		return status.Error(codes.FailedPrecondition, mistake.Message)
	}
	if st, ok := status.FromError(err); ok {
		if st.Code() == codes.Internal {
			s.log.Error("static sites: call failed", "action", action, "error", err)
		}
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		if !errors.Is(err, ctxErr) {
			s.log.Error("static sites: call failed after its caller gave up", "action", action, "error", err)
		}
		return status.FromContextError(ctxErr).Err()
	}
	if errors.Is(err, errSiteBusy) {
		return status.Errorf(codes.Unavailable, "could not %s: %v", action, errSiteBusy)
	}
	if errors.Is(err, nginx.ErrSwitchesPaused) {
		return status.Errorf(codes.Unavailable, "could not %s: %v", action, nginx.ErrSwitchesPaused)
	}
	if errors.Is(err, nginx.ErrActivationSuperseded) {
		return status.Errorf(codes.Aborted, "could not %s: %v", action, nginx.ErrActivationSuperseded)
	}
	s.log.Error("static sites: call failed", "action", action, "error", err)
	if errors.Is(err, errNodeFull) {
		return status.Errorf(codes.ResourceExhausted, "could not %s: %v", action, errNodeFull)
	}
	return status.Errorf(codes.Internal, "could not %s; the agent's log has the reason", action)
}

func checkReleaseID(id string) error {
	if !sitefs.ValidReleaseID(id) {
		return status.Errorf(codes.InvalidArgument, "release id %q is not a lower-case UUID", id)
	}
	return nil
}

func siteError(e *sitefs.Error) *agentv1.SiteError {
	return &agentv1.SiteError{Code: string(e.Code), Message: e.Message, Line: count(e.Line)}
}

func release(r *sitefs.Release) *agentv1.SiteRelease {
	return &agentv1.SiteRelease{
		Id: r.ID, CreatedAt: timestamppb.New(r.CreatedAt), Files: count(r.Files), Bytes: r.Bytes,
		Live: r.Live, Previous: r.Previous,
	}
}

func count(n int) uint32 {
	return uint32(max(n, 0)) // #nosec G115 -- counts of files, rules and lines, all far below 2^32
}
