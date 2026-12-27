package sites

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/orchestrator"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// quotaTimeout bounds the reading of an account's free quota. Without it the
// worker finds out by itself that the account is full, so nothing waits long.
const quotaTimeout = 5 * time.Second

// tenantHome is the home of an account for one call, with the way the call
// works on it. An account whose Revisions are nil has none, and on a node with
// a release volume its versions are there. One with the setting keeps all in
// its home, but for the sites that could not be moved off the volume yet.
type tenantHome struct {
	*files.TenantInfo
	// managed says that the call uses the release volume.
	managed bool
	// unmoved says that moving the site off the volume failed halfway for all
	// the agent knows, so nothing may be pruned there.
	unmoved bool
	// inHome says that moving the site failed, but that it has nothing on the
	// volume: the call works on it in the home.
	inHome bool
}

// keeps reports whether the worker keeps revisions of the site.
func (h *tenantHome) keeps() bool { return h.Revisions != nil && !h.managed }

func (s *Service) homeOf(info *files.TenantInfo) *tenantHome {
	return &tenantHome{TenantInfo: info, managed: s.releaseRoot != "" && info.Revisions == nil}
}

// volumeOf returns the account's folder on the release volume.
func (s *Service) volumeOf(home *tenantHome) (string, error) {
	if !filepath.IsLocal(home.TenantID) || home.TenantID == "." || filepath.Base(home.TenantID) != home.TenantID {
		return "", errors.New("invalid managed account identity")
	}
	return filepath.Join(s.releaseRoot, home.TenantID), nil
}

// hasVolume reports whether the account has a folder on the release volume.
// One that got the setting before it published anything has none.
func (s *Service) hasVolume(home *tenantHome) (bool, error) {
	if s.releaseRoot == "" {
		return false, nil
	}
	dir, err := s.volumeOf(home)
	if err != nil {
		return false, err
	}
	_, err = os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look for the account on the release volume: %w", err)
	}
	return true, nil
}

// errNotMounted says that the release volume is not there, so what is missing on
// it says nothing.
var errNotMounted = errors.New("the release volume is not mounted")

// checkMounted returns nil when the release root is a mount of its own. A root on
// the device of the home or of the folder it is in is none.
func (s *Service) checkMounted(home *tenantHome) error {
	volume, err := s.device(s.releaseRoot)
	if err != nil {
		return fmt.Errorf("%w: %w", errNotMounted, err)
	}
	for _, dir := range []string{filepath.Dir(s.releaseRoot), home.HomeDir} {
		other, err := s.device(dir)
		if err != nil {
			return fmt.Errorf("%w for all the agent knows: %w", errNotMounted, err)
		}
		if other == volume {
			return fmt.Errorf("%w: %s and %s are on one device", errNotMounted, s.releaseRoot, dir)
		}
	}
	return nil
}

// checkVolume returns nil when the agent can tell what the account has on the
// release volume. That is so without a volume, with the root mounted, and with
// the account's folder a mount of its own below a root that is none. Below a
// root that is one, such a mount that is missing cannot be told from the folder
// the agent makes for an account.
func (s *Service) checkVolume(home *tenantHome) error {
	if s.releaseRoot == "" {
		return nil
	}
	err := s.checkMounted(home)
	if err == nil {
		return nil
	}
	dir, failed := s.volumeOf(home)
	if failed != nil {
		return failed
	}
	own, failed := s.device(dir)
	if failed != nil {
		return err
	}
	for _, other := range []string{s.releaseRoot, home.HomeDir} {
		if device, failed := s.device(other); failed != nil || device == own {
			return err
		}
	}
	return nil
}

// nothingOnVolume reports whether the agent knows that the account has nothing on
// a release volume. With a volume that is not there or cannot be read it does
// not know, and neither with a root that is no mount.
func (s *Service) nothingOnVolume(home *tenantHome) bool {
	if s.releaseRoot == "" {
		return true
	}
	if s.checkMounted(home) != nil {
		return false
	}
	has, err := s.hasVolume(home)
	return err == nil && !has
}

// deviceOf reads the device of a folder and follows no link in its place.
func deviceOf(dir string) (uint64, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() {
		return 0, fmt.Errorf("%s is not a folder with a device", dir)
	}
	return uint64(st.Dev), nil // #nosec G115 -- only compared, never used as a number
}

// onVolume reports whether the volume still has a folder of the site. When it
// cannot tell it says so, as the only copy of a version may be there.
func (s *Service) onVolume(home *tenantHome, site string) bool {
	dir, err := s.volumeOf(home)
	if err != nil {
		return true
	}
	volume, err := os.OpenRoot(dir)
	if err != nil {
		return true
	}
	defer volume.Close() //nolint:errcheck // read-only
	_, err = volume.Lstat("sites/" + site)
	return !errors.Is(err, os.ErrNotExist)
}

// move is called right after lockSite by every call that changes a site. For
// an account with revisions it moves the site off the release volume, in at
// most limit. A site that cannot be moved goes on the old way in this call.
// Without the setting it does nothing.
//
// It comes first and nothing is pruned before it: a prune could take the copy
// that a site with a lost link still needs.
//
// asked is the version the call is about to make live, "" without one. It is
// not removed for its age or with the volume.
func (s *Service) move(ctx context.Context, home *tenantHome, t *target, asked string, limit time.Duration) error {
	if home.Revisions == nil {
		return nil
	}
	has, err := s.hasVolume(home)
	if err != nil || !has {
		return err
	}
	return s.adopt(ctx, home, t, asked, limit)
}

// moveAndSettle is move that also settles what an earlier operation left, in a
// site that has its versions in the home. It does so too when the move failed
// for a site with nothing on the volume: unlike a move this settling can free
// history on a full quota.
func (s *Service) moveAndSettle(ctx context.Context, home *tenantHome, t *target, asked string, limit time.Duration) (pending bool, err error) {
	err = s.move(ctx, home, t, asked, limit)
	if !home.keeps() || err != nil && !home.inHome {
		return false, err
	}
	pending, failed := s.settle(ctx, home, t, asked)
	return pending, errors.Join(err, failed)
}

// begin is moveAndSettle for a call that goes on whatever it says.
func (s *Service) begin(ctx context.Context, home *tenantHome, t *target, asked string) error {
	_, err := s.moveAndSettle(ctx, home, t, asked, s.extractLimit)
	return err
}

// beginBack is move for going back to version asked. When the move failed and
// the settling after it did not, it only logs that.
func (s *Service) beginBack(ctx context.Context, home *tenantHome, t *target, asked string) error {
	err := s.move(ctx, home, t, asked, s.extractLimit)
	if err == nil || !home.inHome {
		return err
	}
	if _, failed := s.settle(ctx, home, t, asked); failed != nil {
		return errors.Join(err, failed)
	}
	s.noted(t, err)
	return nil
}

// noted logs the error of a begin or move that must not stop the call: the
// worker's operations take care of a version that is not settled.
func (s *Service) noted(t *target, err error) {
	if err != nil {
		s.log.Warn("static sites: what an earlier operation left could not be finished", "tenant", t.tenantID, "site", t.site, "error", err)
	}
}

func (s *Service) adopt(ctx context.Context, home *tenantHome, t *target, asked string, limit time.Duration) error {
	runCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	home.managed = true
	resp, err := s.run(runCtx, home, sitefs.Request{Op: sitefs.OpAdopt, Domain: t.site, ReleaseID: asked}, nil)
	if err != nil {
		// The volume's worker can go on with a site that is half moved.
		home.managed = s.onVolume(home, t.site)
		home.unmoved, home.inHome = home.managed, !home.managed
		return fmt.Errorf("move the site off the release volume: %w", err)
	}
	home.managed = resp.Managed
	return nil
}

// settle reports whether a version still waits to be settled, as the site has
// no live one. asked is as in move.
func (s *Service) settle(ctx context.Context, home *tenantHome, t *target, asked string) (pending bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, pruneTimeout)
	defer cancel()
	resp, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpSettle, Domain: t.site, ReleaseID: asked}, nil)
	if err != nil {
		return false, fmt.Errorf("settle the versions of the site: %w", err)
	}
	return resp.Pending, nil
}

// tidy ends a call that made another version live. What it cannot do, the next
// operation or the hourly round does, so a failure is only logged.
func (s *Service) tidy(ctx context.Context, home *tenantHome, t *target) {
	switch {
	case home.unmoved:
	case !home.keeps():
		s.prune(ctx, home, t)
	default:
		if _, err := s.settle(ctx, home, t, ""); err != nil {
			s.log.Warn("static sites: the version replaced is not settled yet", "tenant", t.tenantID, "site", t.site, "error", err)
		}
	}
}

// freeQuota returns how much the account may still write, nil when it has no
// limit or nobody knows.
func (s *Service) freeQuota(ctx context.Context, home *tenantHome) *uint64 {
	if s.quotaFree == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, quotaTimeout)
	defer cancel()
	free, limited, err := s.quotaFree(ctx, home.Username)
	if err != nil {
		s.log.Warn("static sites: the free quota of an account is not known", "tenant", home.TenantID, "error", err)
		return nil
	}
	if !limited {
		return nil
	}
	free = min(free, sitefs.MaxUsageBytes)
	return &free
}

// logNotes logs what an operation that succeeded went on without and removed.
// Both can name files of the customer or cost him revisions, and neither is a
// failure of his call.
func (s *Service) logNotes(home *tenantHome, req sitefs.Request, resp *sitefs.Response) {
	log := s.log.With("operation", req.Op, "tenant", home.TenantID, "site", req.Domain)
	if resp.Managed {
		log.Warn("static sites: the site stays on the release volume", "reason", resp.Unfinished)
	} else if reason := s.toTell(home, req, resp.Unfinished); reason != "" {
		log.Warn("static sites: operation went on without something", "release", req.ReleaseID, "reason", reason)
	}
	if resp.Unreachable != "" {
		// Nothing changes until the configuration does, which takes a restart.
		if _, told := s.unreachable.LoadOrStore(home.TenantID+"/"+req.Domain, true); !told {
			log.Warn("static sites: the version before the live one is out of reach, as it is on a release volume and the configuration names none", "release", resp.Unreachable)
		}
	}
	if len(resp.Removed) > 0 {
		log.Info("static sites: revisions removed", "count", len(resp.Removed), "releases", resp.Removed)
	}
}

// maxReadNote is how much of a note a call that only reads puts in the log.
const maxReadNote = 300

// toTell is what the log gets of a note, "" for nothing. The panel reads a site
// each time somebody opens its page, so of those calls the log has one note for
// each site, and not all the file names the customer chose.
func (s *Service) toTell(home *tenantHome, req sitefs.Request, note string) string {
	if note == "" || req.Op != sitefs.OpInspect && req.Op != sitefs.OpList {
		return note
	}
	if _, told := s.readNotes.LoadOrStore(home.TenantID+"/"+req.Domain, true); told {
		return ""
	}
	return shortNote(note)
}

func shortNote(note string) string {
	if len(note) <= maxReadNote {
		return note
	}
	return strings.ToValidUTF8(note[:maxReadNote], "") + "..."
}

// restore builds a version again from its revision, so it can be made live,
// and corrects what version says of it: with accept files may be missing.
func (s *Service) restore(ctx context.Context, home *tenantHome, t *target, version *sitefs.Release, accept bool) error {
	runCtx, cancel := context.WithTimeout(ctx, s.extractLimit)
	defer cancel()
	resp, err := s.run(runCtx, home, sitefs.Request{Op: sitefs.OpRestore, Domain: t.site, ReleaseID: version.ID, Accept: accept}, nil)
	if err == nil && resp.Extracted == nil {
		err = errors.New("the restore did not say what it wrote")
	}
	if err != nil {
		var mistake *sitefs.Error
		if !errors.As(err, &mistake) {
			// The worker may have stopped after the version was in place.
			s.cleanUp(ctx, home, sitefs.OpDiscard, resultKey{t.tenantID, t.site, version.ID})
		}
		return err
	}
	version.Files, version.Bytes, version.HTMLFiles = resp.Extracted.Files, resp.Extracted.Bytes, resp.Extracted.HTMLFiles
	return nil
}

// refresh turns, after the switch, what was known of a revision into what is
// known of the live version.
func (s *Service) refresh(ctx context.Context, home *tenantHome, t *target, version *sitefs.Release) *sitefs.Release {
	now, err := s.inspect(ctx, home, t.site, "")
	if err == nil && now != nil && now.ID == version.ID {
		return now
	}
	if err != nil {
		s.log.Warn("static sites: a version just made live could not be read", "tenant", t.tenantID, "site", t.site, "release", version.ID, "error", err)
	}
	version.Revision, version.Stored, version.Incomplete = false, 0, false
	return version
}

// settleSite does for one site what the hourly round and ApplyRevisions need.
// It waits at most wait for each lock: a call at work settles its site itself.
// The account is read under them, as an old setting could cost it revisions.
// limit bounds a move off the release volume. done is false when the site is
// still there, and when a version waits that a site without a live one has.
func (s *Service) settleSite(ctx context.Context, tenantID, domain string, wait, limit time.Duration) (done bool, err error) {
	t, unlock, err := s.lockSiteWithin(ctx, tenantID, domain, wait)
	if err != nil {
		return false, err
	}
	defer unlock()
	home, err := s.home(t)
	if err != nil {
		return false, err
	}
	pending, err := s.moveAndSettle(ctx, home, t, "", limit)
	if err != nil {
		return false, err
	}
	if !home.keeps() {
		s.prune(ctx, home, t)
		return false, nil
	}
	// With nothing to keep, a site without a live version is done all the same:
	// what waits is a complete version, and those stay.
	return !pending || *home.Revisions == 0, nil
}

// skippedRounds is how many rounds in a row may find a site busy before the
// log tells.
const skippedRounds = 3

// settleIdle is settleSite for the hourly round. It reports whether the site
// was busy, for the rounds-th time in a row.
func (s *Service) settleIdle(ctx context.Context, account *agentv1.Tenant, domain string, rounds int) (busy bool) {
	_, err := s.settleSite(ctx, account.GetId(), domain, s.idleWait, idleAdoptTimeout)
	log := s.log.With("tenant", account.GetId(), "site", domain)
	switch {
	case err == nil || ctx.Err() != nil:
	case status.Code(err) == codes.NotFound:
		// The account or its domain was removed since the round began.
	case !errors.Is(err, errSiteBusy):
		log.Warn("static sites: the hourly round could not settle a site", "error", err)
	default:
		if rounds >= skippedRounds {
			log.Warn("static sites: a site was busy in several rounds and is not settled", "rounds", rounds)
		}
		return true
	}
	return false
}

// GetRevisions implements SiteService. It only reads, so it does not say
// whether the sites are settled.
func (s *Service) GetRevisions(ctx context.Context, req *agentv1.GetRevisionsRequest) (*agentv1.RevisionsState, error) {
	account, err := s.account(req.GetTenantId())
	if err != nil {
		return nil, s.failure(ctx, "read the earlier versions", err)
	}
	state, _, err := s.revisions(ctx, account)
	if err != nil {
		return nil, s.failure(ctx, "read the earlier versions", err)
	}
	return state, nil
}

// ApplyRevisions implements SiteService. One site that fails or is busy does
// not stop the others. A call that ends before it got to all of them leaves its
// place to the next one, so an account with many has them all done in the end.
//
// While the release volume is not mounted it changes nothing, as a stopped move
// leaves in the home what tells which version there is still needed, and never
// answers settled.
func (s *Service) ApplyRevisions(ctx context.Context, req *agentv1.ApplyRevisionsRequest) (*agentv1.RevisionsState, error) {
	account, err := s.account(req.GetTenantId())
	if err != nil {
		return nil, s.failure(ctx, "apply the setting for earlier versions", err)
	}
	keep := orchestrator.StaticRevisions(account)
	if keep == nil {
		return &agentv1.RevisionsState{}, nil
	}
	info, err := s.tenants.Info(account)
	if err != nil {
		return nil, s.failure(ctx, "apply the setting for earlier versions", fmt.Errorf("resolve the account's home: %w", err))
	}
	home := s.homeOf(info)
	unknown := s.checkVolume(home)
	settled, busy, wait := true, false, s.linkWait
	for _, d := range s.applied.from(account) {
		if ctx.Err() != nil || unknown != nil {
			break
		}
		// Also when it takes all the time: the others have their turn then.
		s.applied.reached(account.GetId(), d.GetName())
		// A parked domain is included: its own folder can have revisions from
		// before it was parked.
		done, err := s.settleSite(ctx, account.GetId(), d.GetName(), wait, s.extractLimit)
		if status.Code(err) == codes.NotFound {
			continue // the account lost the domain meanwhile
		}
		if err != nil {
			s.log.Warn("static sites: the setting for earlier versions is not applied to a site", "tenant", account.GetId(), "site", d.GetName(), "error", err)
		}
		if errors.Is(err, errSiteBusy) {
			// A deploy holds the account for minutes.
			busy, wait = true, min(wait, s.idleWait)
		}
		settled = settled && done
		unknown = s.checkVolume(home) // it can go meanwhile
	}
	if ctx.Err() == nil && unknown == nil {
		s.applied.finished(account.GetId())
	}
	if *keep == 0 && ctx.Err() == nil && unknown == nil {
		done := false
		// A deploy from before the setting has only its site's lock.
		if !busy {
			done, err = s.purge(ctx, account.GetId(), wait)
		}
		if err != nil {
			s.log.Warn("static sites: not every earlier version of an account could be removed", "tenant", account.GetId(), "error", err)
		}
		settled = settled && done
		unknown = s.checkVolume(home)
	}
	if unknown != nil {
		s.log.Warn("static sites: the setting for earlier versions waits for the release volume", "tenant", account.GetId(), "error", unknown)
		settled = false
	}
	if account, err = s.account(req.GetTenantId()); err != nil {
		return nil, s.failure(ctx, "apply the setting for earlier versions", err)
	}
	state, complete, err := s.revisions(ctx, account)
	if err != nil {
		return nil, s.failure(ctx, "apply the setting for earlier versions", err)
	}
	// The setting can have changed on the way.
	state.Settled = settled && complete && state.GetKeep() == count(*keep) && (*keep > 0 || state.GetRevisions() == 0)
	return state, nil
}

// purge ends turning revisions off: it removes those that no settling gets to,
// of sites without a live version and of domains the account no longer has.
func (s *Service) purge(ctx context.Context, tenantID string, wait time.Duration) (done bool, err error) {
	unlock, err := lockWithin(ctx, s.store.TenantLocks(), tenantID, wait)
	if err != nil {
		return false, err
	}
	defer unlock()
	account, err := s.account(tenantID)
	if err != nil {
		return false, err
	}
	keep := orchestrator.StaticRevisions(account)
	if keep == nil || *keep != 0 {
		return false, nil // turned on again meanwhile
	}
	info, err := s.tenants.Info(account)
	if err != nil {
		return false, fmt.Errorf("resolve the account's home: %w", err)
	}
	info.Revisions = keep
	ctx, cancel := context.WithTimeout(ctx, s.removeLimit)
	defer cancel()
	home := s.homeOf(info)
	// Only there shows what a stopped move still needs.
	if home.managed, err = s.hasVolume(home); err != nil {
		return false, err
	}
	resp, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpPurge}, nil)
	return err == nil && resp.Unfinished == "", err
}

// turns remembers where the last unfinished ApplyRevisions of an account was.
type turns struct {
	mu   sync.Mutex
	last map[string]string // by tenant id, a domain
}

// from returns the account's domains, those after the last one first.
func (p *turns) from(account *agentv1.Tenant) []*agentv1.Domain {
	p.mu.Lock()
	last := p.last[account.GetId()]
	p.mu.Unlock()
	all := account.GetDomains()
	at := slices.IndexFunc(all, func(d *agentv1.Domain) bool { return d.GetName() == last }) + 1
	return slices.Concat(all[at:], all[:at])
}

func (p *turns) reached(tenantID, domain string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last == nil {
		p.last = map[string]string{}
	}
	p.last[tenantID] = domain
}

func (p *turns) finished(tenantID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.last, tenantID)
}

// makeRoom frees history of the account's other sites for a version that waits
// on the release volume, and reports whether another try can help.
func (s *Service) makeRoom(ctx context.Context, home *tenantHome, t *target, releaseID string) bool {
	_, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpMakeRoom, Domain: t.site, ReleaseID: releaseID}, nil)
	if err != nil {
		s.log.Warn("static sites: no room was made for a version", "tenant", t.tenantID, "site", t.site, "release", releaseID, "error", err)
	}
	return err == nil
}

// revisions reads what the revisions of the account's sites take. The numbers
// are not complete when the worker could not read all of them.
func (s *Service) revisions(ctx context.Context, account *agentv1.Tenant) (state *agentv1.RevisionsState, complete bool, err error) {
	info, err := s.tenants.Info(account)
	if err != nil {
		return nil, false, fmt.Errorf("resolve the account's home: %w", err)
	}
	keep := orchestrator.StaticRevisions(account)
	if keep == nil {
		return &agentv1.RevisionsState{}, true, nil
	}
	info.Revisions = keep
	resp, err := s.run(ctx, s.homeOf(info), sitefs.Request{Op: sitefs.OpUsage}, nil)
	if err != nil {
		return nil, false, err
	}
	if resp.Usage == nil {
		return nil, false, errors.New("the worker did not say what the revisions take")
	}
	return &agentv1.RevisionsState{Set: true, Keep: count(*keep), Revisions: count(resp.Usage.Revisions), Bytes: resp.Usage.Bytes}, resp.Unfinished == "", nil
}
