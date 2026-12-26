package sites

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// begin is called right after lockSite by every call that changes a site. For
// an account with revisions it moves the site off the release volume and
// finishes what an earlier operation left. A site that cannot be moved goes on
// the old way in this call. Without the setting it does nothing.
//
// Moving comes first and nothing is pruned before it: a prune could take the
// copy that a site with a lost link still needs.
func (s *Service) begin(ctx context.Context, home *tenantHome, t *target) error {
	if home.Revisions == nil {
		return nil
	}
	has, err := s.hasVolume(home)
	if err != nil {
		return err
	}
	if has {
		if err := s.adopt(ctx, home, t); err != nil || home.managed {
			return err
		}
	}
	return s.settle(ctx, home, t)
}

// beginNoted is begin for a call that history must not stop: the worker's
// operations of a publish take care of a version that is not settled.
func (s *Service) beginNoted(ctx context.Context, home *tenantHome, t *target) {
	if err := s.begin(ctx, home, t); err != nil {
		s.log.Warn("static sites: what an earlier operation left could not be finished", "tenant", t.tenantID, "site", t.site, "error", err)
	}
}

func (s *Service) adopt(ctx context.Context, home *tenantHome, t *target) error {
	runCtx, cancel := context.WithTimeout(ctx, s.extractLimit)
	defer cancel()
	home.managed = true
	resp, err := s.run(runCtx, home, sitefs.Request{Op: sitefs.OpAdopt, Domain: t.site}, nil)
	if err != nil {
		// The volume's worker can go on with a site that is half moved.
		home.managed = s.onVolume(home, t.site)
		home.unmoved = home.managed
		return fmt.Errorf("move the site off the release volume: %w", err)
	}
	home.managed = resp.Managed
	return nil
}

func (s *Service) settle(ctx context.Context, home *tenantHome, t *target) error {
	ctx, cancel := context.WithTimeout(ctx, pruneTimeout)
	defer cancel()
	if _, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpSettle, Domain: t.site}, nil); err != nil {
		return fmt.Errorf("settle the versions of the site: %w", err)
	}
	return nil
}

// tidy ends a call that made another version live. What it cannot do, the next
// operation or the hourly round does, so a failure is only logged.
func (s *Service) tidy(ctx context.Context, home *tenantHome, t *target) {
	switch {
	case home.unmoved:
	case !home.keeps():
		s.prune(ctx, home, t)
	default:
		if err := s.settle(ctx, home, t); err != nil {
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
	} else if resp.Unfinished != "" {
		log.Warn("static sites: operation went on without something", "release", req.ReleaseID, "reason", resp.Unfinished)
	}
	if len(resp.Removed) > 0 {
		log.Info("static sites: revisions removed", "count", len(resp.Removed), "releases", resp.Removed)
	}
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
// Both locks are taken only briefly: a call at work settles its site itself.
// The account is read under them, as an old setting could cost it revisions.
// done is false when the site is still on the release volume.
func (s *Service) settleSite(ctx context.Context, tenantID, domain string, wait time.Duration) (done bool, err error) {
	waitCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	t, unlock, err := s.lockSite(waitCtx, tenantID, domain)
	if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		return false, fmt.Errorf("%w: %w", errSiteBusy, err)
	}
	if err != nil {
		return false, err
	}
	defer unlock()
	home, err := s.home(t)
	if err != nil {
		return false, err
	}
	if err := s.begin(ctx, home, t); err != nil {
		return false, err
	}
	if home.managed {
		s.prune(ctx, home, t)
		return false, nil
	}
	return true, nil
}

// settleIdle is settleSite for the hourly round.
func (s *Service) settleIdle(ctx context.Context, account *agentv1.Tenant, domain string) {
	_, err := s.settleSite(ctx, account.GetId(), domain, idleSiteWait)
	if err != nil && !errors.Is(err, errSiteBusy) && ctx.Err() == nil {
		s.log.Warn("static sites: the hourly round could not settle a site", "tenant", account.GetId(), "site", domain, "error", err)
	}
}

// GetRevisions implements SiteService. It only reads, so it does not say
// whether the sites are settled.
func (s *Service) GetRevisions(ctx context.Context, req *agentv1.GetRevisionsRequest) (*agentv1.RevisionsState, error) {
	account, err := s.account(req.GetTenantId())
	if err != nil {
		return nil, s.failure(ctx, "read the earlier versions", err)
	}
	state, err := s.revisions(ctx, account)
	if err != nil {
		return nil, s.failure(ctx, "read the earlier versions", err)
	}
	return state, nil
}

// ApplyRevisions implements SiteService. One site that fails or is busy does
// not stop the others, and the same call again goes on.
func (s *Service) ApplyRevisions(ctx context.Context, req *agentv1.ApplyRevisionsRequest) (*agentv1.RevisionsState, error) {
	account, err := s.account(req.GetTenantId())
	if err != nil {
		return nil, s.failure(ctx, "apply the setting for earlier versions", err)
	}
	keep := orchestrator.StaticRevisions(account)
	if keep == nil {
		return &agentv1.RevisionsState{}, nil
	}
	settled, wait := true, s.linkWait
	for _, d := range account.GetDomains() {
		if ctx.Err() != nil {
			break
		}
		// A parked domain is included: its own folder can have revisions from
		// before it was parked.
		done, err := s.settleSite(ctx, account.GetId(), d.GetName(), wait)
		if status.Code(err) == codes.NotFound {
			continue // the account lost the domain meanwhile
		}
		if err != nil {
			s.log.Warn("static sites: the setting for earlier versions is not applied to a site", "tenant", account.GetId(), "site", d.GetName(), "error", err)
		}
		if errors.Is(err, errSiteBusy) {
			// A deploy holds the account for minutes.
			wait = min(wait, idleSiteWait)
		}
		settled = settled && done
	}
	if account, err = s.account(req.GetTenantId()); err != nil {
		return nil, s.failure(ctx, "apply the setting for earlier versions", err)
	}
	state, err := s.revisions(ctx, account)
	if err != nil {
		return nil, s.failure(ctx, "apply the setting for earlier versions", err)
	}
	// The setting can have changed on the way, and a site without a live
	// version keeps its revisions.
	state.Settled = settled && state.GetKeep() == count(*keep) && (*keep > 0 || state.GetRevisions() == 0)
	return state, nil
}

// revisions reads what the revisions of the account's sites take.
func (s *Service) revisions(ctx context.Context, account *agentv1.Tenant) (*agentv1.RevisionsState, error) {
	info, err := s.tenants.Info(account)
	if err != nil {
		return nil, fmt.Errorf("resolve the account's home: %w", err)
	}
	keep := orchestrator.StaticRevisions(account)
	if keep == nil {
		return &agentv1.RevisionsState{}, nil
	}
	info.Revisions = keep
	resp, err := s.run(ctx, s.homeOf(info), sitefs.Request{Op: sitefs.OpUsage}, nil)
	if err != nil {
		return nil, err
	}
	if resp.Usage == nil {
		return nil, errors.New("the worker did not say what the revisions take")
	}
	return &agentv1.RevisionsState{Set: true, Keep: count(*keep), Revisions: count(resp.Usage.Revisions), Bytes: resp.Usage.Bytes}, nil
}
