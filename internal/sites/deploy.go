package sites

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/pidginhost/ph-panel-agent/gen/proto/agent/v1"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
	"github.com/pidginhost/ph-panel-agent/internal/staging"
)

// spaNotice tells that the node chose client-side routing by itself. The
// panel's choice reaches the node only after the first deploy, hence the
// condition.
const spaNotice = "This version has a single HTML file, so while client-side routing is automatic, unknown addresses show index.html."

// Deploy implements SiteService: it unpacks the uploaded archive into a
// version and makes it live. A mistake of the customer ends the deploy and
// gives its upload back. Any other failure keeps the upload, and the same
// call again goes on from what is done.
func (s *Service) Deploy(ctx context.Context, req *agentv1.DeploySiteRequest) (*agentv1.DeploySiteResponse, error) {
	if err := checkReleaseID(req.GetReleaseId()); err != nil {
		return nil, err
	}
	if len(req.GetSha256()) != sha256.Size {
		return nil, status.Errorf(codes.InvalidArgument, "the archive's SHA-256 has %d bytes", len(req.GetSha256()))
	}
	t, unlock, err := s.lockSite(ctx, req.GetTenantId(), req.GetDomain())
	if err != nil {
		return nil, s.failure(ctx, "deploy the version", err)
	}
	defer unlock()
	home, err := s.home(t)
	if err != nil {
		return nil, s.failure(ctx, "deploy the version", err)
	}
	s.noted(t, s.begin(ctx, home, t, req.GetReleaseId()))
	key := resultKey{t.tenantID, t.site, req.GetReleaseId()}
	if resp := s.finished(ctx, home, key); resp != nil {
		s.discardUpload(req)
		return resp, nil
	}
	resp, err := s.deploy(ctx, home, t, req)
	var mistake *sitefs.Error
	if errors.As(err, &mistake) {
		resp, err = &agentv1.DeploySiteResponse{Error: siteError(mistake)}, nil
	}
	if err != nil {
		return nil, s.failure(ctx, "deploy the version", err)
	}
	s.results.finish(key, resp)
	s.discardUpload(req)
	return resp, nil
}

// finished returns the answer an earlier call with the same release id got,
// or nil. It makes nothing live: another version can be live since, and
// which one is is read again.
func (s *Service) finished(ctx context.Context, home *tenantHome, key resultKey) *agentv1.DeploySiteResponse {
	resp := s.results.get(key).finished()
	if resp == nil || resp.GetError() != nil {
		return resp
	}
	now, err := s.inspect(ctx, home, key.site, key.releaseID)
	if releaseMissing(err) {
		// Removed since: by a call, over SFTP or by later deploys.
		s.results.drop(key)
		return nil
	}
	if errors.Is(err, errRetired) {
		now, err = &sitefs.Release{ID: key.releaseID}, nil
	}
	if err != nil {
		// What the earlier call did stands all the same.
		return resp
	}
	return &agentv1.DeploySiteResponse{Release: release(now), Skipped: resp.GetSkipped(), Notices: resp.GetNotices()}
}

func (s *Service) deploy(ctx context.Context, home *tenantHome, t *target, req *agentv1.DeploySiteRequest) (*agentv1.DeploySiteResponse, error) {
	if err := t.publishable(); err != nil {
		return nil, err
	}
	key := resultKey{t.tenantID, t.site, req.GetReleaseId()}
	version, err := s.inspect(ctx, home, t.site, req.GetReleaseId())
	// unpacked is set when this deploy made the version, in this call or in
	// one that was given up; only such a version is this deploy's to remove.
	unpacked := s.results.get(key).unpacked()
	switch {
	case releaseMissing(err):
		if unpacked, err = s.unpack(ctx, home, t, req); err != nil {
			return nil, err
		}
		s.results.unpacked(key, unpacked)
		if version, err = s.inspect(ctx, home, t.site, req.GetReleaseId()); err != nil {
			s.takeBack(ctx, home, key, err)
			return nil, err
		}
	case errors.Is(err, errRetired):
		// The repeat of a deploy whose answer was lost, and later ones
		// followed. All that is known of the version is that it was live.
		return &agentv1.DeploySiteResponse{Release: release(&sitefs.Release{ID: req.GetReleaseId()})}, nil
	case err != nil:
		return nil, err
	case version.Revision || home.keeps() && version.Previous:
		return &agentv1.DeploySiteResponse{Release: release(version)}, nil
	case unpacked == nil && !version.Live && !home.keeps():
		// With revisions the cases above know every version that was live.
		replaced, err := s.replaced(ctx, home, t.site, version)
		if err != nil {
			return nil, err
		}
		if replaced {
			return &agentv1.DeploySiteResponse{Release: release(version)}, nil
		}
	}

	notices, err := s.activate(ctx, home, t, version)
	var mistake *sitefs.Error
	if home.managed && home.Revisions != nil && errors.As(err, &mistake) && mistake.Code == sitefs.CodeQuotaExceeded && s.makeRoom(ctx, home, t, version.ID) {
		// The volume's worker does not know the history of the other sites.
		notices, err = s.activate(ctx, home, t, version)
	}
	if err != nil {
		if unpacked != nil {
			s.takeBack(ctx, home, key, err)
		}
		return nil, err
	}
	resp := &agentv1.DeploySiteResponse{Release: release(version)}
	if unpacked != nil {
		resp.Skipped = count(unpacked.Skipped)
		resp.Notices = append(resp.Notices, unpacked.Notices...)
		resp.Notices = append(resp.Notices, notices...)
	}
	if ctx.Err() == nil {
		s.tidy(ctx, home, t)
	}
	return resp, nil
}

// replaced reports whether a version that is not live was so before, under
// an earlier agent process whose answer was lost: then a repeated deploy must
// not put it over what came after. Only a version that was live becomes
// previous, and the deploys of a site run one after the other, so one that a
// later version followed was done.
func (s *Service) replaced(ctx context.Context, home *tenantHome, site string, version *sitefs.Release) (bool, error) {
	if version.Previous {
		return true, nil
	}
	live, err := s.inspect(ctx, home, site, "")
	if err != nil {
		return false, err
	}
	return live != nil && live.CreatedAt.After(version.CreatedAt), nil
}

// unpack checks the upload and extracts it into a version that is not live.
func (s *Service) unpack(ctx context.Context, home *tenantHome, t *target, req *agentv1.DeploySiteRequest) (*sitefs.Extracted, error) {
	slot, release, err := s.staging.Acquire(req.GetStagingId())
	if uploadGone(err) {
		return nil, uploadLost()
	}
	if err != nil {
		return nil, err
	}
	defer release()
	if slot.TenantID != t.tenantID {
		return nil, status.Error(codes.PermissionDenied, "the upload belongs to another account")
	}
	archive, err := os.Open(slot.ArchivePath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, uploadLost()
	}
	if err != nil {
		return nil, fmt.Errorf("open the upload: %w", err)
	}
	defer archive.Close() //nolint:errcheck // read-only
	done, err := s.extractionTurn(ctx, t.tenantID)
	if err != nil {
		return nil, err
	}
	defer done()
	// The worker gets this very descriptor, so it reads what was checked.
	hash := sha256.New()
	if _, err := io.Copy(hash, &contextReader{ctx, archive}); err != nil {
		return nil, fmt.Errorf("read the upload: %w", err)
	}
	if !bytes.Equal(hash.Sum(nil), req.GetSha256()) {
		return nil, &sitefs.Error{Code: sitefs.CodeChecksumMismatch, Message: "The uploaded archive is not the one that was announced: its SHA-256 differs. Upload it again."}
	}
	// Of the folder of the homes: below a home the disk may report the
	// account's share.
	volume := filepath.Dir(home.HomeDir)
	if home.managed {
		volume = s.releaseRoot
	}
	spare, err := s.spare(volume)
	if err != nil {
		return nil, fmt.Errorf("look for room on the disk: %w", err)
	}
	// The tenant can stop its own worker, and others wait for the place.
	runCtx, cancel := context.WithTimeout(ctx, s.extractLimit)
	defer cancel()
	resp, err := s.run(runCtx, home, sitefs.Request{
		Op: sitefs.OpExtract, Domain: t.site, ReleaseID: req.GetReleaseId(), Spare: &spare,
		Limits: sitefs.Limits{
			ExtractedBytes: lowered(req.GetMaxExtractedBytes(), sitefs.MaxExtractedBytes),
			Entries:        int(lowered(uint64(req.GetMaxEntries()), sitefs.MaxEntries)), // #nosec G115 -- at most MaxEntries
		},
	}, archive)
	if err != nil && runCtx.Err() != nil && ctx.Err() == nil {
		s.log.Warn("static sites: an extraction ran out of time", "tenant", t.tenantID, "site", t.site, "release", req.GetReleaseId(), "error", err)
		return nil, status.Error(codes.Unavailable, "unpacking the archive took too long; call again to start over")
	}
	if err != nil {
		return nil, err
	}
	if resp.Extracted == nil {
		return nil, errors.New("the extraction did not say what it wrote")
	}
	return resp.Extracted, nil
}

// extractionTurn waits until the node has a place for one more extraction
// and none of the account runs. done gives the place back.
func (s *Service) extractionTurn(ctx context.Context, tenantID string) (done func(), err error) {
	waitCtx, cancel := context.WithTimeout(ctx, s.extractWait)
	defer cancel()
	unlock, err := s.unpacking.Lock(waitCtx, tenantID)
	if err == nil {
		select {
		case s.extractions <- struct{}{}:
			return func() {
				<-s.extractions
				unlock()
			}, nil
		case <-waitCtx.Done():
			unlock()
			err = waitCtx.Err()
		}
	}
	if ctx.Err() == nil {
		return nil, status.Error(codes.Unavailable, "the node is busy unpacking other archives; call again later")
	}
	return nil, err
}

// lowered returns the asked limit, or the bound when it is higher or not
// given.
func lowered(asked, bound uint64) uint64 {
	if asked == 0 {
		return bound
	}
	return min(asked, bound)
}

// contextReader stops a long read when its caller gives up.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// Activate implements SiteService.
func (s *Service) Activate(ctx context.Context, req *agentv1.ActivateSiteRequest) (*agentv1.ActivateSiteResponse, error) {
	if err := checkReleaseID(req.GetReleaseId()); err != nil {
		return nil, err
	}
	resp, err := s.goBack(ctx, req)
	var mistake *sitefs.Error
	if errors.As(err, &mistake) {
		return &agentv1.ActivateSiteResponse{Error: siteError(mistake)}, nil
	}
	if err != nil {
		return nil, s.failure(ctx, "activate the version", err)
	}
	return resp, nil
}

func (s *Service) goBack(ctx context.Context, req *agentv1.ActivateSiteRequest) (*agentv1.ActivateSiteResponse, error) {
	t, unlock, err := s.lockSite(ctx, req.GetTenantId(), req.GetDomain())
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := t.publishable(); err != nil {
		return nil, err
	}
	home, err := s.home(t)
	if err != nil {
		return nil, err
	}
	if err := s.beginBack(ctx, home, t, req.GetReleaseId()); err != nil {
		return nil, err
	}
	version, err := s.inspect(ctx, home, t.site, req.GetReleaseId())
	if errors.Is(err, errRetired) {
		if home.managed {
			// The home still has it as a revision.
			return nil, status.Error(codes.Unavailable, "the site is still being moved off the release volume; try again later")
		}
		return nil, &sitefs.Error{Code: sitefs.CodeReleaseMissing, Message: fmt.Sprintf("The version %q is not kept on the server.", req.GetReleaseId())}
	}
	if err != nil {
		return nil, err
	}
	if home.keeps() && !version.Live && !version.Previous && !version.Revision {
		// One that never was live. The switch to it would take the link from a
		// version not settled yet, which then is no revision. A restore settles
		// by itself.
		if _, err := s.settle(ctx, home, t, version.ID); err != nil {
			return nil, err
		}
	}
	wasLive, restored := version.Live, version.Revision
	if restored {
		if err := s.restore(ctx, home, t, version, req.GetAcceptIncomplete()); err != nil {
			return nil, err
		}
	}
	notices, err := s.activate(ctx, home, t, version)
	if err != nil {
		if restored && !errors.Is(err, errLinksUnsure) {
			s.cleanUp(ctx, home, sitefs.OpDiscard, resultKey{t.tenantID, t.site, version.ID})
		}
		return nil, err
	}
	if restored {
		version = s.refresh(ctx, home, t, version)
	}
	// A manual switch also leaves only the release we switched away from.
	// Retrying an already completed switch does not initiate another prune, but
	// a settling: the move off the volume left one revision more.
	if (!wasLive || home.keeps()) && ctx.Err() == nil {
		s.tidy(ctx, home, t)
	}
	return &agentv1.ActivateSiteResponse{Release: release(version), Notices: notices}, nil
}

// errLinksUnsure is joined to the error of an activation whose links could
// not be put back: current may lead to the version that failed.
var errLinksUnsure = errors.New("the links could not be put back")

// activate makes version live and marks it so. On an error the version that
// was live still is, unless the error is errLinksUnsure. The caller holds the
// site's lock.
func (s *Service) activate(ctx context.Context, home *tenantHome, t *target, version *sitefs.Release) (notices []string, err error) {
	live := liveRelease(version)
	if live.ConfigErr != nil {
		return nil, customerMistake(live.ConfigErr)
	}
	// A switch whose worker is killed tells nobody how the links were, so
	// they are read before it.
	before, err := s.links(ctx, home, t.site)
	if err != nil {
		return nil, err
	}
	// Read again: the extraction took its time, and a newer choice of the
	// panel counts.
	if t, err = s.lookup(t.tenantID, t.domain); err != nil {
		return nil, err
	}
	if err := t.publishable(); err != nil {
		return nil, err
	}
	mode := t.mode()
	move, undo := sitefs.OpActivate, sitefs.OpSetLinks
	if home.managed {
		move, undo = sitefs.OpCommit, sitefs.OpUndo
		defer func() {
			clean, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.extractLimit)
			defer cancel()
			if _, e := s.run(clean, home, sitefs.Request{Op: sitefs.OpRecover, Domain: t.site}, nil); e != nil {
				s.reapply(t.tenantID)
				err = fmt.Errorf("%w: managed switch recovery: %w", errLinksUnsure, e)
			}
		}()
		if _, err = s.run(ctx, home, sitefs.Request{Op: sitefs.OpRecover, Domain: t.site}, nil); err != nil {
			return nil, err
		}
		prepared, e := s.run(ctx, home, sitefs.Request{Op: sitefs.OpPrepare, Domain: t.site, ReleaseID: version.ID}, nil)
		if e != nil {
			return nil, e
		}
		if prepared.Links == nil {
			return nil, errors.New("missing managed links")
		}
		before = *prepared.Links
	}
	unsure := false
	// putBack returns the undo of a switch. It runs under the node's config
	// lock and so waits for nothing but the worker.
	putBack := func(l sitefs.Links) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := s.run(ctx, home, sitefs.Request{Op: undo, Domain: t.site, Links: &l}, nil)
			if err != nil {
				unsure = true
			}
			return err
		}
	}
	err = s.web.ActivateStatic(ctx, nginx.StaticActivation{
		Tenant: t.username, Site: t.site, Live: live, Mode: mode,
		Move: func(ctx context.Context) (func(context.Context) error, error) {
			resp, err := s.run(ctx, home, sitefs.Request{Op: move, Domain: t.site, ReleaseID: version.ID}, nil)
			var mistake *sitefs.Error
			switch {
			case errors.As(err, &mistake) && mistake.Code != sitefs.CodeQuotaExceeded:
				// Refused before anything changed. A full account may have
				// had room for one of the two links.
				return nil, err
			case err != nil:
				// The worker may have stopped on either side of the switch.
				return putBack(before), err
			case resp.Links == nil:
				return putBack(before), errors.New("the switch did not say how the links were")
			}
			return putBack(*resp.Links), nil
		},
	})
	// Also after a failure: a call that only waited leaves its choice behind.
	s.checkMode(t.tenantID, t.domain, mode)
	if err != nil {
		mistake := customerMistake(err)
		if errors.Is(err, nginx.ErrRulesRejected) {
			s.log.Warn("static sites: nginx refused a version's rules", "tenant", t.tenantID, "site", t.site, "release", version.ID, "error", err)
		}
		gaveUp := ctx.Err() != nil && errors.Is(err, ctx.Err())
		untried := gaveUp || errors.Is(err, nginx.ErrSwitchesPaused)
		if unsure || mistake == nil && !untried {
			// Links or rules may not be as before; a pass settles them.
			s.reapply(t.tenantID)
		}
		if unsure {
			// Only the text: a mistake in here, of the version or of the
			// undo, must not end the deploy while current may lead to it.
			return nil, errors.Join(errLinksUnsure, errors.New(err.Error()))
		}
		if mistake != nil {
			return nil, mistake
		}
		return nil, err
	}
	// An activation of the live version changes no link.
	version.Live, version.Previous = true, version.Live && version.Previous
	effective := siteconfig.Resolve(live.Config, mode, live.HTMLFiles)
	if effective.SPA && effective.SPASource == siteconfig.SourceAuto {
		notices = append(notices, spaNotice)
	}
	return notices, nil
}

// links reads which versions the site's links lead to.
func (s *Service) links(ctx context.Context, home *tenantHome, site string) (sitefs.Links, error) {
	resp, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpList, Domain: site}, nil)
	if err != nil {
		return sitefs.Links{}, err
	}
	var l sitefs.Links
	for _, r := range resp.Releases {
		if r.Live {
			l.Current = r.ID
		}
		// No link leads to a revision, which can be the previous version too.
		if r.Previous && !r.Revision {
			l.Previous = r.ID
		}
	}
	if !home.keeps() || l.Current == "" {
		return l, nil
	}
	// The list does not tell of assets kept for open pages. Making the live
	// version live changes nothing and answers all links.
	resp, err = s.run(ctx, home, sitefs.Request{Op: sitefs.OpActivate, Domain: site, ReleaseID: l.Current}, nil)
	if err != nil {
		return sitefs.Links{}, err
	}
	if resp.Links == nil {
		return sitefs.Links{}, errors.New("the worker did not say how the links are")
	}
	return *resp.Links, nil
}

// customerMistake returns the mistake behind an activation's error, or nil
// when it is a failure worth a retry.
func customerMistake(err error) error {
	var invalid *siteconfig.Error
	var mistake *sitefs.Error
	switch {
	case errors.Is(err, nginx.ErrRulesRejected):
		// What nginx said names files of the node, so it stays in the log.
		return &sitefs.Error{Code: sitefs.CodeRulesRejected, Message: "The web server refused the redirects or headers of pidgin.toml; simplify them and deploy again."}
	case errors.Is(err, nginx.ErrSiteOfOtherAccount):
		return &sitefs.Error{Code: sitefs.CodePathConflict, Message: "Another account of this server has a static site for this domain."}
	case errors.As(err, &invalid):
		return &sitefs.Error{Code: sitefs.CodeConfigInvalid, Message: invalid.Message, Line: invalid.Line}
	case errors.As(err, &mistake):
		return mistake
	}
	return nil
}

// takeBack removes the version a deploy unpacked and could not make live.
// It stays when current may lead to it, and when the caller gave up, the
// agent stops or the account's switches are paused: then nothing is wrong with
// it, and the same call again goes on from it, even after a restart took the
// upload. Without such a call it goes like any kept version.
func (s *Service) takeBack(ctx context.Context, home *tenantHome, key resultKey, cause error) {
	var mistake *sitefs.Error
	if errors.Is(cause, errLinksUnsure) || errors.Is(cause, nginx.ErrSwitchesPaused) || ctx.Err() != nil && !errors.As(cause, &mistake) {
		return
	}
	op := sitefs.OpDeleteRelease
	if home.Revisions != nil {
		// Also on the volume: the home can have the version as a revision.
		op = sitefs.OpDiscard
	}
	if s.cleanUp(ctx, home, op, key) {
		s.results.drop(key)
	}
}

// cleanUp removes the folder of a version that did not go live, also when the
// caller is gone. OpDiscard leaves the version's revision.
func (s *Service) cleanUp(ctx context.Context, home *tenantHome, op string, key resultKey) bool {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	if _, err := s.run(cleanupCtx, home, sitefs.Request{Op: op, Domain: key.site, ReleaseID: key.releaseID}, nil); err != nil {
		s.log.Warn("static sites: a version that did not go live could not be removed",
			"tenant", key.tenantID, "site", key.site, "release", key.releaseID, "error", err)
		return false
	}
	return true
}

// discardUpload removes a finished deploy's upload. What stays is swept once
// its time is over.
func (s *Service) discardUpload(req *agentv1.DeploySiteRequest) {
	err := s.staging.DiscardFor(req.GetStagingId(), req.GetTenantId())
	if err != nil && !errors.Is(err, staging.ErrUnknownSlot) {
		s.log.Warn("static sites: the upload of a finished deploy stays until it expires",
			"tenant", req.GetTenantId(), "staging_id", req.GetStagingId(), "error", err)
	}
}

func releaseMissing(err error) bool {
	var mistake *sitefs.Error
	return errors.As(err, &mistake) && mistake.Code == sitefs.CodeReleaseMissing
}

// liveRelease is a version as the web provisioner takes it. The kept
// settings file is checked as if new: the customer can edit it.
func liveRelease(r *sitefs.Release) nginx.LiveRelease {
	live := nginx.LiveRelease{ID: r.ID, HTMLFiles: r.HTMLFiles}
	if r.Config != nil {
		live.Config, live.ConfigErr = siteconfig.Parse(r.Config)
	}
	return live
}

// modeCheck is a finished activation and the routing choice it used.
type modeCheck struct {
	tenantID, domain string
	used             siteconfig.Mode
}

// checkMode has the choice an activation used compared with the stored one
// once no pass of the account runs. A pass hands nginx the choice it brings
// before its desired state is stored, so an activation in between reads the
// old one, and outranks the pass with it.
func (s *Service) checkMode(tenantID, domain string, used siteconfig.Mode) {
	select {
	case s.checks <- modeCheck{tenantID, domain, used}:
	default:
		// Too many wait: a pass settles the choice whatever it is.
		s.reapply(tenantID)
	}
}

func (s *Service) settleMode(ctx context.Context, c modeCheck) {
	unlock, err := s.store.TenantLocks().Lock(ctx, c.tenantID)
	if err != nil {
		// The agent stops. Its next start applies every account.
		return
	}
	defer unlock()
	t, err := s.lookup(c.tenantID, c.domain)
	if status.Code(err) == codes.NotFound {
		return
	}
	if err != nil || t.mode() != c.used {
		s.reapply(c.tenantID)
	}
}
