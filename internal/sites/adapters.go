package sites

import (
	"context"
	"errors"

	"github.com/pidginhost/ph-panel-agent/internal/files"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner/web/nginx"
	"github.com/pidginhost/ph-panel-agent/internal/sites/sitefs"
)

// Releases returns the reader of live versions the web provisioner's passes
// use.
func (s *Service) Releases() nginx.StaticReleases { return liveReader{s} }

type liveReader struct{ s *Service }

// Live implements nginx.StaticReleases. The account comes from the pass: its
// desired state may not be stored yet.
func (r liveReader) Live(ctx context.Context, t *provisioner.TenantInfo, site, wanted string) (*nginx.LiveRelease, error) {
	home := r.s.homeOf(&files.TenantInfo{TenantID: t.ID, DiskQuotaBytes: t.Limits.DiskQuotaBytes, HomeDir: t.HomeDir, Username: t.Username, UID: t.UID, GID: t.GID, Revisions: t.Revisions})
	version, err := r.s.liveVersion(ctx, home, site)
	if err != nil {
		return nil, err
	}
	if version == nil && sitefs.ValidReleaseID(wanted) {
		if version, err = r.s.link(ctx, home, site, wanted); err != nil {
			return nil, err
		}
	}
	if version == nil {
		return nil, nil
	}
	live := liveRelease(version)
	return &live, nil
}

// liveVersion reads the live version of a site for a pass, nil without one. On
// the release volume an interrupted switch is recovered first.
func (s *Service) liveVersion(ctx context.Context, home *tenantHome, site string) (*sitefs.Release, error) {
	if !home.managed {
		version, err := s.inspect(ctx, home, site, "")
		if err != nil || !home.managed {
			return version, err
		}
		// Only that read told that the site is on the volume.
	}
	if _, err := s.run(ctx, home, sitefs.Request{Op: sitefs.OpRecover, Domain: site}, nil); err != nil {
		return nil, err
	}
	return s.inspect(ctx, home, site, "")
}

// link makes the wanted version live on a site without a live one, as after
// a restore. It returns nil when that version is not kept. The pass it works
// for holds the account's lock, so it does not wait out a deploy; the pass
// then keeps the rules in force and reads again later.
func (s *Service) link(ctx context.Context, home *tenantHome, site, wanted string) (*sitefs.Release, error) {
	unlock, err := s.lockBriefly(ctx, site, s.linkWait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	t := &target{tenantID: home.TenantID, site: site}
	s.noted(t, s.begin(ctx, home, t, wanted))
	// A call that held the lock may have made a version live.
	version, err := s.inspect(ctx, home, site, "")
	if err != nil || version != nil {
		return version, err
	}
	restored := false
	if home.keeps() {
		restored, err = s.restoreWanted(ctx, home, t, wanted)
		if errors.Is(err, errRetired) || releaseMissing(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
	}
	_, err = s.run(ctx, home, sitefs.Request{Op: sitefs.OpActivate, Domain: site, ReleaseID: wanted}, nil)
	if releaseMissing(err) {
		return nil, nil
	}
	if err != nil {
		if restored {
			s.cleanUp(ctx, home, sitefs.OpDiscard, resultKey{t.tenantID, site, wanted})
		}
		return nil, err
	}
	if home.keeps() {
		s.tidy(ctx, home, t)
	}
	s.log.Info("static sites: a site without a live version got its recorded one", "username", home.Username, "site", site, "release", wanted)
	return s.inspect(ctx, home, site, "")
}

// restoreWanted builds the wanted version again if it is a revision. One that
// cannot come back as it was counts as errRetired: nobody is there to accept
// that, and the site then has no version, as when it is not kept at all.
func (s *Service) restoreWanted(ctx context.Context, home *tenantHome, t *target, wanted string) (restored bool, err error) {
	version, err := s.inspect(ctx, home, t.site, wanted)
	if err != nil || !version.Revision {
		return false, err
	}
	err = s.restore(ctx, home, t, version, false)
	var mistake *sitefs.Error
	if errors.As(err, &mistake) && mistake.Code == sitefs.CodeRevisionIncomplete {
		s.log.Warn("static sites: the recorded version of a site without a live one cannot come back as it was",
			"tenant", t.tenantID, "site", t.site, "release", wanted, "error", err)
		return false, errRetired
	}
	return err == nil, err
}
