package sites

import (
	"context"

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
	home := &files.TenantInfo{TenantID: t.ID, DiskQuotaBytes: t.Limits.DiskQuotaBytes, HomeDir: t.HomeDir, Username: t.Username, UID: t.UID, GID: t.GID, Revisions: t.Revisions}
	if r.s.releaseRoot != "" {
		if _, err := r.s.run(ctx, home, sitefs.Request{Op: sitefs.OpRecover, Domain: site}, nil); err != nil {
			return nil, err
		}
	}
	version, err := r.s.inspect(ctx, home, site, "")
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

// link makes the wanted version live on a site without a live one, as after
// a restore. It returns nil when that version is not kept. The pass it works
// for holds the account's lock, so it does not wait out a deploy; the pass
// then keeps the rules in force and reads again later.
func (s *Service) link(ctx context.Context, home *files.TenantInfo, site, wanted string) (*sitefs.Release, error) {
	unlock, err := s.lockBriefly(ctx, site, s.linkWait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// A call that held the lock may have made a version live.
	version, err := s.inspect(ctx, home, site, "")
	if err != nil || version != nil {
		return version, err
	}
	_, err = s.run(ctx, home, sitefs.Request{Op: sitefs.OpActivate, Domain: site, ReleaseID: wanted}, nil)
	if releaseMissing(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.log.Info("static sites: a site without a live version got its recorded one", "username", home.Username, "site", site, "release", wanted)
	return s.inspect(ctx, home, site, "")
}
