package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// purge removes the revisions of every site of the home. Settling cannot: it
// leaves a site without a live version alone, and nobody settles the folder of
// a domain that left the account. Nothing in releases/ is touched, so complete
// versions stay, also one that is not settled yet. The history stays too, as
// it keeps a repeated deploy from putting old content live. One site that
// fails is noted and does not keep the others.
//
// store is the account's folder on the release volume, nil without one.
func (r *revisionRun) purge(store *os.Root) error {
	if r.req.Domain != "" || r.keep != 0 {
		return errors.New("site operation purge is for a whole account that keeps nothing")
	}
	return eachSite(r.home, func(s *site, err error) error {
		if err == nil && s.dir != nil && store != nil {
			err = notAdopted(r.home, store, strings.TrimPrefix(s.path, "sites/"))
		}
		if err == nil && s.dir != nil {
			err = s.purge()
		}
		if err != nil {
			r.note(fmt.Errorf("purge %s: %w", s.path, err))
		}
		return nil
	})
}

// notAdopted refuses a site with the remains of a stopped adoption whose
// version is still whole on the volume. They are all that tells what that
// version is: without them the next prune there would take the only copy. The
// next adoption ends it, and then there is nothing left to refuse.
func notAdopted(home, store *os.Root, domain string) error {
	volume, err := openSite(store, domain)
	if err != nil {
		return err
	}
	defer volume.close()
	if volume.releases == nil {
		return nil
	}
	s, err := openSiteOf(home, domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	ids, err := s.adopting(volume)
	if err != nil {
		return err
	}
	if s.keptAssets.present {
		// Its manifest may be lost, and then only this link tells.
		stored, err := volume.version(s.keptAssets.id)
		if err != nil {
			return err
		}
		if stored {
			ids = append(ids, s.keptAssets.id)
		}
	}
	if len(ids) > 0 {
		return held("version %s is not adopted yet", ids[0])
	}
	return nil
}

// purge removes the revisions of the site. The assets kept for open pages go
// too when no version is live; otherwise settling removes them in time.
func (s *site) purge() error {
	if err := s.removeRevisions(); err != nil {
		return err
	}
	var err error
	if s.releases, err = ourFolder(s.dir, "releases", s.path+"/releases"); err != nil {
		return err
	}
	var notOurs *Error
	current, err := s.readLink(linkCurrent)
	if errors.As(err, &notOurs) {
		return nil // whatever that is, something may be served
	}
	if err != nil || current.exists || current.managed {
		return err
	}
	previous, err := s.readLink(linkPrevious)
	if err != nil && !errors.As(err, &notOurs) {
		return err
	}
	if previous.ready && previous.exists {
		// The version waits in the home until one is live again. On a full
		// quota the assets have to go before there is room for the link.
		s.previous = previous
		if err := s.leadToVersion(); noRoomForLink(err) {
			if err := s.removeKeptAssets(); err != nil {
				return err
			}
			return s.leadToVersion()
		} else if err != nil {
			return err
		}
	}
	if previous.assets {
		// First, as when the assets expire: it must not lead nowhere.
		if err := removeFile(s.dir, linkPrevious); err != nil {
			return err
		}
		if err := syncDirectory(s.dir, "."); err != nil {
			return fmt.Errorf("sync %s: %w", s.path, err)
		}
	}
	return s.removeKeptAssets()
}

// waits reports whether a version replaced is not settled because the site has
// no live version. A stopped settling may have set it aside.
func (r *revisionRun) waits() (bool, error) {
	s, err := openSiteOf(r.home, r.req.Domain, true)
	if err != nil {
		return false, err
	}
	defer s.close()
	if s.current.exists || !s.previous.present || s.previous.managed || s.releases == nil {
		return false, nil
	}
	for _, name := range []string{s.previous.id, tmpPrefix + s.previous.id} {
		_, err := s.releases.Lstat(name)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("inspect %s/releases/%s: %w", s.path, name, err)
		}
	}
	return false, nil
}
