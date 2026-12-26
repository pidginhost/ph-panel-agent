package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
)

// purge removes the history of every site of the home. Settling cannot: it
// leaves a site without a live version alone, and nobody settles the folder of
// a domain that left the account. Nothing in releases/ is touched, so complete
// versions stay, also one that is not settled yet. One site that fails is
// noted and does not keep the others.
func (r *revisionRun) purge() error {
	if r.req.Domain != "" || r.keep != 0 {
		return errors.New("site operation purge is for a whole account that keeps nothing")
	}
	return eachSite(r.home, func(s *site, err error) error {
		if err == nil && s.dir != nil {
			err = s.purge()
		}
		if err != nil {
			r.note(fmt.Errorf("purge %s: %w", s.path, err))
		}
		return nil
	})
}

func (s *site) purge() error {
	previous, err := s.readLink(linkPrevious)
	var notOurs *Error
	if err != nil && !errors.As(err, &notOurs) {
		return err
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
	return s.removeHistory()
}

// waits reports whether a version replaced is not settled because the site has
// no live version. A stopped settling may have set it aside.
func (r *revisionRun) waits() (bool, error) {
	s, err := openSiteOf(r.home, r.req.Domain, true)
	if err != nil {
		return false, err
	}
	defer s.close()
	if s.current.exists || !s.previous.present || s.releases == nil {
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
