package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"syscall"
)

// before is what the site had of its own before the adoption.
type before struct {
	// known is false after a stopped run. All that is there counts as ours
	// then.
	known   bool
	history []string
	folders map[string]bool
	listed  bool // the live version had its list of files
}

// ourFolders are made for revisions and assets, the inner one first.
var ourFolders = []string{revisionsFolder + "/" + objectsFolder, revisionsFolder, assetsFolder}

// open opens the site in the home. After a stopped adoption the version on the
// volume is still the one before, wherever previous leads by then.
func (m managedSite) open() (*site, error) {
	s, err := openSite(m.home, m.domain)
	if err != nil {
		return nil, err
	}
	if err := m.findUnfinished(s); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (m managedSite) findUnfinished(s *site) error {
	if s.previous.present && !s.previous.managed {
		return nil
	}
	volume, err := openSite(m.store, m.domain)
	if err != nil {
		return err
	}
	defer volume.close()
	ids, err := s.adopting(volume)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if s.previous.present && s.previous.id != id || s.keptAssets.present && s.keptAssets.id != id {
			continue
		}
		s.unfinished = id
		s.previous = link{id: id, present: true, managed: true}
		s.keptAssets = link{}
		return nil
	}
	return nil
}

// adopting lists the versions whose adoption was stopped, newest first: they
// are whole on the volume and have a manifest in the home. The live one is
// none, as it never goes from the home by an adoption.
func (s *site) adopting(volume *site) ([]string, error) {
	// Folders that cannot be read are the customer's doing. They never kept
	// a managed site from working.
	if err := s.openOurRevisions(); err != nil && !errors.Is(err, fs.ErrPermission) {
		return nil, err
	}
	if s.revisions == nil {
		return nil, nil
	}
	c, err := volume.scan()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, v := range c.versions {
		if v.name == s.current.id {
			continue
		}
		listed, err := s.hasManifest(v.name)
		if err != nil && !errors.Is(err, fs.ErrPermission) {
			return nil, err
		}
		if listed {
			ids = append(ids, v.name)
		}
	}
	return ids, nil
}

// hasManifest reports whether revisions/ has a manifest of version id, also a
// temporary one.
func (s *site) hasManifest(id string) (bool, error) {
	if s.revisions == nil {
		return false, nil
	}
	for _, name := range []string{id + manifestSuffix, tmpPrefix + id + manifestSuffix} {
		info, err := lstatFile(s.revisions, name)
		if err != nil {
			return false, err
		}
		if info != nil {
			return true, nil
		}
	}
	return false, nil
}

// stopped returns the version before that a stopped adoption had begun to
// convert, "" when there is none. It is on the volume, or still in the home.
func (m managedSite) stopped(s *site) (string, error) {
	id := s.previous.id
	if s.unfinished != "" || !s.previous.exists || id == s.current.id {
		return s.unfinished, nil
	}
	if err := s.openOurRevisions(); err != nil && !errors.Is(err, fs.ErrPermission) {
		return "", err
	}
	listed, err := s.hasManifest(id)
	if err != nil && !errors.Is(err, fs.ErrPermission) {
		return "", err
	}
	if listed || s.previous.ready {
		// The assets a ready link names may be gone, when there was no room to
		// lead it back.
		return id, nil
	}
	// Without a revision to keep only its assets tell, also half removed.
	for _, name := range []string{id, tmpPrefix + id} {
		info, err := s.dir.Lstat(assetsFolder + "/" + name)
		switch {
		case err == nil && info.IsDir():
			return id, nil
		case err == nil, errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR), errors.Is(err, fs.ErrPermission):
		default:
			return "", fmt.Errorf("inspect kept assets of %s: %w", s.path, err)
		}
	}
	return "", nil
}

// leadBack leads previous to the volume again after a stopped adoption.
func (m managedSite) leadBack(s *site) error {
	if s.unfinished == "" {
		return nil
	}
	if err := m.prepareLinks(s); err != nil {
		return err
	}
	if err := settleStep("lead back"); err != nil {
		return err
	}
	want := managedLink + "/" + s.unfinished
	if target, err := s.dir.Readlink(linkPrevious); err != nil || target != want {
		if err := s.pointTo(linkPrevious, want); err != nil {
			return err
		}
	}
	return syncDirectory(s.dir, ".")
}

// takeBack removes what a stopped adoption made of the version before, which
// is still whole where it was. Left there, it would come back as a revision
// after the version was deleted, or was live and changed. Without a trace of
// one it changes nothing: what lies there is the customer's.
//
// On a full quota it gives space back before it needs any for the links. The
// manifest goes last: until then a run that is stopped here is repeated.
func (m managedSite) takeBack(s *site, was before) error {
	id, err := m.stopped(s)
	if err != nil || id == "" {
		return err
	}
	// Open pages find their assets on the volume before those here go. Without
	// room for a link that has to wait until something is gone.
	if err := m.leadBack(s); err != nil && !noRoomForLink(err) {
		return err
	}
	if err := s.freeAdopted(id, was); err != nil {
		return err
	}
	if err := s.leadToVersion(); err != nil {
		return err
	}
	// One that stays has to be written anew, which needs room.
	ids, err := s.historyWithout(id, was)
	if err == nil && len(ids) == 0 {
		err = s.setHistory(nil)
	}
	if err != nil {
		return err
	}
	if err := m.leadBack(s); err != nil {
		return err
	}
	if err := s.endTakeBack(id, was); err != nil {
		return err
	}
	return m.leaveHistory(s, id, was)
}

// forget is takeBack of a version that is about to be deleted. Nothing has to
// lead to it any more, which also needs no room: a link that could not be led
// back goes with the version.
func (m managedSite) forget(s *site, id string) error {
	stopped, err := m.stopped(s)
	if err != nil {
		return err
	}
	if id != stopped {
		return nil
	}
	if err := s.freeAdopted(id, before{}); err != nil {
		return err
	}
	if err := s.endTakeBack(id, before{}); err != nil {
		return err
	}
	return m.leaveHistory(s, id, before{})
}

// dropAdopted removes the revision of version id that an adoption finished and
// then stopped, with the version gone from the volume and the site not yet. The
// manifest goes last, so a repeat finds what is left. Folders that cannot be
// read are an error here: a revision in them would come back.
func (s *site) dropAdopted(id string) error {
	if err := s.openOurRevisions(); err != nil {
		return err
	}
	listed, err := s.hasManifest(id)
	if err != nil || !listed {
		return err
	}
	// The live version keeps its list of files, and the history its entry:
	// this one was live.
	was := before{listed: true}
	if err := s.freeAdopted(id, was); err != nil {
		return err
	}
	return s.dropManifests(id, was)
}

// noRoomForLink reports whether err is that no link could be made, as on a full
// quota or disk.
func noRoomForLink(err error) bool { return outOfQuota(err) || errors.Is(err, syscall.ENOSPC) }

// freeAdopted removes the objects and assets that adopting version id made.
// Without room for a link previous may go on leading to those assets. Who needs
// it calls leadToVersion again: what went made room.
func (s *site) freeAdopted(id string, was before) error {
	target, err := s.dir.Readlink(linkPrevious)
	if err == nil && target == assetsFolder+"/"+id {
		if err := removeFile(s.dir, linkPrevious); err != nil {
			return err
		}
	}
	if s.objects != nil {
		if _, err := removeCopies(s.objects); err != nil {
			return err
		}
		if _, _, err := s.collectObjects(id); err != nil {
			return err
		}
	}
	if err := s.leadToVersion(); err != nil && !noRoomForLink(err) {
		return err
	}
	if err := settleStep("undo assets"); err != nil {
		return err
	}
	assets, err := ourFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil && !errors.Is(err, fs.ErrPermission) {
		return err
	}
	if assets != nil {
		defer assets.Close() //nolint:errcheck // the removals through it are checked
		// The leftovers first: without the assets a repeat may not get here.
		if _, err := removeCopies(assets); err != nil {
			return err
		}
		names, err := pickNames(assets, func(e fs.DirEntry) bool {
			return e.IsDir() && (e.Name() == id || e.Name() == tmpPrefix+id)
		})
		if err != nil {
			return err
		}
		if len(names) > 0 {
			if err := removeAssetsOf(assets, id); err != nil {
				return err
			}
		}
	}
	if s.releases != nil && s.current.id != "" && !was.listed {
		// The settling lists the live version.
		if err := removeOurFile(s.releases, s.current.id+manifestSuffix); err != nil {
			return err
		}
	}
	return s.removeEmpty(was)
}

// historyWithout is the history from before version id was adopted. When that
// is not known the entry of id goes, as the next adoption makes it again.
func (s *site) historyWithout(id string, was before) ([]string, error) {
	if was.known {
		return was.history, nil
	}
	ids, err := s.readHistory()
	return slices.DeleteFunc(slices.Clone(ids), func(entry string) bool { return entry == id }), err
}

// endTakeBack removes the manifests of version id, after which nothing tells of
// its adoption.
func (s *site) endTakeBack(id string, was before) error {
	if err := settleStep("undo sign"); err != nil {
		return err
	}
	return s.dropManifests(id, was)
}

// leaveHistory makes the history what it was without the adoption of version
// id. All else is done by then and nothing repeats it, so a failure is only
// noted: an entry too many only says that the version was live, which is true.
func (m managedSite) leaveHistory(s *site, id string, was before) error {
	ids, err := s.historyWithout(id, was)
	if err == nil {
		err = s.setHistory(ids)
	}
	if err == nil || m.note == nil {
		return err
	}
	m.note(fmt.Errorf("the history of %s still names version %s: %w", s.path, id, err))
	return nil
}

// dropManifests removes the manifests of version id and the folders that leaves
// empty.
func (s *site) dropManifests(id string, was before) error {
	if s.revisions == nil {
		return nil
	}
	for _, name := range []string{id + manifestSuffix, tmpPrefix + id + manifestSuffix} {
		if err := removeOurFile(s.revisions, name); err != nil {
			return err
		}
	}
	if err := syncDirectory(s.revisions, "."); err != nil {
		return fmt.Errorf("sync revisions of %s: %w", s.path, err)
	}
	return s.removeEmpty(was)
}

// removeEmpty removes the folders for revisions and assets that the site did
// not have and that are empty.
func (s *site) removeEmpty(was before) error {
	var errs []error
	for _, name := range ourFolders {
		// A file or link of that name is the customer's.
		if info, err := s.dir.Lstat(name); was.folders[name] || err != nil || !info.IsDir() {
			continue
		}
		if err := removeIfEmpty(s.dir, name); err != nil {
			errs = append(errs, fmt.Errorf("remove %s/%s: %w", s.path, name, err))
		}
	}
	return errors.Join(errs...)
}

// setHistory makes ids the history unless it is.
func (s *site) setHistory(ids []string) error {
	now, err := s.readHistory()
	switch {
	case err != nil || slices.Equal(now, ids):
		return err
	case len(ids) == 0:
		return removeFile(s.dir, historyName)
	}
	return s.writeHistory(ids)
}
