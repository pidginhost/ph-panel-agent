package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	managedPending = ".ph-pending"
	managedPrior   = ".ph-prior"
	// OpPrepare performs the volume copies before nginx takes its lock.
	OpPrepare = "prepare-managed"
	// OpCommit changes the live links under the nginx lock.
	OpCommit = "commit-managed"
	// OpUndo reverses a rejected nginx switch without copying content.
	OpUndo = "undo-managed"
	// OpRecover settles a pending or interrupted switch outside nginx.
	OpRecover = "recover-managed"
	// OpMakeRoom removes revisions and kept assets of the account's other
	// sites until the version, which waits on the volume, fits in the home. It
	// removes nothing when all of them would not be enough.
	OpMakeRoom = "make-room"
)

// RunManaged is the two-volume worker. Both roots belong to one tenant.
// Only a published version belongs on the writable home volume. The
// independently capped volume holds candidates and the rollback copy.
// The agent serializes switches and all other mutations of these roots.
func RunManaged(home, store *os.Root, req Request, archive *os.File, now time.Time) (*Response, error) {
	if req.Op == OpPurge && home != nil && store != nil && req.Keep != nil {
		r := &revisionRun{home: home, req: req, keep: *req.Keep, now: now}
		return r.finish(r.purge(store))
	}
	if home == nil || store == nil || !ValidDomain(req.Domain) || req.ReleaseID != "" && !ValidReleaseID(req.ReleaseID) {
		return nil, errors.New("invalid managed site operation")
	}
	switch req.Op {
	case OpAdopt:
		return adopt(home, store, req, now)
	case OpMakeRoom:
		return makeRoom(home, store, req, now)
	}
	r := &Response{}
	m := managedSite{home: home, store: store, domain: req.Domain, keeps: req.Keep != nil}
	if m.keeps {
		m.note = func(err error) { r.Unfinished = cut(strings.ToValidUTF8(err.Error(), "?"), MaxUnfinishedBytes) }
	}
	err := m.run(req, r, archive, now)
	return finishOperation(r, err)
}

type managedSite struct {
	home, store *os.Root
	domain      string
	// keeps says that the account has revisions, so its other sites may be in
	// the home already. note then takes what an operation goes on without.
	keeps bool
	note  func(error)
}

// isPrevious reports whether version id, which the volume has, is the one
// before the live one. In an account with revisions it is so too when the link
// to it was lost halfway through an adoption: the volume has the only copy.
func (m managedSite) isPrevious(s *site, id string) bool {
	if s.previous.managed || !m.keeps {
		return s.previous.managed && s.previous.id == id
	}
	return s.previous.present && !s.previous.exists && s.previous.id == id || s.keptAssets.present && s.keptAssets.id == id
}

func (m managedSite) run(q Request, r *Response, archive *os.File, now time.Time) error {
	id := q.ReleaseID
	d := m.domain
	var err error
	switch q.Op {
	case OpExtract:
		r.Extracted, err = extractFrom(m.store, m.home, archive, d, id, q.Limits, q.Spare, build{}, now)
		var problem *Error
		if quotaFull(err) || errors.As(err, &problem) && problem.Code == CodeQuotaExceeded {
			return syscall.ENOSPC
		}
	case OpInventory:
		r.Inventory, err = inventory(m.home, d)
	case OpList:
		r.Releases, err = m.list()
	case OpInspect:
		r.Release, err = m.inspect(id)
		if m.keeps && releaseGone(err) {
			var was bool
			if was, err = m.onlyRevision(id, err); was {
				r.Retired = true
			}
		}
	case OpPrepare:
		if q.Spare != nil {
			used, e := siteBytes(m.home, d, "", MaxEntries, m.keeps)
			if e != nil {
				return e
			}
			if used > *q.Spare {
				return syscall.ENOSPC
			}
		}
		var before Links
		before, err = m.switchTo(id, q.LiveLimit, nil, true)
		r.Links = &before
	case OpCommit, OpUndo:
		var before Links
		before, err = m.move(id, q.Links, q.Op == OpUndo)
		r.Links = &before
	case OpRecover:
		err = m.recover()
	case OpActivate:
		var before Links
		before, err = m.switchTo(id, q.LiveLimit, nil, false)
		r.Links = &before
	case OpSetLinks:
		if q.Links == nil {
			return errors.New("missing managed links")
		}
		_, err = m.switchTo(q.Links.Current, 0, q.Links, false)
	case OpPrune:
		r.Removed, err = m.prune()
	case OpDeleteRelease:
		err = m.deleteAsked(id)
	case OpDiscard:
		err = m.discard(id)
	case OpRemove:
		if q.Keep != nil {
			// A stopped adoption may have left revisions.
			err = (&revisionRun{home: m.home, req: q, keep: *q.Keep, now: now}).remove()
		} else {
			err = Remove(m.home, d)
		}
		if err == nil {
			err = Remove(m.store, d)
		}
	default:
		return errors.New("unknown managed operation")
	}
	return err
}

func (m managedSite) list() ([]Release, error) {
	local, err := List(m.home, m.domain)
	if err != nil {
		return nil, err
	}
	external, err := List(m.store, m.domain)
	if err != nil {
		return nil, err
	}
	s, err := m.open()
	if err != nil {
		return nil, err
	}
	defer s.close()
	seen := map[string]bool{}
	for _, v := range local {
		seen[v.ID] = true
	}
	for _, v := range external {
		if seen[v.ID] {
			continue
		}
		v.Live = s.current.managed && v.ID == s.current.id
		v.Previous = m.isPrevious(s, v.ID)
		local = append(local, v)
	}
	if len(local) > maxListed {
		return nil, errors.New("too many managed releases")
	}
	return local, nil
}

func (m managedSite) inspect(id string) (*Release, error) {
	s, err := m.open()
	if err != nil {
		return nil, err
	}
	defer s.close()
	if id == "" {
		id = s.current.id
	}
	if id == "" {
		return nil, nil
	}
	if ok, err := s.version(id); err != nil {
		return nil, err
	} else if ok && (!s.current.managed || id != s.current.id) {
		return s.release(id, true)
	}
	r, err := Inspect(m.store, m.domain, id)
	if err != nil {
		return nil, err
	}
	r.Live = s.current.managed && s.current.id == id
	r.Previous = m.isPrevious(s, id)
	return r, nil
}

func releaseGone(err error) bool {
	var mistake *Error
	return errors.As(err, &mistake) && mistake.Code == CodeReleaseMissing
}

// onlyRevision reports whether version id, which is missing says is in neither
// place, is a revision in the home. Then it was live, and a repeated deploy
// must not build it on the volume: there it would look like a version half
// adopted, and what tells of that is taken back. Folders that cannot be read
// stop no publish, and nothing is taken from them either.
func (m managedSite) onlyRevision(id string, missing error) (bool, error) {
	s, err := m.open()
	if err != nil {
		return false, err
	}
	defer s.close()
	if s.dir == nil {
		return false, missing
	}
	err = s.openOurRevisions()
	listed := false
	if err == nil {
		listed, err = s.hasManifest(id)
	}
	switch {
	case listed:
		return true, nil
	case err == nil, errors.Is(err, fs.ErrPermission):
		return false, missing
	}
	return false, err
}

func (m managedSite) prepare() (*site, error) {
	for _, root := range []*os.Root{m.home, m.store} {
		if _, err := ensureFolders(root, "sites/"+m.domain+"/releases", nil); err != nil {
			return nil, err
		}
	}
	s, err := m.open()
	if err != nil {
		return nil, err
	}
	// Taking back gives room for the links.
	if err = m.takeBack(s, before{}); err == nil {
		err = m.prepareLinks(s)
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (m managedSite) prepareLinks(s *site) error {
	if _, err := s.clearTempLinks(); err != nil {
		return err
	}
	target := m.linkTarget(s)
	old, err := s.dir.Readlink("managed")
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return makeLink(s.dir, target, "managed")
	case err != nil || old != target:
		return pathConflict(s.path + "/managed")
	}
	return nil
}

// An in-flight switch leaves current pointing to a complete copy of the
// old release on the managed volume. Recover it before another switch.
func (m managedSite) restoreCurrent(s *site) error {
	if !s.current.managed {
		return nil
	}
	id := s.current.id
	ok, err := s.version(id)
	if err != nil {
		return err
	}
	if !ok {
		if err := copyVersion(m.store, m.home, m.domain, id); err != nil {
			return err
		}
	}
	if err := s.point(linkCurrent, id); err != nil {
		return err
	}
	s.current = link{id: id, exists: true, present: true}
	return syncDirectory(s.dir, ".")
}

// A restored local duplicate must not shadow a managed rollback or
// cause pruning to delete the tree referenced by the previous link.
func (s *site) checkManagedPrevious() error {
	if !s.previous.managed {
		return nil
	}
	local, err := s.version(s.previous.id)
	if err != nil {
		return err
	}
	if local {
		return pathConflict(s.path + "/releases/" + s.previous.id)
	}
	return nil
}

func (m managedSite) switchTo(id string, limit uint64, undo *Links, prepare bool) (Links, error) {
	if id == "" && undo == nil || id != "" && !ValidReleaseID(id) || undo != nil && undo.Previous != "" && !ValidReleaseID(undo.Previous) {
		return Links{}, errors.New("invalid managed switch")
	}
	s, err := m.prepare()
	if err != nil {
		return Links{}, err
	}
	defer s.close()
	if err := m.restoreCurrent(s); err != nil {
		return Links{}, err
	}
	if err := s.checkManagedPrevious(); err != nil {
		return Links{}, err
	}
	before := s.links()
	if s.previous.managed {
		before.Previous = s.previous.id
	}
	if before.Current == id && undo == nil {
		return before, nil
	}
	if id != "" && id != before.Current {
		if err := m.checkCandidate(s, id, limit); err != nil {
			return Links{}, err
		}
	}
	if id != before.Current {
		if err := m.exchange(s, before.Current, id, prepare); err != nil {
			if recovery := m.restoreCurrent(s); recovery != nil {
				return Links{}, fmt.Errorf("restore managed current after %v: %w", err, recovery)
			}
			if quotaFull(err) {
				return Links{}, refuse(CodeQuotaExceeded, "The published site does not fit in the account's free space.")
			}
			return Links{}, err
		}
	}
	if prepare {
		return before, nil
	}
	prev := before.Current
	if undo != nil {
		prev = undo.Previous
	}
	if err := m.previous(s, prev); err != nil {
		return Links{}, err
	}
	return before, syncDirectory(s.dir, ".")
}

func (m managedSite) previous(s *site, id string) error {
	target, err := m.whereIs(s, id)
	if err != nil {
		return err
	}
	return s.leadPrevious(target)
}

// whereIs returns what a link to version id has to name, "" for no version.
func (m managedSite) whereIs(s *site, id string) (string, error) {
	if id == "" {
		return "", nil
	}
	if ok, err := s.version(id); err != nil {
		return "", err
	} else if ok {
		return "releases/" + id, nil
	}
	if _, err := m.store.Lstat(s.path + "/releases/" + id); err != nil {
		return "", err
	}
	return managedLink + "/" + id, nil
}

// leadPrevious makes previous name target, or removes it for "".
func (s *site) leadPrevious(target string) error {
	if target == "" {
		return removeFile(s.dir, linkPrevious)
	}
	return s.pointTo(linkPrevious, target)
}

func (m managedSite) checkCandidate(s *site, id string, limit uint64) error {
	src := m.store
	if local, err := s.version(id); err != nil {
		return err
	} else if local {
		src = m.home
	}
	n, err := siteBytes(src, m.domain, id, MaxEntries, m.keeps)
	if err != nil {
		return err
	}
	if limit == 0 {
		return nil
	}
	used, err := liveBytes(m.home, "", "", MaxEntries, m.keeps)
	if err != nil {
		return err
	}
	current, err := siteBytes(m.home, m.domain, "", MaxEntries, m.keeps)
	if err != nil {
		return err
	}
	if used < current {
		return baseChanged()
	}
	if n > limit || used-current > limit-n {
		return refuse(CodeQuotaExceeded, "The combined live sites would exceed the account disk limit.")
	}
	return nil
}

func (m managedSite) exchange(s *site, old, id string, prepare bool) error {
	local := false
	if id != "" {
		var err error
		if local, err = s.version(id); err != nil {
			return err
		}
	}
	if old != "" {
		if err := copyVersion(m.home, m.store, m.domain, old); err != nil {
			if quotaFull(err) {
				return syscall.ENOSPC
			}
			return err
		}
		if err := s.pointTo(linkCurrent, "managed/"+old); err != nil {
			return err
		}
		s.current = link{id: old, present: true, managed: true}
		if err := syncDirectory(s.dir, "."); err != nil {
			return err
		}
		if err := s.removeVersion(old); err != nil {
			return err
		}
	}
	if id == "" {
		if err := s.dir.Remove(linkCurrent); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		s.current = link{}
		return nil
	}
	if prepare {
		if s.previous.present {
			previous, err := s.dir.Readlink(linkPrevious)
			if err != nil {
				return err
			}
			if err := s.pointTo(managedPrior, previous); err != nil {
				return err
			}
		}
		// Only a newly copied candidate may be removed on recovery.
		if !local {
			if err := s.point(managedPending, id); err != nil {
				return err
			}
		}
		if err := syncDirectory(s.dir, "."); err != nil {
			return err
		}
	}
	if !local {
		if err := copyVersion(m.store, m.home, m.domain, id); err != nil {
			return errors.Join(err, removeTemporary(s.releases, id))
		}
	}
	if prepare {
		return nil
	}
	if err := s.point(linkCurrent, id); err != nil {
		if !local {
			return errors.Join(err, s.removeVersion(id))
		}
		return err
	}
	s.current = link{id: id, present: true, exists: true}
	return nil
}

// deleteAsked deletes a version the customer names, with all that is kept of
// it. Only his request may cost him a revision, never a prune.
func (m managedSite) deleteAsked(id string) error {
	return m.delete(id, func(s *site) error {
		if err := m.forget(s, id); err != nil || !m.keeps {
			return err
		}
		return s.dropAdopted(id)
	})
}

// discard is OpDiscard. The version before is not what a deploy takes back.
func (m managedSite) discard(id string) error {
	if !m.keeps {
		return errors.New("site operation discard is for accounts with revisions")
	}
	s, err := m.open()
	if err != nil {
		return err
	}
	before := id != s.current.id && (s.previous.present && s.previous.id == id || m.isPrevious(s, id))
	s.close()
	if before {
		return nil
	}
	return m.delete(id, nil)
}

// delete removes the folders of a version that is not live. first, if any,
// runs before that and can still refuse.
func (m managedSite) delete(id string, first func(*site) error) error {
	if !ValidReleaseID(id) {
		return errors.New("invalid release")
	}
	s, err := m.open()
	if err != nil {
		return err
	}
	defer s.close()
	if s.current.id == id {
		return refuse(CodeReleaseLive, "That release is live.")
	}
	if first != nil {
		if err := first(s); err != nil {
			return err
		}
	}
	if err := DeleteRelease(m.home, m.domain, id); err != nil {
		return err
	}
	return DeleteRelease(m.store, m.domain, id)
}

func (m managedSite) prune() ([]string, error) {
	if err := m.recover(); err != nil {
		return nil, err
	}
	versions, err := m.list()
	if err != nil {
		return nil, err
	}
	// A restored account may have lost its links. Keep its saved releases
	// available for reconciliation until it is serving again.
	if !slices.ContainsFunc(versions, func(v Release) bool { return v.Live }) {
		return nil, nil
	}
	var removed []string
	for _, v := range versions {
		if v.Live || v.Previous {
			if _, err := Inspect(m.home, m.domain, v.ID); err == nil {
				if err := DeleteRelease(m.store, m.domain, v.ID); err != nil {
					return removed, err
				}
			}
			continue
		}
		if err := m.delete(v.ID, nil); err != nil {
			return removed, err
		}
		removed = append(removed, v.ID)
	}
	for _, base := range []*os.Root{m.home, m.store} {
		site, e := openSite(base, m.domain)
		if e != nil {
			return removed, e
		}
		if site.releases != nil {
			var c *contents
			c, e = site.scan()
			if e == nil {
				e = errors.Join(site.sweep(c, time.Now().Add(-leftoverAge))...)
			}
		}
		site.close()
		if e != nil {
			return removed, e
		}
	}
	return removed, nil
}

// move runs inside nginx's short config lock. Only switch links here.
func (m managedSite) move(id string, undo *Links, reverting bool) (Links, error) {
	s, err := openSite(m.home, m.domain)
	if err != nil {
		return Links{}, err
	}
	defer s.close()
	if s.dir == nil {
		return Links{}, releaseMissing(id)
	}
	if _, err := s.clearTempLinks(); err != nil {
		return Links{}, err
	}
	before := Links{Current: s.current.id, Previous: s.previous.id}
	if reverting {
		if undo == nil {
			return Links{}, errors.New("missing old links")
		}
		pending, e := s.readLink(managedPending)
		if e != nil {
			return Links{}, e
		}
		if undo.Current != "" && !ValidReleaseID(undo.Current) {
			return Links{}, errors.New("invalid old release")
		}
		// The candidate in the home is a copy that recovery removes.
		target := managedLink + "/" + undo.Previous
		if undo.Previous == "" || pending.id != undo.Previous {
			if target, err = m.whereIs(s, undo.Previous); err != nil {
				return Links{}, err
			}
		}
		// current first: until previous follows it names the same version, or
		// is gone, and recovery finds what it was in managedPrior. The other
		// way round the refused version would be live and nothing would name
		// the good one.
		switch {
		case undo.Current == "":
			err = removeFile(s.dir, linkCurrent)
		case undo.Current != s.current.id:
			err = s.pointTo(linkCurrent, managedLink+"/"+undo.Current)
		}
		if err != nil {
			return Links{}, err
		}
		return before, s.leadPrevious(target)
	}
	if !ValidReleaseID(id) {
		return Links{}, errors.New("invalid commit release")
	}
	if s.current.exists && id == s.current.id {
		return before, nil
	}
	if s.current.present && !s.current.managed {
		return Links{}, baseChanged()
	}
	if ok, err := s.version(id); err != nil {
		return Links{}, err
	} else if !ok {
		return Links{}, releaseMissing(id)
	}
	if err := m.previous(s, before.Current); err != nil {
		return Links{}, err
	}
	if err := s.point(linkCurrent, id); err != nil {
		return Links{}, err
	}
	return before, syncDirectory(s.dir, ".")
}

func (m managedSite) recover() error { return m.recoverSwitch(false) }

// recoverSwitch is recover that, when the site is to be adopted, leaves what a
// stopped adoption made to the next one.
func (m managedSite) recoverSwitch(adopting bool) error {
	s, err := m.open()
	if err != nil {
		return err
	}
	defer s.close()
	if s.dir == nil {
		return nil
	}
	if _, err := s.clearTempLinks(); err != nil {
		return err
	}
	for _, name := range []string{tmpPrefix + managedPending, tmpPrefix + managedPrior} {
		if _, e := s.dir.Readlink(name); e == nil {
			if err := s.dir.Remove(name); err != nil {
				return err
			}
		} else if !errors.Is(e, fs.ErrNotExist) {
			return e
		}
	}
	prior, err := s.readLink(managedPrior)
	if err != nil {
		return err
	}
	pending, err := s.readLink(managedPending)
	if err != nil {
		return err
	}
	// A crash can split the two link changes of a commit or an undo. Then
	// both name the live version, or without a live one previous is gone.
	// Restore the previous link saved before the move.
	same := s.current.managed && s.previous.present && s.previous.id == s.current.id
	if same || prior.present && !s.current.present {
		if prior.present {
			target, e := s.dir.Readlink(managedPrior)
			if e != nil {
				return e
			}
			if e = s.pointTo(linkPrevious, target); e != nil {
				return e
			}
		} else if err := s.dir.Remove(linkPrevious); err != nil {
			return err
		}
		s.previous = prior
	}
	if pending.present {
		if pending.id != s.current.id {
			// Only reclaim a candidate that still has its own complete copy.
			if _, err := Inspect(m.store, m.domain, pending.id); err != nil {
				return err
			}
			if err := s.removeVersion(pending.id); err != nil {
				return err
			}
		}
		if err := s.dir.Remove(managedPending); err != nil {
			return err
		}
	}
	if prior.present {
		if err := s.dir.Remove(managedPrior); err != nil {
			return err
		}
	}
	if adopting {
		err = m.leadBack(s)
	} else {
		err = m.takeBack(s, before{})
	}
	if err != nil {
		return err
	}
	if err := s.checkManagedPrevious(); err != nil {
		return err
	}
	return m.restoreCurrent(s)
}
