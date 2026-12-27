package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
)

// MaxRevisions is the most revisions an account can keep of a site.
const MaxRevisions = 5

// Upper bounds of a Usage. No run of ours gets there, but the tenant can make
// files that claim any size.
const (
	MaxUsageRevisions        = MaxRevisions * MaxEntries
	MaxUsageBytes     uint64 = 1<<63 - 1
)

// Operations of accounts with Request.Keep only.
const (
	// OpSettle turns the version replaced into a revision and removes those
	// past the ones to keep, and versions that never were live once they are
	// old, but for Request.ReleaseID.
	OpSettle = "settle"
	// OpRestore builds a version again from its revision. It is made live
	// by OpActivate.
	OpRestore = "restore"
	// OpDiscard removes the folder of a version that did not go live after
	// all, and leaves its revision. It may have Request.ManagedRoot.
	OpDiscard = "discard"
	// OpUsage counts what the revisions of all sites of the home take. It has
	// no domain.
	OpUsage = "usage"
	// OpPurge removes the revisions of all sites of the home, whatever became
	// of them, with their objects, and where no version is live the assets
	// kept. It has no domain and needs Keep 0. Versions and the history stay.
	// With Request.ManagedRoot it leaves alone, and notes, a site whose
	// adoption was stopped.
	OpPurge = "purge"
)

// Usage is what turning revisions off would free: their manifests and objects
// and the assets kept for open pages.
type Usage struct {
	Revisions int    `json:"revisions"`
	Bytes     uint64 `json:"bytes"`
}

// revisionRun is one operation of an account with Request.Keep.
type revisionRun struct {
	home *os.Root
	req  Request
	keep int
	now  time.Time
	resp Response
	// settled says that a settling changed how much the account may still
	// write, so Request.QuotaFree no longer holds.
	settled bool
}

// RunRevisions is Run for an account with Request.Keep. A publish is
// OpExtract, OpActivate and OpSettle, going back is OpRestore, OpActivate and
// OpSettle, each a run of its own.
//
// The caller holds the lock of the account for all but OpInspect, OpList,
// OpInventory and OpUsage, which change nothing.
func RunRevisions(home *os.Root, req Request, archive *os.File, now time.Time) (*Response, error) {
	if home == nil || req.Keep == nil || *req.Keep < 0 || *req.Keep > MaxRevisions {
		return nil, fmt.Errorf("site operation %s needs a home and from 0 to %d revisions to keep", req.Op, MaxRevisions)
	}
	r := &revisionRun{home: home, req: req, keep: *req.Keep, now: now}
	var err error
	switch req.Op {
	case OpInventory:
		err = r.inventory()
	case OpActivate:
		err = r.activate()
	case OpSetLinks:
		err = r.setLinks()
	case OpExtract:
		err = r.extract(archive)
	case OpRestore:
		err = r.restore()
	case OpSettle, OpPrune:
		if err = r.settle(r.keep, r.asked()...); err == nil {
			r.resp.Pending, err = r.waits()
		}
	case OpInspect:
		err = r.inspect()
	case OpList:
		err = r.list()
	case OpDiscard:
		err = r.discard()
	case OpDeleteRelease:
		err = r.delete()
	case OpRemove:
		err = r.remove()
	case OpUsage:
		err = r.usage()
	case OpPurge:
		err = r.purge(nil)
	default:
		return nil, fmt.Errorf("unknown site operation %q", req.Op)
	}
	return r.finish(err)
}

// finish is finishOperation that keeps, however the operation ends, what it
// noted and which revisions are gone all the same. Beside a mistake of the
// customer goes what caused it.
func (r *revisionRun) finish(err error) (*Response, error) {
	var mistake *Error
	if errors.As(err, &mistake) {
		if err.Error() != mistake.Error() {
			r.note(err)
		}
		return &Response{Error: mistake, Removed: r.resp.Removed, Unfinished: r.resp.Unfinished}, nil
	}
	resp, err := finishOperation(&r.resp, err)
	if err == nil {
		resp.Removed, resp.Unfinished = r.resp.Removed, r.resp.Unfinished
		return resp, nil
	}
	// A failure has no answer to carry them.
	if r.resp.Unfinished != "" {
		err = fmt.Errorf("%w (noted before that: %s)", err, r.resp.Unfinished)
	}
	if len(r.resp.Removed) > 0 {
		err = fmt.Errorf("%w (revisions removed before that: %s)", err, strings.Join(r.resp.Removed, ", "))
	}
	return nil, err
}

// open opens the site of the request and notes assets that cannot be used.
func (r *revisionRun) open() (*site, error) {
	s, err := openSiteOf(r.home, r.req.Domain, true)
	if err != nil {
		return nil, err
	}
	if s.badAssets != nil {
		r.note(s.badAssets)
	}
	return s, nil
}

// inventory has no note of its own, as the answer stands alone. The publish
// it is for says what is wrong.
func (r *revisionRun) inventory() error {
	s, err := openSiteOf(r.home, r.req.Domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	r.resp.Inventory, err = s.inventory()
	return err
}

func (r *revisionRun) activate() error {
	if err := CheckSite(r.req.Domain, r.req.ReleaseID); err != nil {
		return err
	}
	s, err := r.open()
	if err != nil {
		return err
	}
	defer s.close()
	if pending := s.pending(); pending != "" && pending != r.req.ReleaseID && r.req.ReleaseID != s.current.id {
		// The switch takes previous away from it, and then only the history
		// tells that it was live.
		if err := s.remember(pending); err != nil {
			r.note(err)
		}
	}
	return r.withHistory(func(history *room) error {
		return history.retry(func() error {
			before, err := s.activate(r.req.ReleaseID)
			if s.previous.managed {
				before.PreviousManaged = s.previous.id
			}
			r.resp.Links = &before
			return err
		})
	}, r.req.ReleaseID)
}

// withHistory runs do with the history it may remove on a full quota, and
// answers what it removed. The revisions protect names stay.
func (r *revisionRun) withHistory(do func(history *room) error, protect ...string) error {
	history := newRoom(r.home, r.req.Domain, protect...)
	history.note, history.noVolume, history.noRoot = r.note, r.req.NoVolume, r.req.NoReleaseRoot
	if !r.settled {
		history.quotaFree = r.req.QuotaFree
	}
	err := do(history)
	r.resp.Removed = append(r.resp.Removed, history.removed...)
	return err
}

func (r *revisionRun) setLinks() error {
	if r.req.Links == nil {
		return errors.New("set-links needs the links")
	}
	if err := r.req.Links.check(); err != nil {
		return err
	}
	s, err := openSiteOf(r.home, r.req.Domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	err = s.setLinks(*r.req.Links)
	// Also found out when the link is put back.
	if s.badAssets != nil {
		r.note(s.badAssets)
	}
	return err
}

// note tells the log what the operation goes on without.
func (r *revisionRun) note(err error) {
	// Invalid UTF-8 would grow on its way through JSON, past the bound.
	text := strings.ToValidUTF8(err.Error(), "?")
	if strings.Contains(r.resp.Unfinished, text) {
		return // a second try met it again
	}
	if r.resp.Unfinished != "" {
		text = r.resp.Unfinished + "\n" + text
	}
	r.resp.Unfinished = cut(text, MaxUnfinishedBytes)
}

// asked is the version the caller is about to make live, if it names one.
func (r *revisionRun) asked() []string {
	if r.req.ReleaseID == "" {
		return nil
	}
	return []string{r.req.ReleaseID}
}

// settle settles the site. The versions protect names stay whatever the quota
// and their age say.
func (r *revisionRun) settle(keep int, protect ...string) error {
	done, err := settleAs(r.home, r.req.Domain, &settling{keep: keep, now: r.now, noVolume: r.req.NoVolume, noRoot: r.req.NoReleaseRoot}, protect...)
	if done != nil {
		r.resp.Removed = append(r.resp.Removed, done.Removed...)
		r.settled = r.settled || done.cleared
		r.resp.Unreachable = done.unreachable
		for _, n := range done.notes {
			r.note(n)
		}
	}
	return err
}

// extract settles what is pending and builds a new version. History must not
// stop a publish, so a failure to settle is only noted.
func (r *revisionRun) extract(archive *os.File) error {
	domain, id := r.req.Domain, r.req.ReleaseID
	if err := CheckSite(domain, id); err != nil {
		return err
	}
	failed := r.settle(r.keep, id)
	if failed != nil {
		r.note(failed)
	}
	s, err := openSiteOf(r.home, domain, true) // settling told of bad assets
	if err != nil {
		return err
	}
	defer s.close()
	// Settling may have stopped before it got there, or had no live version.
	r.clearLeftovers(s)
	if pending := s.pending(); failed != nil && pending != "" {
		// The next switch takes previous away from it, and then only the
		// history tells that it was live.
		if err := s.remember(pending); err != nil {
			r.note(err)
		}
	}
	at, unsure, err := r.standing(s, id)
	if err != nil {
		return err
	}
	if unsure != nil {
		r.note(unsure)
	}
	if at.replaced() {
		// A repeat of a deploy whose answer was lost. Switching to it would put
		// old content over what came after.
		return refuse(CodeReleaseMissing, "The version %s was live before and a newer one replaced it; deploy again as a new version.", quote(id))
	}
	return r.withHistory(func(history *room) error {
		var err error
		r.resp.Extracted, err = extractLinked(r.home, archive, domain, id, r.req.Limits, r.req.Spare, history, r.now)
		return err
	})
}

// restore builds a version again. What is pending must be settled first: a
// later settling would write that revision anew from accepted content.
func (r *revisionRun) restore() error {
	if err := CheckSite(r.req.Domain, r.req.ReleaseID); err != nil {
		return err
	}
	id := r.req.ReleaseID
	if err := r.settle(r.keepOneMore(), id); err != nil {
		return err
	}
	s, err := openSiteOf(r.home, r.req.Domain, true)
	if err != nil {
		return err
	}
	r.clearLeftovers(s) // settling leaves a site without a live version alone
	s.close()
	// A step of freeing can take a name from the files that were checked,
	// so each try starts anew.
	return r.withHistory(func(history *room) error {
		return history.retry(func() error {
			var err error
			r.resp.Extracted, err = restore(r.home, r.req.Domain, id, r.req.Accept, r.now, r.note)
			return err
		})
	}, id)
}

// clearLeftovers removes what killed runs left before room is made: it counts
// in the quota, and neither a refusal nor a revision may come of it. What the
// agent read of the quota before is wrong then.
func (r *revisionRun) clearLeftovers(s *site) {
	removed, err := s.clearLeftovers()
	r.settled = r.settled || removed > 0
	if err != nil {
		r.note(err)
	}
}

// keepOneMore is what to keep before a revision goes: brought back or deleted,
// it makes the place that one made now takes. The settling after it trims.
// Without revisions there is no such place.
func (r *revisionRun) keepOneMore() int {
	if r.keep == 0 {
		return 0
	}
	return r.keep + 1
}

// standing is what a release id is to a site.
type standing int

const (
	standsUnknown   standing = iota
	standsLive               // the live version
	standsPending            // replaced and not settled yet
	standsRevision           // a revision, with or without a folder
	standsRetired            // was live and is no longer kept
	standsCandidate          // a folder that never went live
)

// replaced reports whether the version was live and another came after it.
func (at standing) replaced() bool {
	return at == standsPending || at == standsRevision || at == standsRetired
}

// pending returns the version replaced and not settled yet, "" without one.
func (s *site) pending() string {
	if !s.previous.exists || s.current.exists && s.previous.id == s.current.id {
		return ""
	}
	return s.previous.id
}

// standing finds out what version id is. Revisions or a history that cannot be
// read count as none and are noted. unsure is why the version may be a
// revision all the same: the revisions cannot be read, and the history does
// not say that it was never live.
func (r *revisionRun) standing(s *site, id string) (at standing, unsure, err error) {
	switch {
	case s.current.exists && id == s.current.id:
		return standsLive, nil, nil
	case id == s.pending():
		return standsPending, nil, nil
	}
	unread := s.openRevisions()
	if s.revisions != nil {
		_, err := s.revisions.Lstat(id + manifestSuffix)
		switch {
		case err == nil:
			return standsRevision, nil, nil
		case !errors.Is(err, fs.ErrNotExist):
			unread = fmt.Errorf("inspect revision %s: %w", id, err)
		case unread != nil:
			// Only the objects cannot be read, and there is no revision
			// that would need them.
			r.note(unread)
			unread = nil
		}
	}
	was, err := s.wasLive(id)
	switch {
	case unread != nil && (was || err != nil):
		unsure = errors.Join(unread, err)
	case unread != nil:
		r.note(unread)
	case err != nil:
		r.note(err)
	}
	if was {
		return standsRetired, unsure, nil
	}
	exists, err := s.version(id)
	if err != nil || !exists {
		return standsUnknown, unsure, err
	}
	return standsCandidate, unsure, nil
}

func (r *revisionRun) inspect() error {
	id := r.req.ReleaseID
	if id != "" {
		if err := CheckSite(r.req.Domain, id); err != nil {
			return err
		}
	}
	s, err := r.open()
	if err != nil {
		return err
	}
	defer s.close()
	if id == "" {
		if !s.current.exists {
			return nil
		}
		id = s.current.id
	}
	at, unsure, err := r.standing(s, id)
	if err != nil {
		return err
	}
	if unsure != nil {
		// Calling a kept revision retired would give it up.
		return unsure
	}
	switch at {
	case standsLive:
		if r.resp.Release, err = s.releaseNoting(id, true, r.note); err != nil {
			return err
		}
		// A switch stopped halfway leaves both links on it.
		r.resp.Release.Previous = false
		return nil
	case standsUnknown:
		return releaseMissing(id)
	case standsRetired:
		r.resp.Retired = true
		return nil
	case standsRevision:
		r.resp.Release, err = r.revision(s, id)
		return err
	}
	if r.resp.Release, err = s.release(id, true); err != nil {
		return err
	}
	r.resp.Release.Previous = at == standsPending
	return nil
}

// revision describes revision id with its settings file.
func (r *revisionRun) revision(s *site, id string) (*Release, error) {
	m, err := readManifest(s.revisions, id+manifestSuffix, id)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, releaseMissing(id)
	}
	if err != nil {
		r.note(err)
	}
	rel := describeRevision(summary(id, m))
	if m != nil {
		rel.Config = m.Config
	}
	all, err := s.readRevisions()
	if err != nil {
		r.note(err)
	}
	for _, v := range all {
		if v.ID == id {
			rel.Stored = min(v.stored, MaxUsageBytes)
		}
	}
	rel.Previous = s.newestRevision(all) == id
	return &rel, nil
}

func describeRevision(v revision) Release {
	return Release{
		ID: v.ID, CreatedAt: v.Created, Files: v.Files, Bytes: v.Bytes, HTMLFiles: v.HTMLFiles,
		Revision: true, Stored: min(v.stored, MaxUsageBytes), Incomplete: v.Incomplete || v.damaged,
	}
}

// newestRevision returns the revision that counts as the previous version, ""
// when that one is not settled yet or there is none. all is sorted, newest
// first.
func (s *site) newestRevision(all []revision) string {
	if s.pending() != "" {
		return ""
	}
	for _, v := range all {
		if !v.damaged && (!s.current.exists || v.ID != s.current.id) {
			return v.ID
		}
	}
	return ""
}

// list describes the live version, the one not settled yet, the revisions and
// the versions that never went live, newest first. What cannot be read is
// noted, and the rest is listed all the same.
func (r *revisionRun) list() error {
	s, err := r.open()
	if err != nil {
		return err
	}
	defer s.close()
	if s.badAssets == nil {
		// No link leads there after a publish, but it stops the settling.
		assets, err := openFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
		if err != nil {
			r.note(err)
		} else if assets != nil {
			_ = assets.Close() // read-only
		}
	}
	all, err := s.readRevisions()
	if err != nil {
		r.note(err)
	}
	gone, err := s.readHistory()
	if err != nil {
		r.note(err)
	}
	pending := s.pending()
	folder := func(id string) bool { return s.current.exists && id == s.current.id || id == pending }
	newest := s.newestRevision(all)
	for _, v := range all {
		// A stopped settling leaves both. The folder is what still counts.
		if folder(v.ID) {
			continue
		}
		rel := describeRevision(v)
		rel.Previous = v.ID == newest
		r.resp.Releases = append(r.resp.Releases, rel)
		gone = append(gone, v.ID)
	}
	c, err := s.scan()
	if err != nil {
		return err
	}
	room := maxListed - len(r.resp.Releases)
	for _, v := range c.versions {
		if folder(v.name) {
			room--
		}
	}
	for _, v := range c.versions {
		if !folder(v.name) {
			// A folder left of a version that was live is not offered again.
			if room <= 0 || slices.Contains(gone, v.name) {
				continue
			}
			room--
		}
		live := s.current.exists && v.name == s.current.id
		var left func(error)
		if live {
			left = r.note
		}
		rel, err := s.releaseNoting(v.name, false, left)
		if err != nil {
			if live {
				return err
			}
			r.note(err)
			rel = &Release{ID: v.name, CreatedAt: v.made.UTC(), Incomplete: true}
		}
		rel.Previous = v.name == pending
		r.resp.Releases = append(r.resp.Releases, *rel)
	}
	slices.SortStableFunc(r.resp.Releases, func(a, b Release) int {
		if n := b.CreatedAt.Compare(a.CreatedAt); n != 0 {
			return n
		}
		return strings.Compare(b.ID, a.ID)
	})
	return nil
}

// discard removes the folder of a version. One not settled yet stays, as it
// has files that nothing else holds. The assets kept have no part in it, so
// it does not tell when they cannot be used.
func (r *revisionRun) discard() error {
	id := r.req.ReleaseID
	if err := CheckSite(r.req.Domain, id); err != nil {
		return err
	}
	s, err := openSiteOf(r.home, r.req.Domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	switch {
	case s.current.exists && id == s.current.id:
		return releaseLive(id)
	case s.releases == nil, s.previous.present && !s.previous.managed && id == s.previous.id:
		return nil
	}
	exists, err := s.version(id)
	if err != nil {
		return err
	}
	if exists {
		err = s.removeVersion(id)
	} else {
		err = s.removeSettings(id)
	}
	if err != nil {
		return err
	}
	return removeOurFile(s.releases, id+manifestSuffix)
}

// removeOurFile removes file name of dir. Anything else of that name is the
// customer's.
func removeOurFile(dir *os.Root, name string) error {
	info, err := lstatFile(dir, name)
	if err != nil || info == nil {
		return err
	}
	return removeFile(dir, name)
}

// delete removes a version whatever it is, a folder, a revision or both. It
// settles first and then again, which ends what depended on the version. The
// version replaced last may hold files that older revisions need, so it goes
// only once it is settled.
func (r *revisionRun) delete() error {
	domain, id := r.req.Domain, r.req.ReleaseID
	if err := CheckSite(domain, id); err != nil {
		return err
	}
	s, err := openSiteOf(r.home, domain, true)
	if err != nil {
		return err
	}
	live, pending := s.current.exists && id == s.current.id, id == s.pending()
	s.close()
	if live {
		return releaseLive(id)
	}
	before := r.settle(r.keepOneMore())
	if before != nil {
		if pending {
			return before
		}
		r.note(before)
	}
	if err := r.deleteVersion(domain, id, pending); err != nil {
		return err
	}
	if after := r.settle(r.keep); after != nil && (before == nil || after.Error() != before.Error()) {
		r.note(after)
	}
	return nil
}

// deleteVersion removes the folder of version id and its revision. One that
// had to be settled is refused if it is not: without a live version settling
// does nothing.
func (r *revisionRun) deleteVersion(domain, id string, settled bool) error {
	s, err := openSiteOf(r.home, domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	if settled && id == s.pending() {
		return fmt.Errorf("version %s of %s is not settled, as no version is live", id, s.path)
	}
	if err := s.deleteRelease(id); err != nil {
		return err
	}
	name := id + manifestSuffix
	if s.releases != nil {
		if err := removeOurFile(s.releases, name); err != nil {
			return err
		}
	}
	if err := s.openRevisions(); err != nil || s.revisions == nil {
		return err
	}
	info, err := s.revisions.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("inspect revision %s: %w", id, err)
	case info.IsDir():
		return notAFile(s.path + "/" + revisionsFolder + "/" + name)
	}
	if err := removeFile(s.revisions, name); err != nil {
		return err
	}
	// A manifest that came back after a crash would miss its objects.
	if err := syncDirectory(s.revisions, "."); err != nil {
		return fmt.Errorf("sync revisions of %s: %w", s.path, err)
	}
	// The revision is gone; objects left behind go with the next settling.
	if _, _, err := s.collectObjects(); err != nil {
		r.note(err)
	}
	return nil
}

// remove removes the site with its revisions. The versions go first, as that
// is where a removal is refused with nothing removed.
func (r *revisionRun) remove() error {
	s, err := openSiteOf(r.home, r.req.Domain, true)
	if err != nil {
		return err
	}
	err = s.badAssets
	if err == nil {
		err = s.remove()
	}
	s.close()
	if err != nil {
		return err
	}
	// Opened again, as nothing is live now.
	if s, err = openSiteOf(r.home, r.req.Domain, true); err != nil {
		return err
	}
	defer s.close()
	if s.dir == nil {
		return nil
	}
	if s.releases != nil {
		if _, err := s.clearReleases(true); err != nil {
			return err
		}
		if err := removeIfEmpty(s.dir, "releases"); err != nil {
			return fmt.Errorf("remove %s/releases: %w", s.path, err)
		}
	}
	if err := s.removeRevisions(); err != nil {
		return err
	}
	if err := s.removeKeptAssets(); err != nil {
		return err
	}
	for _, name := range []string{historyName, tmpPrefix + historyName} {
		if err := removeOurFile(s.dir, name); err != nil {
			return err
		}
	}
	if err := removeIfEmpty(s.top, r.req.Domain); err != nil {
		return fmt.Errorf("remove %s: %w", s.path, err)
	}
	return nil
}

// ourFolder is openFolder that takes anything but a folder for the customer's
// and answers nil.
func ourFolder(parent *os.Root, name, shown string) (*os.Root, error) {
	dir, err := openFolder(parent, name, shown)
	var conflict *Error
	if errors.As(err, &conflict) {
		return nil, nil
	}
	return dir, err
}

// openOurRevisions is openRevisions with ourFolder.
func (s *site) openOurRevisions() error {
	shown := s.path + "/" + revisionsFolder
	var err error
	if s.revisions, err = ourFolder(s.dir, revisionsFolder, shown); err != nil {
		return err
	}
	s.objects, err = ourFolder(s.revisions, objectsFolder, shown+"/"+objectsFolder)
	return err
}

// removeRevisions removes all revisions with their objects, and the folders if
// that left them empty. The manifests go first: one without its objects would
// promise what is not there.
func (s *site) removeRevisions() error {
	if err := s.openOurRevisions(); err != nil || s.revisions == nil {
		return err
	}
	_, err := removeNames(s.revisions, func(e fs.DirEntry) bool {
		id, ok := strings.CutSuffix(strings.TrimPrefix(e.Name(), tmpPrefix), manifestSuffix)
		return ok && ValidReleaseID(id) && e.Type().IsRegular()
	})
	if err != nil {
		return err
	}
	if s.objects != nil {
		sizes, err := s.objectSizes()
		if err != nil {
			return err
		}
		for key := range sizes {
			if err := removeFile(s.objects, key); err != nil {
				return err
			}
		}
		if _, err := removeCopies(s.objects); err != nil {
			return err
		}
		if err := removeIfEmpty(s.revisions, objectsFolder); err != nil {
			return fmt.Errorf("remove %s/%s/%s: %w", s.path, revisionsFolder, objectsFolder, err)
		}
	}
	if err := removeIfEmpty(s.dir, revisionsFolder); err != nil {
		return fmt.Errorf("remove %s/%s: %w", s.path, revisionsFolder, err)
	}
	return nil
}

func (s *site) removeKeptAssets() error {
	assets, err := ourFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil || assets == nil {
		return err
	}
	defer assets.Close() //nolint:errcheck // the removal through it is checked
	if _, err := removeCopies(assets); err != nil {
		return err
	}
	_, err = s.removeAssets()
	return err
}

// usage reads no manifest, so it is quick for an account with many sites. The
// customer can close any folder: what cannot be read is noted and not counted.
func (r *revisionRun) usage() error {
	if r.req.Domain != "" {
		return errors.New("site operation usage is for the whole account")
	}
	r.resp.Usage = &Usage{}
	err := eachSite(r.home, func(s *site, err error) error {
		if err == nil && s.dir != nil {
			err = s.addUsage(r.resp.Usage)
		}
		if err != nil {
			r.note(fmt.Errorf("usage of %s: %w", s.path, err))
		}
		return nil
	})
	var conflict *Error
	if errors.As(err, &conflict) || errors.Is(err, fs.ErrPermission) {
		r.note(fmt.Errorf("usage of sites: %w", err))
		return nil
	}
	return err
}

// eachSite calls visit with every folder of sites/ that can be a site, whether
// or not the account has the domain. Only the folder itself is opened; err is
// why it could not be.
func eachSite(home *os.Root, visit func(s *site, err error) error) error {
	top, err := openFolder(home, "sites", "sites")
	if err != nil || top == nil {
		return err
	}
	defer top.Close() //nolint:errcheck // removals through it are checked
	return visitFolder(top, ".", MaxEntries, func(e fs.DirEntry) error {
		if !e.IsDir() || !ValidDomain(e.Name()) {
			return nil
		}
		s := &site{path: "sites/" + e.Name(), keeps: true}
		defer s.close()
		var err error
		s.dir, err = openFolder(top, e.Name(), s.path)
		return visit(s, err)
	})
}

// addUsage adds what the site holds to u, and goes on past what it cannot
// read. No file is shared between sites, so each remembers only its own.
func (s *site) addUsage(u *Usage) error {
	seen := map[node]bool{}
	add := func(info fs.FileInfo) error {
		n, err := nodeOf(info)
		if err != nil || seen[n] {
			return err
		}
		seen[n] = true
		size := uint64(info.Size()) // #nosec G115 -- a file size is never negative
		u.Bytes += min(size, MaxUsageBytes-u.Bytes)
		return nil
	}
	var errs []error
	failed := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	failed(s.openOurRevisions())
	// files adds the files of dir that ours picks.
	files := func(dir *os.Root, limit int, ours func(name string) bool) (count int) {
		if dir == nil {
			return 0
		}
		failed(visitFolder(dir, ".", limit, func(e fs.DirEntry) error {
			if !e.Type().IsRegular() || !ours(e.Name()) {
				return nil
			}
			info, err := e.Info()
			if errors.Is(err, fs.ErrNotExist) {
				return nil // removed meanwhile
			}
			if err != nil {
				return fmt.Errorf("inspect %s: %w", e.Name(), err)
			}
			count++
			return add(info)
		}))
		return count
	}
	revisions := files(s.revisions, maxScanned, func(name string) bool {
		id, ok := strings.CutSuffix(name, manifestSuffix)
		return ok && ValidReleaseID(id)
	})
	u.Revisions += min(revisions, MaxUsageRevisions-u.Revisions)
	files(s.objects, maxObjects, validKey)
	assets, err := ourFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	failed(err)
	if assets == nil {
		return errors.Join(errs...)
	}
	defer assets.Close() //nolint:errcheck // read-only
	failed(visitFolder(assets, ".", maxScanned, func(e fs.DirEntry) error {
		if !e.IsDir() || !ValidReleaseID(e.Name()) {
			return nil
		}
		kept, err := filesIn(assets, e.Name(), s.path+"/"+assetsFolder+"/"+e.Name())
		failed(err)
		for _, info := range kept {
			if err := add(info); err != nil {
				return err
			}
		}
		return nil
	}))
	return errors.Join(errs...)
}
