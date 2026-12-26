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
	// past the ones to keep.
	OpSettle = "settle"
	// OpRestore builds a version again from its revision. It is made live
	// by OpActivate.
	OpRestore = "restore"
	// OpDiscard removes the folder of a version that did not go live after
	// all, and leaves its revision.
	OpDiscard = "discard"
	// OpUsage counts what the revisions of all sites of the home take. It has
	// no domain.
	OpUsage = "usage"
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
	case OpInventory, OpActivate, OpSetLinks:
		// Revisions change nothing here.
		req.Keep = nil
		return Run(home, req, nil, now)
	case OpExtract:
		err = r.extract(archive)
	case OpRestore:
		err = r.restore()
	case OpSettle, OpPrune:
		err = r.settle(r.keep)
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
	default:
		return nil, fmt.Errorf("unknown site operation %q", req.Op)
	}
	return r.finish(err)
}

// finish is finishOperation that keeps, beside a mistake of the customer, what
// caused it and which revisions are gone all the same.
func (r *revisionRun) finish(err error) (*Response, error) {
	var mistake *Error
	if errors.As(err, &mistake) {
		if err.Error() != mistake.Error() {
			r.note(err)
		}
		return &Response{Error: mistake, Removed: r.resp.Removed, Unfinished: r.resp.Unfinished}, nil
	}
	resp, err := finishOperation(&r.resp, err)
	if err != nil && len(r.resp.Removed) > 0 {
		// A failure has no answer to carry them.
		err = fmt.Errorf("%w (revisions removed before that: %s)", err, strings.Join(r.resp.Removed, ", "))
	}
	return resp, err
}

// note tells the log what the operation goes on without.
func (r *revisionRun) note(err error) {
	// Invalid UTF-8 would grow on its way through JSON, past the bound.
	text := strings.ToValidUTF8(err.Error(), "?")
	if r.resp.Unfinished != "" {
		text = r.resp.Unfinished + "\n" + text
	}
	r.resp.Unfinished = cut(text, MaxUnfinishedBytes)
}

func (r *revisionRun) settle(keep int) error {
	done, err := settle(r.home, r.req.Domain, keep, r.now)
	if done != nil {
		r.resp.Removed = append(r.resp.Removed, done.Removed...)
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
	failed := r.settle(r.keep)
	if failed != nil {
		r.note(failed)
	}
	s, err := openSite(r.home, domain)
	if err != nil {
		return err
	}
	defer s.close()
	if pending := s.pending(); failed != nil && pending != "" {
		// The next switch takes previous away from it, and then only the
		// history tells that it was live.
		if err := s.remember(pending); err != nil {
			r.note(err)
		}
	}
	at, err := r.standing(s, id)
	if err != nil {
		return err
	}
	if at.replaced() {
		// A repeat of a deploy whose answer was lost. Switching to it would put
		// old content over what came after.
		return refuse(CodeReleaseMissing, "The version %s was live before and a newer one replaced it; deploy again as a new version.", quote(id))
	}
	r.resp.Extracted, err = extractLinked(r.home, archive, domain, id, r.req.Limits, r.req.Spare, r.now)
	return err
}

// restore builds a version again. What is pending must be settled first: a
// later settling would write that revision anew from accepted content.
func (r *revisionRun) restore() error {
	if err := CheckSite(r.req.Domain, r.req.ReleaseID); err != nil {
		return err
	}
	// One more, so that a version that becomes a revision now does not push
	// out the one asked for. The settling after the switch trims.
	if err := r.settle(r.keep + 1); err != nil {
		return err
	}
	var err error
	r.resp.Extracted, err = restore(r.home, r.req.Domain, r.req.ReleaseID, r.req.Accept, r.now)
	return err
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
// read are noted and count as none.
func (r *revisionRun) standing(s *site, id string) (standing, error) {
	switch {
	case s.current.exists && id == s.current.id:
		return standsLive, nil
	case id == s.pending():
		return standsPending, nil
	}
	if err := s.openRevisions(); err != nil {
		r.note(err)
	}
	if s.revisions != nil {
		_, err := s.revisions.Lstat(id + manifestSuffix)
		if err == nil {
			return standsRevision, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			r.note(fmt.Errorf("inspect revision %s: %w", id, err))
		}
	}
	was, err := s.wasLive(id)
	if err != nil {
		r.note(err)
	}
	if was {
		return standsRetired, nil
	}
	exists, err := s.version(id)
	if err != nil || !exists {
		return standsUnknown, err
	}
	return standsCandidate, nil
}

func (r *revisionRun) inspect() error {
	id := r.req.ReleaseID
	if id == "" {
		live, err := Inspect(r.home, r.req.Domain, "")
		if live != nil {
			// A switch stopped halfway leaves both links on it.
			live.Previous = false
		}
		r.resp.Release = live
		return err
	}
	if err := CheckSite(r.req.Domain, id); err != nil {
		return err
	}
	s, err := openSite(r.home, r.req.Domain)
	if err != nil {
		return err
	}
	defer s.close()
	at, err := r.standing(s, id)
	if err != nil {
		return err
	}
	switch at {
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
		Stored: min(v.stored, MaxUsageBytes), Incomplete: v.Incomplete || v.damaged,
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
	s, err := openSite(r.home, r.req.Domain)
	if err != nil {
		return err
	}
	defer s.close()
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
		rel, err := s.release(v.name, false)
		if err != nil {
			if s.current.exists && v.name == s.current.id {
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
// has files that nothing else holds.
func (r *revisionRun) discard() error {
	id := r.req.ReleaseID
	if err := CheckSite(r.req.Domain, id); err != nil {
		return err
	}
	s, err := openSite(r.home, r.req.Domain)
	if err != nil {
		return err
	}
	defer s.close()
	switch {
	case s.current.exists && id == s.current.id:
		return releaseLive(id)
	case s.releases == nil, s.previous.present && id == s.previous.id:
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
// settles first, as the version replaced last may hold files that older
// revisions need, and then again, which ends what depended on the version.
func (r *revisionRun) delete() error {
	domain, id := r.req.Domain, r.req.ReleaseID
	if err := CheckSite(domain, id); err != nil {
		return err
	}
	s, err := openSite(r.home, domain)
	if err != nil {
		return err
	}
	live := s.current.exists && id == s.current.id
	s.close()
	if live {
		return releaseLive(id)
	}
	keep := r.keep
	if keep > 0 {
		// The version deleted makes the place that one becoming a revision
		// takes.
		keep++
	}
	// The version may be the very reason why settling fails.
	before := r.settle(keep)
	if err := DeleteRelease(r.home, domain, id); err != nil {
		return errors.Join(err, before)
	}
	if err := r.deleteRevision(domain, id); err != nil {
		return errors.Join(err, before)
	}
	if after := r.settle(r.keep); after != nil {
		r.note(errors.Join(before, after))
	}
	return nil
}

func (r *revisionRun) deleteRevision(domain, id string) error {
	s, err := openSite(r.home, domain)
	if err != nil {
		return err
	}
	defer s.close()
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
	if err := Remove(r.home, r.req.Domain); err != nil {
		return err
	}
	s, err := openSite(r.home, r.req.Domain)
	if err != nil {
		return err
	}
	defer s.close()
	if s.dir == nil {
		return nil
	}
	if s.releases != nil {
		if err := s.clearReleases(true); err != nil {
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
	err := removeNames(s.revisions, func(e fs.DirEntry) bool {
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
		if err := removeOurFile(s.objects, copyName); err != nil {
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
	if err := removeOurFile(assets, copyName); err != nil {
		return err
	}
	return s.removeAssets("")
}

// usage reads no manifest, so it is quick for an account with many sites.
func (r *revisionRun) usage() error {
	if r.req.Domain != "" {
		return errors.New("site operation usage is for the whole account")
	}
	r.resp.Usage = &Usage{}
	top, err := openFolder(r.home, "sites", "sites")
	if err != nil || top == nil {
		return err
	}
	defer top.Close() //nolint:errcheck // read-only
	return visitFolder(top, ".", MaxEntries, func(e fs.DirEntry) error {
		if !e.IsDir() || !ValidDomain(e.Name()) {
			return nil
		}
		s := &site{path: "sites/" + e.Name()}
		defer s.close()
		var err error
		if s.dir, err = openFolder(top, e.Name(), s.path); err != nil || s.dir == nil {
			return err
		}
		if err := s.addUsage(r.resp.Usage); err != nil {
			return fmt.Errorf("usage of %s: %w", s.path, err)
		}
		return nil
	})
}

// addUsage adds what the site holds to u. No file is shared between sites, so
// each remembers only its own.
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
	if err := s.openOurRevisions(); err != nil {
		return err
	}
	// files adds the files of dir that ours picks.
	files := func(dir *os.Root, limit int, ours func(name string) bool) (count int, err error) {
		if dir == nil {
			return 0, nil
		}
		err = visitFolder(dir, ".", limit, func(e fs.DirEntry) error {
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
		})
		return count, err
	}
	revisions, err := files(s.revisions, maxScanned, func(name string) bool {
		id, ok := strings.CutSuffix(name, manifestSuffix)
		return ok && ValidReleaseID(id)
	})
	if err != nil {
		return err
	}
	u.Revisions += min(revisions, MaxUsageRevisions-u.Revisions)
	if _, err := files(s.objects, maxObjects, validKey); err != nil {
		return err
	}
	assets, err := ourFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil || assets == nil {
		return err
	}
	defer assets.Close() //nolint:errcheck // read-only
	return visitFolder(assets, ".", maxScanned, func(e fs.DirEntry) error {
		if !e.IsDir() || !ValidReleaseID(e.Name()) {
			return nil
		}
		kept, err := filesIn(assets, e.Name(), s.path+"/"+assetsFolder+"/"+e.Name())
		if err != nil {
			return err
		}
		for _, info := range kept {
			if err := add(info); err != nil {
				return err
			}
		}
		return nil
	})
}
