package sitefs

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// maxFreed bounds the steps of one run, so that the names of what it removed
// fit in an answer.
const maxFreed = 10_000

// room makes room in the account's quota out of history, one step at a time
// and only as long as the caller needs more: the assets this site keeps for
// open pages, its revisions from the oldest, then the assets and at last the
// revisions of the account's other sites, the ones replaced first going first.
//
// It touches nothing in releases/ of any site: a version not settled yet may
// hold files that are nowhere else. A site it cannot make sense of is left as
// it is, and so is one without a live version, as with settle. So is one that
// is not off the release volume yet: its revision and assets are what tells
// there that the version before is still needed. It is for a
// full quota only, as the disk of the node is not the customer's to make room
// on.
//
// The caller holds the lock of the account. A nil room makes none.
type room struct {
	home   *os.Root
	domain string // the site of the run
	// protect are versions of that site whose revision and assets stay.
	protect []string
	// quotaFree is how many bytes the account could still write before the
	// first step, nil when that is not known.
	quotaFree *uint64
	// noVolume is Request.NoVolume.
	noVolume bool
	// noRoot is Request.NoReleaseRoot.
	noRoot bool
	note   func(error) // takes what a step goes on without

	planned plannedSites
	steps   []roomStep // still to be taken
	taken   int
	gain    uint64   // what the steps planned so far give back
	freed   uint64   // what the ones taken gave back
	removed []string // revisions removed, as Response.Removed names them
}

type plannedSites int

const (
	plannedNone plannedSites = iota
	plannedOwn
	plannedAll
)

// roomStep removes one revision or, without an id, the assets of a site.
type roomStep struct {
	domain, id string
	replaced   time.Time
}

func newRoom(home *os.Root, domain string, protect ...string) *room {
	return &room{home: home, domain: domain, protect: protect, note: func(error) {}}
}

// reclaimable is how many bytes all steps left would give back.
func (r *room) reclaimable() (uint64, error) {
	if err := r.plan(plannedAll); err != nil {
		return 0, err
	}
	return r.gain - min(r.freed, r.gain), nil
}

// cover frees short bytes. When all steps together would not give that much it
// refuses and removes nothing. Without a list of the sites it removes nothing
// either and leaves the refusal to the kernel.
func (r *room) cover(short uint64) error {
	gain, err := r.reclaimable()
	if err != nil {
		r.note(err)
		return nil
	}
	if gain < short {
		return quotaShort(short - gain)
	}
	for r.freed < short {
		if _, more, err := r.free(); err != nil || !more {
			return err
		}
	}
	return nil
}

// free takes one step. It returns the revision removed, "" for assets, and
// reports false when nothing is left to remove. A step that fails is noted and
// the next one taken: history must not stop a publish. One that gave back
// less than it should shows in freed.
func (r *room) free() (removed string, more bool, err error) {
	for r.taken < maxFreed {
		if len(r.steps) == 0 {
			if r.planned == plannedAll {
				break
			}
			// The other sites are not even read while this one has history.
			if err := r.plan(r.planned + 1); err != nil {
				return "", false, err
			}
			continue
		}
		step := r.steps[0]
		r.steps = r.steps[1:]
		done, freed, err := r.take(step)
		r.freed += freed
		if err != nil {
			r.note(fmt.Errorf("free space of sites/%s: %w", step.domain, err))
		}
		if !done {
			continue
		}
		r.taken++
		if step.id == "" {
			return "", true, nil
		}
		removed = step.id
		if step.domain != r.domain {
			removed = step.domain + "/" + step.id
		}
		r.removed = append(r.removed, removed)
		return removed, true, nil
	}
	return "", false, nil
}

// retry runs do, and again after each step of freeing while the quota is full.
// do must leave nothing half made.
func (r *room) retry(do func() error) error {
	for {
		err := do()
		if r == nil || !outOfQuota(err) {
			return err
		}
		_, more, failed := r.free()
		if failed != nil {
			r.note(failed)
		}
		if !more {
			return err
		}
	}
}

// outOfQuota is quotaFull that also knows the refusal made of it.
func outOfQuota(err error) bool {
	var mistake *Error
	return quotaFull(err) || errors.As(err, &mistake) && mistake.Code == CodeQuotaExceeded
}

// plan lists the steps of the sites up to what.
func (r *room) plan(what plannedSites) error {
	if r.planned < plannedOwn && what >= plannedOwn {
		assets, revisions := r.look(r.domain)
		r.steps = slices.Concat(assets, revisions)
		r.planned = plannedOwn
	}
	if r.planned == plannedAll || what < plannedAll {
		return nil
	}
	top, err := openFolder(r.home, "sites", "sites")
	if err != nil {
		return err
	}
	var assets, revisions []roomStep
	if top != nil {
		defer top.Close() //nolint:errcheck // read-only
		err = visitFolder(top, ".", MaxEntries, func(e fs.DirEntry) error {
			if e.Name() == r.domain || !e.IsDir() || !ValidDomain(e.Name()) {
				return nil
			}
			a, v := r.look(e.Name())
			assets, revisions = append(assets, a...), append(revisions, v...)
			return nil
		})
		if err != nil {
			return fmt.Errorf("list the sites of the account: %w", err)
		}
	}
	for _, steps := range [][]roomStep{assets, revisions} {
		slices.SortFunc(steps, func(a, b roomStep) int {
			return cmp.Or(a.replaced.Compare(b.replaced), cmp.Compare(a.domain, b.domain), cmp.Compare(a.id, b.id))
		})
		r.steps = append(r.steps, steps...)
	}
	r.planned = plannedAll
	return nil
}

// look lists the steps of one site, its revisions from the oldest, and adds
// to gain what they give back together: a revision's object can also have a
// name among the assets.
func (r *room) look(domain string) (assets, revisions []roomStep) {
	skip := func(err error) { r.note(fmt.Errorf("look for space to free in sites/%s: %w", domain, err)) }
	s, err := openSiteOf(r.home, domain, true)
	if err != nil {
		skip(err)
		return nil, nil
	}
	defer s.close()
	if !s.current.exists {
		return nil, nil
	}
	if on, err := r.onVolume(s); err != nil || on {
		if err != nil {
			skip(err)
		}
		return nil, nil
	}
	gone, at, err := s.assetsToFree(r.keptAssets(domain))
	if err != nil {
		skip(err)
	}
	if gone != nil {
		assets = []roomStep{{domain: domain, replaced: at}}
	} else {
		gone = lastNames{}
	}
	list, err := s.revisionsToFree(r.keptRevisions(s, domain), gone)
	if err != nil {
		skip(err)
	}
	for _, v := range list {
		revisions = append(revisions, roomStep{domain: domain, id: v.ID, replaced: v.Replaced})
	}
	r.gain += gone.bytes()
	return assets, revisions
}

func (r *room) keptAssets(domain string) []string {
	if domain != r.domain {
		return nil
	}
	return r.protect
}

// keptRevisions are the revisions of a site that stay. One of a version still
// in releases/ as live or as the one to settle is about to be removed or
// written again, and says nothing about history.
func (r *room) keptRevisions(s *site, domain string) []string {
	kept := append([]string{s.current.id}, r.keptAssets(domain)...)
	if s.previous.managed {
		return kept // it is not in releases/
	}
	return append(kept, s.previous.id)
}

// take carries out one step. It reports false when there was nothing to
// remove any more. An error can come with what is gone all the same.
func (r *room) take(step roomStep) (done bool, freed uint64, err error) {
	s, err := openSiteOf(r.home, step.domain, true)
	if err != nil {
		return false, 0, err
	}
	defer s.close()
	if !s.current.exists {
		return false, 0, nil
	}
	if on, err := r.onVolume(s); err != nil || on {
		return false, 0, err
	}
	if step.id == "" {
		return s.freeAssets(r.keptAssets(step.domain))
	}
	return s.freeRevision(step.id)
}

// onVolume reports whether the site has the link to its versions on the release
// volume. It is there from the first publish until an adoption is finished, and
// it can be left over where no adoption can run any more. Then it counts only
// with a version that is there.
func (r *room) onVolume(s *site) (bool, error) {
	if r.noVolume && !s.current.managed && (r.noRoot || !s.previous.managed) {
		return false, nil
	}
	info, err := s.dir.Lstat(managedLink)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect %s/%s: %w", s.path, managedLink, err)
	}
	return info.Mode()&fs.ModeSymlink != 0, nil
}

// lastNames follows files as their names go. Only the last name of a file
// gives its blocks back.
type lastNames map[node]*namedFile

type namedFile struct{ names, blocks uint64 }

func fileNames(info fs.FileInfo) (*namedFile, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("the system does not tell the blocks of a file")
	}
	// Blocks are of 512 bytes whatever the file system. The size would lie
	// for a file with holes.
	return &namedFile{names: uint64(st.Nlink), blocks: uint64(st.Blocks) * 512}, nil // #nosec G115 -- a count of blocks is never negative
}

// drop takes one name from the file info describes.
func (l lastNames) drop(info fs.FileInfo) error {
	n, err := nodeOf(info)
	if err != nil {
		return err
	}
	f := l[n]
	if f == nil {
		if f, err = fileNames(info); err != nil {
			return err
		}
		l[n] = f
	}
	if f.names > 0 {
		f.names--
	}
	return nil
}

// bytes is what the files without a name left held.
func (l lastNames) bytes() uint64 {
	var sum uint64
	for _, f := range l {
		if f.names == 0 {
			sum += f.blocks
		}
	}
	return sum
}

// neededAssets adds to keep the version of which previous leads to the assets
// while it is not settled. They are for the settling to end.
func (s *site) neededAssets(keep []string) []string {
	if s.previous.ready {
		return append(slices.Clone(keep), s.previous.id)
	}
	return keep
}

// assetsToFree looks for assets kept of versions other than keep. gone follows
// their files as all those names go, and is nil when there are none or when
// they cannot be listed. at is when the newest were made. An error beside gone
// tells of a folder that counts for nothing.
func (s *site) assetsToFree(keep []string) (gone lastNames, at time.Time, err error) {
	keep = s.neededAssets(keep)
	shown := s.path + "/" + assetsFolder
	assets, err := ourFolder(s.dir, assetsFolder, shown)
	if err != nil || assets == nil {
		return nil, at, err
	}
	defer assets.Close() //nolint:errcheck // read-only
	var unread error
	err = visitFolder(assets, ".", maxScanned, func(e fs.DirEntry) error {
		// What a killed run was removing goes too: nobody settles the site of a
		// domain that left the account.
		id, tmp := strings.CutPrefix(e.Name(), tmpPrefix)
		if !e.IsDir() || !ValidReleaseID(id) || !tmp && slices.Contains(keep, id) {
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return fmt.Errorf("inspect %s/%s: %w", shown, e.Name(), err)
		}
		if gone == nil {
			gone = lastNames{}
		}
		if info.ModTime().After(at) {
			at = info.ModTime()
		}
		files, err := filesIn(assets, e.Name(), shown+"/"+e.Name())
		if err != nil {
			unread = errors.Join(unread, err)
			return nil //nolint:nilerr // reported at the end, and the other assets still count
		}
		for _, info := range files {
			if err := gone.drop(info); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, at, err
	}
	return gone, at, unread
}

// freeAssets removes the assets kept of versions other than keep. The link to
// them goes first, as when they expire. What could not be read goes too, and
// is an error beside done, as freed does not count it.
func (s *site) freeAssets(keep []string) (done bool, freed uint64, err error) {
	gone, _, unread := s.assetsToFree(keep)
	if gone == nil {
		return false, 0, unread
	}
	if s.keptAssets.present && !slices.Contains(keep, s.keptAssets.id) {
		if err := removeFile(s.dir, linkPrevious); err != nil {
			return false, 0, err
		}
		if err := syncDirectory(s.dir, "."); err != nil {
			return false, 0, fmt.Errorf("sync %s: %w", s.path, err)
		}
	}
	if err := settleStep("free assets"); err != nil {
		return false, 0, err
	}
	if _, err := s.removeAssets(s.neededAssets(keep)...); err != nil {
		return false, 0, errors.Join(err, unread)
	}
	return true, gone.bytes(), unread
}

// revisionsToFree lists the revisions other than keep, the oldest first, and
// drops in gone the names that go with them. While one is damaged nobody knows
// what it needs, so then it is an error and none may go.
func (s *site) revisionsToFree(keep []string, gone lastNames) ([]revision, error) {
	if err := s.openOurRevisions(); err != nil || s.revisions == nil {
		return nil, err
	}
	list, err := s.readRevisions()
	if err != nil {
		return nil, err
	}
	var old []revision
	needed := map[string]bool{}
	for _, v := range slices.Backward(list) {
		if v.damaged {
			return nil, fmt.Errorf("the revision %s is damaged", v.ID)
		}
		if !slices.Contains(keep, v.ID) {
			old = append(old, v)
			continue
		}
		m, err := readManifest(s.revisions, v.ID+manifestSuffix, v.ID)
		if err != nil {
			return nil, err
		}
		for _, e := range m.Entries {
			needed[e.Key] = true
		}
	}
	if len(old) == 0 {
		return nil, nil
	}
	for _, v := range old {
		info, err := s.revisions.Lstat(v.ID + manifestSuffix)
		if err != nil {
			return nil, fmt.Errorf("inspect revision %s: %w", v.ID, err)
		}
		if err := gone.drop(info); err != nil {
			return nil, err
		}
	}
	err = s.eachObject(func(key string, info fs.FileInfo) error {
		if needed[key] {
			return nil
		}
		return gone.drop(info)
	})
	return old, err
}

// freeRevision removes revision id, its manifest first: one without its
// objects would promise what is not there.
func (s *site) freeRevision(id string) (done bool, freed uint64, err error) {
	if err := s.openOurRevisions(); err != nil || s.revisions == nil {
		return false, 0, err
	}
	name := id + manifestSuffix
	info, err := lstatFile(s.revisions, name)
	if err != nil || info == nil {
		return false, 0, err
	}
	manifest, err := fileNames(info)
	if err != nil {
		return false, 0, err
	}
	if err := removeFile(s.revisions, name); err != nil {
		return false, 0, err
	}
	if manifest.names == 1 {
		freed = manifest.blocks
	}
	// A manifest that came back after a crash would miss its objects.
	if err := syncDirectory(s.revisions, "."); err != nil {
		return true, freed, fmt.Errorf("sync revisions: %w", err)
	}
	if err := settleStep("free objects"); err != nil {
		return true, freed, err
	}
	_, objects, err := s.collectObjects()
	return true, freed + objects, err
}
