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
	// assetsAge is how long the assets of the version before stay for open
	// pages when no revisions are kept.
	assetsAge = time.Hour
	// candidateAge is how long a version that never went live waits for a
	// repeat of its deploy.
	candidateAge = 2 * time.Hour
	// copyName is where a copy waits before it gets its name. copyNames has
	// the others.
	copyName = tmpPrefix + "copy"
)

// Settled is what a settling did, also one that failed on the way.
type Settled struct {
	Removed    []string // revisions removed
	Unfinished string   // as Response.Unfinished
	notes      []error  // what Unfinished says beside why it failed
	// cleared says that it wrote or removed more than small files, so what
	// the account may still write is another number now.
	cleared bool
	// unreachable is Response.Unreachable.
	unreachable string
}

// settleStep runs as each step begins and between the parts of one, of a
// settling, a restore, a removal and an adoption. Tests replace it to stop a
// run there.
var settleStep = func(string) error { return nil }

// settling is one run of settleAs, and says how to go about it.
type settling struct {
	s    *site
	keep int
	now  time.Time
	// old is the version replaced and not settled yet, "" without one, and
	// folder its files, nil when they were set aside or deleted.
	old    string
	folder *os.Root
	// manifest is the revision made of old, nil when none is.
	manifest *Manifest
	live     *liveVersion
	removed  []string
	cleared  bool
	notes    []error
	// unlisted is why the live version has no list of files on disk, and late
	// that old is not in the history yet.
	unlisted error
	late     bool
	moved    bool // old was set aside by this run
	// history makes room on a full quota. Without a version to settle it is
	// nil: nothing may go for small files of ours alone.
	history *room
	// protect are versions that stay whatever their age, and as revisions
	// unless none are kept: one a customer asked for must not go before the
	// switch to it.
	protect []string
	// noVolume is Request.NoVolume.
	noVolume bool
	// noRoot is Request.NoReleaseRoot.
	noRoot bool
	// unreachable is Response.Unreachable.
	unreachable string
	// sparing gives up nothing on a full quota: no history goes and the
	// version replaced stays until all of it is kept.
	sparing bool
	// adopting is the version on the release volume that is being adopted, ""
	// without one. What says so in revisions/ stays through the settling.
	adopting string
	// fetch copies a file of a version replaced that is not in the home. It
	// takes the place of linkFile, nil when the version is there.
	fetch func(e ManifestEntry, dir, to string, info fs.FileInfo) error
	// waiting are the files linkFile made that have no name yet, at most
	// maxWaiting.
	waiting []waitingFile
}

// settleSteps is the order that lets a run be stopped anywhere and repeated.
// Until aside the version replaced stays whole: it may be made live again, and a
// repeat can make anew what the steps before made of it. From aside on nothing
// needs it any more: ready has led previous from it to the assets of open pages.
//
// Every step can run twice, as it does after a step of freeing on a full quota.
// without is how to go on when that did not help: a version replaced must not
// go on sharing its files with the live one because of history.
var settleSteps = []struct {
	name    string
	run     func(*settling) error
	without func(r *settling, cause error) error
	// cheap is a step whose without costs nothing, so no history goes for it.
	cheap bool
}{
	{"begin", (*settling).begin, nil, false},
	{"forget", (*settling).forget, nil, false},
	{"history", (*settling).remember, (*settling).rememberLate, true},
	{"manifest", (*settling).writeRevision, (*settling).drop, false},
	{"promote", (*settling).promote, nil, false},
	{"move", (*settling).move, (*settling).drop, false},
	{"assets", (*settling).keepAssets, nil, false},
	{"sync", (*settling).sync, nil, false},
	{"ready", (*settling).ready, (*settling).unready, false},
	{"aside", (*settling).aside, nil, false},
	{"link", (*settling).link, (*settling).unlink, false},
	{"old", (*settling).removeOld, nil, false},
	{"mark", (*settling).mark, (*settling).unmarked, false},
	{"trim", (*settling).trim, nil, false},
	{"expire", (*settling).expire, nil, false},
}

// settleAs follows a switch of versions. It turns the version replaced into a
// revision, or with keep 0 only into the assets open pages may still ask for,
// and ends the sharing of files with the live version. Then it removes the
// revisions past keep and what is too old. It may be stopped at any point and
// run again; without anything to do it changes nothing. A site without a live
// version is left as it is, as its other versions are all it has.
//
// On a full quota older history makes room, but for the revisions protect
// names. A version it names stays too when it never was live and is old, and
// past the ones to keep. If that is not enough the version replaced goes
// without a revision, and Settled.Unfinished says so.
//
// The caller holds the lock of the account: every temporary name of the site
// is taken for a leftover.
func settleAs(home *os.Root, domain string, r *settling, protect ...string) (*Settled, error) {
	if r.keep < 0 {
		return nil, fmt.Errorf("cannot keep %d revisions", r.keep)
	}
	s, err := openSiteOf(home, domain, true)
	if err != nil {
		return nil, err
	}
	defer s.close()
	r.s, r.protect = s, protect
	if s.badAssets != nil {
		r.expireBlocked(s.badAssets)
		return r.result(s.badAssets), s.badAssets
	}
	if r.noRoot && s.previous.managed {
		// It counts as none. The link stays: the volume may only be missing
		// from the configuration, and then nothing else tells that the version
		// was live.
		r.unreachable, s.previous = s.previous.id, link{}
	}
	if !s.current.exists {
		// Nothing leads to these, and they count in the quota.
		if err := r.clearing(s.clearOldAssets()); err != nil {
			r.note(err)
		}
		return r.result(nil), nil
	}
	defer r.close()
	if s.previous.present && !s.previous.managed && s.previous.id != s.current.id {
		r.old, r.cleared = s.previous.id, true
		r.history = newRoom(home, domain, append(protect, r.old)...)
		r.history.note, r.history.noVolume, r.history.noRoot = r.note, r.noVolume, r.noRoot
		if r.folder, err = openFolder(s.releases, r.old, s.path+"/releases/"+r.old); err != nil {
			return nil, err
		}
	}
	for _, step := range settleSteps {
		history := r.history
		if step.cheap || r.sparing {
			history = nil
		}
		err := history.retry(func() error {
			if err := settleStep(step.name); err != nil {
				return err
			}
			return step.run(r)
		})
		if step.without != nil && outOfQuota(err) {
			err = step.without(r, err)
		}
		if err != nil {
			err = fmt.Errorf("settle %s, step %s: %w", s.path, step.name, err)
			r.expireBlocked(err)
			return r.result(err), err
		}
	}
	return r.result(nil), nil
}

func (r *settling) result(err error) *Settled {
	if r.unlisted != nil {
		r.note(r.unlisted)
	}
	var removed []string
	if r.history != nil {
		removed = r.history.removed
	}
	return &Settled{
		Removed:    append(removed, r.removed...),
		Unfinished: unfinished(errors.Join(append(r.notes, err)...)),
		notes:      r.notes, cleared: r.cleared, unreachable: r.unreachable,
	}
}

func unfinished(err error) string {
	if err == nil {
		return ""
	}
	return cut(err.Error(), MaxUnfinishedBytes)
}

// note keeps what the settling goes on without.
func (r *settling) note(err error) { r.notes = append(r.notes, err) }

func (r *settling) close() {
	if r.folder != nil {
		_ = r.folder.Close() // read-only
	}
	if r.live != nil {
		_ = r.live.folder.Close() // read-only
	}
}

// begin removes what a stopped run left under temporary names. The switch
// itself must be on disk before anything is taken from the version replaced.
func (r *settling) begin() error {
	err := r.clearing(r.s.clearLeftovers(r.adopting))
	if err != nil {
		return err
	}
	return syncDirectory(r.s.dir, ".")
}

// clearOldAssets is clearAssets for a site that is not settled.
func (s *site) clearOldAssets() (int, error) {
	assets, err := ourFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil || assets == nil {
		return 0, err
	}
	defer assets.Close() //nolint:errcheck // the removal through it is checked
	return clearAssets(assets)
}

// clearing notes whether a removal gave something back.
func (r *settling) clearing(removed int, err error) error {
	r.cleared = r.cleared || removed > 0
	return err
}

// clearLeftovers removes the temporary names a killed run left anywhere in the
// site, which are dead under the lock of the account. One it cannot remove
// does not keep the others. It returns how many went. The manifest of version
// but, if one is named, is in use.
func (s *site) clearLeftovers(but ...string) (int, error) {
	var removed int
	var errs []error
	count := func(n int, err error) {
		removed += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	if s.dir == nil {
		return 0, nil
	}
	count(s.clearTempLinks())
	count(removeLeftover(s.dir, tmpPrefix+historyName))
	count(s.clearReleases(false))
	count(0, s.openRevisions())
	if s.revisions != nil {
		count(removeNames(s.revisions, func(e fs.DirEntry) bool {
			id, ok := strings.CutPrefix(e.Name(), tmpPrefix)
			id, manifest := strings.CutSuffix(id, manifestSuffix)
			return ok && manifest && ValidReleaseID(id) && !slices.Contains(but, id)
		}))
	}
	if s.objects != nil {
		count(removeCopies(s.objects))
	}
	assets, err := openFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	count(0, err)
	if assets != nil {
		defer assets.Close() //nolint:errcheck // the removal through it is checked
		count(removeCopies(assets))
		count(clearAssets(assets))
	}
	return removed, errors.Join(errs...)
}

// removeCopies removes the copies in dir that wait for a name, and returns how
// many went. One it cannot remove does not keep the others, and anything but a
// file of such a name is the customer's.
func removeCopies(dir *os.Root) (int, error) {
	removed := 0
	var errs []error
	for _, name := range copyNames {
		info, err := lstatFile(dir, name)
		if err == nil && info != nil {
			var n int
			n, err = removeLeftover(dir, name)
			removed += n
		}
		errs = append(errs, err)
	}
	return removed, errors.Join(errs...)
}

// removeLeftover is removeFile that counts.
func removeLeftover(dir *os.Root, name string) (int, error) {
	err := dir.Remove(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("remove %s: %w", name, err)
	}
	return 1, nil
}

// clearReleases removes the temporary names of the folder of versions and,
// with orphans, the files beside a version that is gone. It returns how many
// went. Without a live version nothing settles the version set aside last, and
// it may be all the site has, so it stays.
func (s *site) clearReleases(orphans bool) (int, error) {
	if s.releases == nil {
		return 0, nil
	}
	return removeNames(s.releases, func(e fs.DirEntry) bool {
		id, tmp := strings.CutPrefix(e.Name(), tmpPrefix)
		id, settings := strings.CutSuffix(id, ".toml")
		id, manifest := strings.CutSuffix(id, manifestSuffix)
		switch {
		case !ValidReleaseID(id) || settings && manifest:
			return false
		case tmp:
			return s.current.exists || id != s.previous.id
		case !orphans || !settings && !manifest || e.IsDir() || id == s.current.id:
			return false
		}
		_, err := s.releases.Lstat(id)
		return errors.Is(err, fs.ErrNotExist)
	})
}

// removeNames removes the entries of dir that doomed picks, and returns how
// many went.
func removeNames(dir *os.Root, doomed func(fs.DirEntry) bool) (int, error) {
	names, err := pickNames(dir, doomed)
	if err != nil {
		return 0, err
	}
	for i, name := range names {
		if err := removeTree(dir, name); err != nil {
			return i, fmt.Errorf("remove %s: %w", name, err)
		}
	}
	return len(names), nil
}

// pickNames lists the entries of dir that picked takes.
func pickNames(dir *os.Root, picked func(fs.DirEntry) bool) ([]string, error) {
	var names []string
	err := visitFolder(dir, ".", maxScanned, func(e fs.DirEntry) error {
		if picked(e) {
			names = append(names, e.Name())
		}
		return nil
	})
	return names, err
}

// removeAll removes a folder of ours. Tests replace it to stop halfway.
var removeAll = (*os.Root).RemoveAll

// removeTree is RemoveAll for a folder of ours. The customer can take the
// right to list or to change folders in it, which must not keep it for ever.
func removeTree(dir *os.Root, name string) error {
	err := removeAll(dir, name)
	if !errors.Is(err, fs.ErrPermission) {
		return err
	}
	if opened := openFolders(dir, name); opened != nil {
		return errors.Join(err, opened)
	}
	return removeAll(dir, name)
}

// openFolders gives the owner back the right to use folder name of dir and
// those in it, without which they cannot be removed.
func openFolders(dir *os.Root, name string) error {
	info, err := dir.Lstat(name)
	if err != nil || !info.IsDir() {
		// Only a folder can be opened; the removal says what is wrong.
		return nil //nolint:nilerr // see above
	}
	folders := []string{name}
	left := MaxEntries
	for i := 0; i < len(folders); i++ {
		if err := dir.Chmod(folders[i], 0o755); err != nil {
			return fmt.Errorf("open folder %s: %w", folders[i], err)
		}
		err := visitFolder(dir, folders[i], left, func(e fs.DirEntry) error {
			left--
			if e.IsDir() {
				folders = append(folders, folders[i]+"/"+e.Name())
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func removeFile(dir *os.Root, name string) error {
	if err := dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", name, err)
	}
	return nil
}

// forget removes the manifest of an earlier life of the live version. It goes
// before anything can fail: the next publish would take it for the list of
// the version it replaces, and miss what the customer changed since. Nothing
// is lost with it: the live version is whole, also one that a stopped
// settling had begun to turn into a revision, and objects go only in trim.
func (r *settling) forget() error {
	if r.s.revisions == nil {
		return nil
	}
	if err := r.clearing(removeLeftover(r.s.revisions, r.s.current.id+manifestSuffix)); err != nil {
		return err
	}
	return syncDirectory(r.s.revisions, ".")
}

func (r *settling) remember() error {
	if r.old == "" {
		return nil
	}
	return r.s.remember(r.old)
}

// rememberLate leaves the history for when the version replaced has given its
// space back.
func (r *settling) rememberLate(error) error {
	r.late = true
	return nil
}

// lstatFile describes file name of dir, nil when there is none.
func lstatFile(dir *os.Root, name string) (fs.FileInfo, error) {
	info, err := dir.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("inspect %s: %w", name, err)
	case !info.Mode().IsRegular():
		return nil, nil
	}
	return info, nil
}

// writeRevision lists the version replaced as a revision, as it stands now:
// changes the customer made since it was published are in it. The version is
// whole until it is set aside, so its manifest is always written anew: one
// that is there may be of an earlier life of the version, or from before an
// edit.
func (r *settling) writeRevision() error {
	if r.folder == nil || r.keep == 0 {
		return nil
	}
	s := r.s
	if err := s.ensureRevisions(); err != nil {
		return err
	}
	if err := r.readLive(); err != nil {
		return err
	}
	name := r.old + manifestSuffix
	known := map[string]string{}
	for p, key := range r.live.keys {
		info, err := lstatFile(r.folder, p)
		if err != nil {
			return err
		}
		if info != nil && os.SameFile(info, r.live.files[p]) {
			known[p] = key
		}
	}
	m, err := scanManifest(r.folder, known)
	if err != nil {
		return err
	}
	if err := s.describe(m, r.old); err != nil {
		return err
	}
	if published, err := readManifest(s.releases, name, r.old); err == nil {
		m.Created = published.Created
	}
	m.Replaced = r.now.UTC()
	if err := writeManifest(s.revisions, name, m); err != nil {
		return err
	}
	r.manifest = m
	return nil
}

// drop goes on without a revision of the version replaced. Older revisions that
// needed its files are marked later.
func (r *settling) drop(cause error) error {
	if r.sparing {
		return cause
	}
	r.note(fmt.Errorf("the version %s is not kept as a revision: %w", r.old, cause))
	r.manifest = nil
	if r.s.revisions == nil {
		return nil
	}
	// A stopped run may have written it.
	if err := removeFile(r.s.revisions, r.old+manifestSuffix); err != nil {
		return err
	}
	return syncDirectory(r.s.revisions, ".")
}

// promote removes the objects that are live files by now, after going back to
// a revision. The live version has them, and must share them with nothing.
func (r *settling) promote() error {
	if r.s.objects == nil {
		return nil
	}
	if r.live == nil {
		if err := r.readLive(); err != nil {
			return err
		}
	}
	var keys []string
	err := visitFolder(r.s.objects, ".", maxObjects, func(e fs.DirEntry) error {
		if !validKey(e.Name()) || !e.Type().IsRegular() {
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return fmt.Errorf("inspect object %s: %w", e.Name(), err)
		}
		n, err := nodeOf(info)
		if err == nil && r.live.nodes[n] {
			keys = append(keys, e.Name())
		}
		return err
	})
	if err != nil {
		return err
	}
	for _, key := range keys {
		if err := settleStep("promote object"); err != nil {
			return err
		}
		if err := r.clearing(removeLeftover(r.s.objects, key)); err != nil {
			return err
		}
	}
	return nil
}

// move stores the files of the version replaced that the live one lacks. They
// leave its folder only when that is set aside.
func (r *settling) move() error {
	if r.manifest == nil {
		return nil
	}
	return r.together(r.storeAll)
}

func (r *settling) storeAll() error {
	for _, e := range r.manifest.Entries {
		if e.Key == "" {
			continue
		}
		info, err := lstatFile(r.folder, e.Path)
		if err != nil {
			return err
		}
		// Changed since the manifest was written: mark sees what is missing.
		if info == nil || info.Size() != e.Size || r.liveHas(e, info) {
			continue
		}
		if err := settleStep("move file"); err != nil {
			return err
		}
		if err := r.store(e, info); err != nil {
			return fmt.Errorf("store %s: %w", e.Path, err)
		}
	}
	return nil
}

// liveHas reports whether the live version has file e of the version
// replaced, which info describes, at the same path. When it is another file
// only its content tells: this may be the last good copy.
func (r *settling) liveHas(e ManifestEntry, info fs.FileInfo) bool {
	live := r.live.files[e.Path]
	if live == nil {
		return false
	}
	if os.SameFile(info, live) {
		return true
	}
	if r.live.keys[e.Path] != e.Key {
		return false
	}
	key, err := fileKey(r.live.folder, e.Path, live)
	return err == nil && key == e.Key
}

// store makes the object of file e of the version replaced, which info
// describes. The object is a second name of the file, which keeps its own:
// that version may be made live again until it is set aside.
func (r *settling) store(e ManifestEntry, info fs.FileInfo) error {
	s := r.s
	switch there, err := s.objects.Lstat(e.Key); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("inspect object %s: %w", e.Key, err)
	case os.SameFile(there, info):
		return nil
	case there.Mode().IsRegular():
		// The customer may have changed it, also through a kept asset. The
		// version replaced has the last good copy then. One of another
		// size is not read, as it may be huge.
		if there.Size() == info.Size() {
			key, err := keyAs(s.objects, e.Key, e.Path, there)
			if err == nil && key == e.Key {
				return nil
			}
		}
	default:
		if err := removeTree(s.objects, e.Key); err != nil {
			return fmt.Errorf("remove broken object %s: %w", e.Key, err)
		}
	}
	dir := revisionsFolder + "/" + objectsFolder
	if r.fetch != nil {
		return r.fetch(e, dir, dir+"/"+e.Key, info)
	}
	return r.linkFile("releases/"+r.old+"/"+e.Path, dir, dir+"/"+e.Key, info)
}

// linkFile makes to a second name of file from, which info describes, or a
// copy when it may not have one or is a live file. Both are paths in the
// folder of the site. The new file waits in dir until it is on disk, so to is
// replaced whole or not at all. That can be after linkFile returned: it must
// be called within together.
func (r *settling) linkFile(from, dir, to string, info fs.FileInfo) error {
	if len(r.waiting) == maxWaiting {
		if err := r.nameWaiting(); err != nil {
			return fmt.Errorf("finish the files before it: %w", err)
		}
	}
	site := r.s.dir
	tmp := dir + "/" + copyNames[1+len(r.waiting)]
	if err := removeFile(site, tmp); err != nil {
		return err
	}
	n, err := nodeOf(info)
	if err != nil {
		return err
	}
	linked := false
	if !r.live.nodes[n] {
		err := hardLink(site, from, tmp)
		linked = err == nil
		if err != nil && !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EMLINK) && !errors.Is(err, syscall.EXDEV) {
			return fmt.Errorf("link %s: %w", from, err)
		}
	}
	if !linked {
		if err := r.copyFile(from, tmp, info.Size()); err != nil {
			return err
		}
	}
	r.waiting = append(r.waiting, waitingFile{tmp: tmp, to: to})
	return nil
}

// copyFile copies file from of size bytes to to, which is not there. Both are
// paths in the folder of the site.
func (r *settling) copyFile(from, to string, size int64) error {
	src, err := referenceFile(r.s.dir, from, size)
	if err != nil {
		return err
	}
	defer src.Close() //nolint:errcheck // read-only
	// A file that lost its other names meanwhile may be linked after all.
	_, err = linkOrCopy(r.s.dir, from, to, src, size, 1, nil, r.now)
	return err
}

func syncFile(dir *os.Root, name string) error {
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	if err := errors.Join(flush(f), f.Close()); err != nil {
		return fmt.Errorf("sync %s: %w", name, err)
	}
	return nil
}

// sync puts on disk what replaces the old version before that one goes: the
// objects, and the files an extraction wrote and did not sync. Those the live
// version shares with the old one are there already: see build.sync.
func (r *settling) sync() error {
	if r.folder == nil {
		return nil
	}
	if r.live == nil {
		if err := r.readLive(); err != nil {
			return err
		}
	}
	var written []string
	for p, info := range r.live.files {
		old, err := lstatFile(r.folder, p)
		if err != nil {
			return err
		}
		if old == nil || !os.SameFile(old, info) {
			written = append(written, p)
		}
	}
	if err := syncVersion(r.live.folder, written, r.live.dirs); err != nil {
		return err
	}
	for _, dir := range []*os.Root{r.s.objects, r.s.revisions, r.s.releases, r.s.dir} {
		if dir == nil {
			continue
		}
		if err := syncDirectory(dir, "."); err != nil {
			return fmt.Errorf("sync folders of %s: %w", r.s.path, err)
		}
	}
	return nil
}

// ready leads previous to the assets of the version replaced while its folder
// is still there, so that open pages find them at any moment. The link goes on
// saying that the version is not settled. Without assets no page needs it.
func (r *settling) ready() error {
	s := r.s
	if r.folder == nil {
		return nil
	}
	exists, err := s.hasAssets(r.old)
	if err != nil || !exists {
		return err
	}
	// A try on a full quota may have left one.
	if _, err := s.clearTempLinks(); err != nil {
		return err
	}
	if err := s.pointTo(linkPrevious, readyAssets+r.old); err != nil {
		return err
	}
	s.previous.ready = true
	return syncDirectory(s.dir, ".")
}

// unready goes on without when nothing is left to free, so that the version
// replaced no longer shares its files. link needs as much room, and gives the
// assets up if it has none either.
func (r *settling) unready(cause error) error {
	if r.sparing {
		return cause
	}
	return nil
}

// aside takes the version replaced out of the versions while previous still
// says it was one. Once it no longer does, a folder of that name can only be a
// candidate.
func (r *settling) aside() error {
	if r.folder == nil {
		return nil
	}
	tmp := tmpPrefix + r.old
	if !r.moved {
		if err := r.s.removeFolder(tmp); err != nil {
			return fmt.Errorf("remove leftover %s: %w", tmp, err)
		}
		if err := rename(r.s.releases, r.old, tmp); err != nil {
			return fmt.Errorf("set version %s aside: %w", r.old, err)
		}
		r.moved = true // the sync can fail on a full quota and be repeated
	}
	return syncDirectory(r.s.releases, ".")
}

// link ends the settling of the version replaced: previous leads to its
// assets, or goes when it has none.
func (r *settling) link() error {
	if r.old == "" {
		return nil
	}
	s := r.s
	exists, err := s.hasAssets(r.old)
	if err != nil {
		return err
	}
	// A try on a full quota may have left one.
	if _, err := s.clearTempLinks(); err != nil {
		return err
	}
	if exists {
		err = s.pointTo(linkPrevious, assetsFolder+"/"+r.old)
	} else {
		err = removeFile(s.dir, linkPrevious)
	}
	if err != nil {
		return err
	}
	s.previous = link{}
	s.keptAssets = link{id: r.old, assets: true, present: exists, exists: exists}
	return syncDirectory(s.dir, ".")
}

// unlink is link without assets for open pages, which takes no space.
func (r *settling) unlink(cause error) error {
	r.note(fmt.Errorf("no assets are kept for open pages: %w", cause))
	if err := removeFile(r.s.dir, linkPrevious); err != nil {
		return err
	}
	r.s.previous, r.s.keptAssets = link{}, link{}
	return syncDirectory(r.s.dir, ".")
}

// removeOld removes the version set aside, files beside versions that are
// gone, and all assets but those previous leads to.
func (r *settling) removeOld() error {
	if err := r.clearing(r.s.clearReleases(true)); err != nil {
		return err
	}
	if r.late {
		if err := r.s.remember(r.old); quotaFull(err) {
			r.note(err)
		} else if err != nil {
			return err
		}
		r.late = false
	}
	if err := settleStep("old assets"); err != nil {
		return err
	}
	keep := ""
	if r.s.keptAssets.present {
		keep = r.s.keptAssets.id
	}
	return r.clearing(r.s.removeAssets(keep))
}

// unmarked goes on without the marks. A restore checks every file, so it finds
// out all the same, and the next settling tries again.
func (r *settling) unmarked(cause error) error {
	r.note(fmt.Errorf("incomplete revisions are not marked: %w", cause))
	return nil
}

// mark notes on each revision whether a file it needs is neither an object
// nor in the live version.
func (r *settling) mark() error {
	s := r.s
	if r.keep == 0 || s.revisions == nil {
		return nil
	}
	if err := r.readLive(); err != nil {
		return err
	}
	sizes, err := s.objectSizes()
	if err != nil {
		return err
	}
	var failed error
	err = s.eachManifest(func(id string, m *Manifest) {
		if failed != nil || m == nil || m.Incomplete {
			return
		}
		missing := slices.ContainsFunc(m.Entries, func(e ManifestEntry) bool {
			if e.Key == "" {
				return false
			}
			size, stored := sizes[e.Key]
			if stored && size == uint64(e.Size) { // #nosec G115 -- check refuses a negative size
				return false
			}
			live := r.live.files[e.Path]
			return live == nil || live.Size() != e.Size || r.live.keys[e.Path] != e.Key
		})
		if !missing {
			return
		}
		if failed = settleStep("mark revision"); failed == nil {
			m.Incomplete = true
			failed = writeManifest(s.revisions, id+manifestSuffix, m)
		}
	})
	return errors.Join(err, failed)
}

// trim removes the revisions past the ones to keep, oldest first, and then
// the objects none needs.
func (r *settling) trim() error {
	s := r.s
	if s.revisions == nil {
		return nil
	}
	list, err := s.readRevisions()
	if err != nil {
		return err
	}
	for i := len(list) - 1; i >= r.keep; i-- {
		if r.keep > 0 && (list[i].ID == r.adopting || slices.Contains(r.protect, list[i].ID)) {
			// The adopted one is the newest, unless the clock went back.
			continue
		}
		if err := settleStep("trim revision"); err != nil {
			return err
		}
		if err := removeFile(s.revisions, list[i].ID+manifestSuffix); err != nil {
			return err
		}
		r.removed = append(r.removed, list[i].ID)
		r.cleared = true
	}
	// A manifest that came back after a crash would miss its objects.
	if err := syncDirectory(s.revisions, "."); err != nil {
		return err
	}
	if err := settleStep("trim objects"); err != nil {
		return err
	}
	objects, _, err := s.collectObjects()
	r.cleared = r.cleared || objects > 0
	if err != nil {
		return err
	}
	if r.keep > 0 {
		return nil
	}
	if err := removeIfEmpty(s.revisions, objectsFolder); err != nil {
		return fmt.Errorf("remove %s/%s/%s: %w", s.path, revisionsFolder, objectsFolder, err)
	}
	if err := removeIfEmpty(s.dir, revisionsFolder); err != nil {
		return fmt.Errorf("remove %s/%s: %w", s.path, revisionsFolder, err)
	}
	return nil
}

// expire removes assets no open page should need any more, and candidates
// whose deploy is not repeated.
func (r *settling) expire() error {
	s := r.s
	if r.keep == 0 && s.keptAssets.exists {
		info, err := s.dir.Lstat(assetsFolder + "/" + s.keptAssets.id)
		if err != nil {
			return fmt.Errorf("inspect kept assets: %w", err)
		}
		if info.ModTime().Before(r.now.Add(-assetsAge)) {
			if err := removeFile(s.dir, linkPrevious); err != nil {
				return err
			}
			if err := syncDirectory(s.dir, "."); err != nil {
				return err
			}
			if err := settleStep("expire assets"); err != nil {
				return err
			}
			r.cleared = true
			if _, err := s.removeAssets(); err != nil {
				return err
			}
		}
	}
	return r.expireVersions()
}

// expireBlocked is expireVersions after a settling that the customer's files
// stopped, as a file named like a folder of ours does. That can last, and each
// publish would leave one more version. The one replaced last stays: it can
// still be settled.
func (r *settling) expireBlocked(cause error) {
	var mistake *Error
	if r.sparing || r.s.current.managed || !r.s.current.exists || !errors.As(cause, &mistake) && !errors.Is(cause, fs.ErrPermission) {
		return
	}
	if err := r.expireVersions(); err != nil {
		r.note(err)
	}
}

// expireVersions removes the old versions that are neither live nor waiting to
// be settled.
func (r *settling) expireVersions() error {
	s := r.s
	c, err := s.scan()
	if err != nil {
		return err
	}
	for _, v := range slices.Backward(c.versions) {
		if v.name == s.current.id || v.name == s.previous.id || slices.Contains(r.protect, v.name) || !v.made.Before(r.now.Add(-candidateAge)) {
			continue
		}
		if err := settleStep("expire candidate"); err != nil {
			return err
		}
		r.cleared = true
		if err := s.removeVersion(v.name); err != nil {
			return err
		}
	}
	return r.clearing(s.clearReleases(true))
}
