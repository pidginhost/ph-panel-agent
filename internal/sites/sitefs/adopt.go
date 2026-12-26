package sitefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// OpAdopt moves the version kept on the release volume into the home, as a
// revision or with Keep 0 as assets for open pages, and removes the site from
// the volume. It needs both Request.ManagedRoot and Request.Keep.
const OpAdopt = "adopt"

// managedLink leads from the site to its versions on the volume.
const managedLink = "managed"

// errHeld is why a site stays on the volume although nothing failed that a
// repeat alone would mend.
var errHeld = errors.New("the site stays on the release volume")

func held(format string, args ...any) error {
	return fmt.Errorf("%w: %w", errHeld, fmt.Errorf(format, args...))
}

// adoption is one run of OpAdopt. The volume has the only copy of the version
// before, so nothing goes there until the home has all of it on disk. Until
// then the managed worker can go on with the site: what a stopped run left in
// the home is taken back by its next operation, or made anew by the next
// adoption.
//
// A version that is whole on the volume and has a manifest in the home, also a
// temporary one, is such an unfinished one. The links do not tell: previous
// goes when the version has no assets for open pages.
type adoption struct {
	m   managedSite
	run *revisionRun
	// old is the version on the volume that is adopted, "" without one, and
	// manifest its revision, nil when none is kept.
	old      string
	manifest *Manifest
}

func adopt(home, store *os.Root, req Request, now time.Time) (*Response, error) {
	if req.Keep == nil || *req.Keep < 0 || *req.Keep > MaxRevisions {
		return nil, fmt.Errorf("site operation %s needs from 0 to %d revisions to keep", req.Op, MaxRevisions)
	}
	a := &adoption{
		m:   managedSite{home: home, store: store, domain: req.Domain},
		run: &revisionRun{home: home, req: req, keep: *req.Keep, now: now},
	}
	return a.run.finish(a.adopt())
}

func (a *adoption) adopt() error {
	if err := a.m.adoptable(); err != nil {
		return a.hold(err)
	}
	if err := settleStep("adopt recover"); err != nil {
		return err
	}
	if err := a.m.recoverSwitch(true); err != nil {
		return a.undo(err, before{})
	}
	// A recovered switch can show what it hid.
	if err := a.m.adoptable(); err != nil {
		return a.undo(err, before{})
	}
	was, err := a.look()
	if err != nil {
		return a.undo(err, before{})
	}
	for _, step := range []func() error{a.convert, a.settle, a.leave} {
		if err := step(); err != nil {
			return a.undo(err, was)
		}
	}
	return nil
}

// holdable reports whether err leaves the site on the volume without being a
// failure: there is no room, or something has to be mended by hand first.
func holdable(err error) bool {
	var mistake *Error
	return errors.Is(err, errHeld) || errors.As(err, &mistake) || quotaFull(err) ||
		errors.Is(err, syscall.ENOSPC) || errors.Is(err, fs.ErrPermission)
}

// hold answers that the site still needs the volume when that is what err says.
func (a *adoption) hold(err error) error {
	if err == nil || !holdable(err) {
		return err
	}
	a.run.resp.Managed = true
	a.run.note(err)
	return nil
}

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

func (a *adoption) look() (before, error) {
	s, err := a.m.open()
	if err != nil {
		return before{}, err
	}
	defer s.close()
	if s.dir == nil {
		return before{}, nil
	}
	if id, err := a.m.stopped(s); err != nil || id != "" {
		return before{}, err
	}
	was := before{known: true, folders: map[string]bool{}}
	for _, name := range ourFolders {
		_, err := s.dir.Lstat(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return before{}, fmt.Errorf("inspect %s/%s: %w", s.path, name, err)
		}
		was.folders[name] = err == nil
	}
	if s.releases != nil {
		info, err := lstatFile(s.releases, s.current.id+manifestSuffix)
		if err != nil {
			return before{}, err
		}
		was.listed = info != nil
	}
	was.history, err = s.readHistory()
	return was, err
}

// undo is hold that also takes out of the home what adopting added to what the
// site had. After a failure all stays for the repeat.
func (a *adoption) undo(cause error, was before) error {
	if !holdable(cause) {
		return cause
	}
	// First, so that a long failure of the undoing does not push it out.
	err := a.hold(cause)
	if failed := a.takeBack(was); failed != nil {
		a.run.note(fmt.Errorf("undo: %w", failed))
	}
	return err
}

func (a *adoption) takeBack(was before) error {
	s, err := a.m.open()
	if err != nil {
		return err
	}
	defer s.close()
	if s.dir == nil {
		return nil
	}
	errs := []error{a.m.takeBack(s, was)}
	// What a step that failed could not remove itself.
	_, err = s.clearTempLinks()
	errs = append(errs, err, removeFile(s.dir, tmpPrefix+historyName))
	if !was.known {
		return errors.Join(errs...)
	}
	// Also what was made before anything told that the adoption had begun.
	errs = append(errs, s.removeEmpty(was))
	if !was.listed && s.releases != nil {
		errs = append(errs, removeOurFile(s.releases, s.current.id+manifestSuffix))
	}
	if !s.previous.managed && !s.previous.exists {
		// The version before is a revision by now, as settling set it aside
		// or it is gone from the volume. The history has to know it.
		return errors.Join(errs...)
	}
	return errors.Join(append(errs, s.setHistory(was.history))...)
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

// adoptable finds out, without changing anything, whether the links say which
// version is live and which was before it. Anything else is not guessed.
func (m managedSite) adoptable() error {
	s, err := m.open()
	if err != nil {
		return err
	}
	defer s.close()
	volume, err := openSite(m.store, m.domain)
	if err != nil {
		return err
	}
	defer volume.close()
	c, err := volume.scan()
	if err != nil {
		return err
	}
	if !s.current.managed && !s.current.exists && len(c.versions) > 0 {
		// A restored account may have lost its links.
		return held("no version is live and the volume has %d", len(c.versions))
	}
	if s.dir == nil {
		return nil
	}
	linked, err := m.linked(s)
	if err != nil {
		return err
	}
	var pending link
	for _, name := range []string{managedPrior, managedPending} {
		// The last one read is the one that matters below.
		if pending, err = s.readLink(name); err != nil {
			return err
		}
	}
	// A stopped adoption may have removed it.
	if !linked && (s.current.managed || s.previous.managed && s.unfinished == "") {
		return held("%s/%s is missing", s.path, managedLink)
	}
	if err := m.checkUnfinished(s, volume); err != nil {
		return err
	}
	if s.previous.present && !s.previous.managed && s.previous.id != s.current.id {
		// The home should have the only copy. If it has none, the one on the
		// volume must stay, and with two a stopped run could not tell later
		// which of them it was adopting.
		stored, err := volume.version(s.previous.id)
		switch {
		case err != nil:
			return err
		case stored && s.previous.exists:
			return held("the home and the volume both have version %s", s.previous.id)
		case stored:
			return held("previous leads to version %s, which only the volume has", s.previous.id)
		}
	}
	if s.previous.managed {
		local, err := s.version(s.previous.id)
		if err != nil {
			return err
		}
		if local && pending.id != s.previous.id {
			return held("the home and the volume both have version %s", s.previous.id)
		}
	}
	for _, need := range []struct {
		link link
		is   bool
	}{{s.current, s.current.managed}, {s.previous, s.previous.managed}, {pending, pending.present && pending.id != s.current.id}} {
		if !need.is {
			continue
		}
		stored, err := volume.version(need.link.id)
		if err != nil {
			return err
		}
		if stored {
			continue
		}
		// The live version may be back in the home already.
		local, err := s.version(need.link.id)
		if err != nil {
			return err
		}
		if !local || need.link != s.current {
			return held("the volume lacks version %s", need.link.id)
		}
	}
	return nil
}

// checkUnfinished refuses a revision in the home of a version on the volume
// that is not the one before: no run of ours leaves that.
func (m managedSite) checkUnfinished(s, volume *site) error {
	ids, err := s.adopting(volume)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if id != s.unfinished {
			return held("the home has a revision of version %s, which is on the volume", id)
		}
	}
	return nil
}

// linked reports whether the site has the link to its versions on the volume.
func (m managedSite) linked(s *site) (bool, error) {
	info, err := s.dir.Lstat(managedLink)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("inspect %s/%s: %w", s.path, managedLink, err)
	case info.Mode()&fs.ModeSymlink == 0:
		return false, notALink(s.path + "/" + managedLink)
	}
	target, err := s.dir.Readlink(managedLink)
	if err != nil {
		return false, fmt.Errorf("read %s/%s: %w", s.path, managedLink, err)
	}
	if target != m.linkTarget(s) {
		return false, held("%s/%s leads to %s", s.path, managedLink, quote(target))
	}
	return true, nil
}

func (m managedSite) linkTarget(s *site) string {
	return filepath.Join(m.store.Name(), s.path, "releases")
}

// working is a settling of version old on the volume, for the steps that make
// a revision of it. It keeps 0 also when one is made: these steps look at the
// live version themselves, and write no list of it that would have to go again.
func (a *adoption) working(old string) (r *settling, volume *site, done func(), err error) {
	s, err := openSiteOf(a.m.home, a.m.domain, true)
	if err != nil {
		return nil, nil, nil, err
	}
	if volume, err = openSite(a.m.store, a.m.domain); err != nil {
		s.close()
		return nil, nil, nil, err
	}
	r = &settling{s: s, now: a.run.now, old: old, adopting: old, manifest: a.manifest}
	done = func() {
		r.close()
		volume.close()
		s.close()
	}
	r.folder, err = openFolder(volume.releases, old, s.path+"/releases/"+old)
	if err == nil && r.folder == nil {
		err = held("the volume lacks version %s", old)
	}
	if err == nil && s.badAssets != nil {
		err = s.badAssets
	}
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	r.fetch = func(e ManifestEntry, dir, to string, info fs.FileInfo) error {
		return fetch(r.folder, s.dir, e, dir, to, info)
	}
	return r, volume, done, nil
}

// convert makes the version on the volume that previous leads to a revision,
// or with nothing to keep only its assets, and then leads previous there. One
// that is in the home is left to settle.
func (a *adoption) convert() error {
	s, err := openSiteOf(a.m.home, a.m.domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	if !s.previous.managed {
		return s.badAssets
	}
	a.old = s.previous.id
	r, volume, done, err := a.working(a.old)
	if err != nil {
		return err
	}
	defer done()
	if a.run.keep > 0 {
		// It refuses what the settling at the end would.
		if _, err := s.readRevisions(); err != nil {
			return err
		}
		if a.manifest, err = scanManifest(r.folder, nil); err != nil {
			return held("read version %s: %w", a.old, err)
		}
		if err := volume.describe(a.manifest, a.old); err != nil {
			return held("read version %s: %w", a.old, err)
		}
		a.manifest.Replaced = a.run.now.UTC()
		r.manifest = a.manifest
	}
	for _, step := range []struct {
		name string
		run  func(*settling) error
	}{
		{"begin", (*settling).begin},
		{"start", a.start},
		{"files", a.keepFiles},
		{"assets", (*settling).buildAssets},
		{"manifest", a.keepManifest},
		{"history", (*settling).remember},
		{"sync", (*settling).sync},
		{"link", (*settling).link},
	} {
		if err := settleStep("adopt " + step.name); err != nil {
			return err
		}
		if err := step.run(r); err != nil {
			return fmt.Errorf("adopt version %s of %s, step %s: %w", a.old, s.path, step.name, err)
		}
	}
	return nil
}

// start makes the manifest that tells of an unfinished adoption, before there
// is anything to take back. It lasts until the version is gone from the volume.
// To keep a revision it has the name of that, so the real one replaces it
// whole. Otherwise it is a temporary one, which any later settling removes.
func (a *adoption) start(r *settling) error {
	s := r.s
	if err := s.ensureRevisions(); err != nil {
		return err
	}
	name, other := a.old+manifestSuffix, tmpPrefix+a.old+manifestSuffix
	if a.manifest == nil {
		name, other = other, name
	}
	info, err := s.revisions.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if a.manifest == nil {
			err = writeSynced(s.revisions, name, nil)
		} else {
			err = writeManifest(s.revisions, name, &Manifest{Format: manifestFormat, ID: a.old, Incomplete: true})
		}
		if err != nil {
			// A temporary one that is only half made.
			return errors.Join(fmt.Errorf("start revision %s: %w", a.old, err), removeFile(s.revisions, tmpPrefix+a.old+manifestSuffix))
		}
	case err != nil:
		return fmt.Errorf("inspect revision %s: %w", a.old, err)
	case !info.Mode().IsRegular():
		return notAFile(s.path + "/" + revisionsFolder + "/" + name)
	}
	for _, dir := range []*os.Root{s.revisions, s.dir} {
		if err := syncDirectory(dir, "."); err != nil {
			return fmt.Errorf("sync folders of %s: %w", s.path, err)
		}
	}
	// Of a run that was to keep something else.
	return removeFile(s.revisions, other)
}

func (a *adoption) keepFiles(r *settling) error {
	_, err := a.storeMissing(r)
	return err
}

// storeMissing stores the files of the revision that are neither an object nor
// in the live version at the same path, and returns how many. It reads them
// all: the customer can change either at any time.
func (a *adoption) storeMissing(r *settling) (int, error) {
	if err := r.readLive(); err != nil || a.manifest == nil {
		return 0, err
	}
	stored := 0
	for _, e := range a.manifest.Entries {
		if e.Key == "" || r.live.holds(e) || r.s.holdsObject(e) {
			continue
		}
		info, err := lstatFile(r.folder, e.Path)
		if err != nil {
			return stored, held("read %s: %w", e.Path, err)
		}
		if info == nil || info.Size() != e.Size {
			return stored, held("%s changed on the volume", e.Path)
		}
		if err := settleStep("adopt file"); err != nil {
			return stored, err
		}
		if err := r.store(e, info); err != nil {
			return stored, fmt.Errorf("store %s: %w", e.Path, err)
		}
		stored++
	}
	return stored, nil
}

// maxChecks bounds how often a customer who changes files meanwhile makes
// check look again.
const maxChecks = 10

// check is the last look before the version goes from the volume: the revision
// must be all there and on disk. The settling may have marked it incomplete
// for a file the customer changed, which the volume still has.
func (a *adoption) check() error {
	if a.manifest == nil {
		return nil
	}
	r, _, done, err := a.working(a.old)
	if err != nil {
		return err
	}
	defer done()
	if err := r.s.ensureRevisions(); err != nil {
		return err
	}
	name := a.old + manifestSuffix
	for range maxChecks {
		stored, err := a.storeMissing(r)
		if err != nil {
			return err
		}
		m, err := readManifest(r.s.revisions, name, a.old)
		written := err == nil && m.Incomplete == a.manifest.Incomplete && len(m.Entries) == len(a.manifest.Entries)
		if stored == 0 && written {
			// Files that did not change were synced before.
			return nil
		}
		if !written {
			if err := a.keepManifest(r); err != nil {
				return err
			}
		}
		if err := r.sync(); err != nil {
			return err
		}
	}
	return held("the files of the live version keep changing")
}

// holds reads the live file at the path of e and reports whether it is e. One
// that cannot be read is no reason to do without a copy.
func (l *liveVersion) holds(e ManifestEntry) bool {
	info := l.files[e.Path]
	if info == nil || info.Size() != e.Size {
		return false
	}
	key, err := fileKey(l.folder, e.Path, info)
	return err == nil && key == e.Key
}

// holdsObject is holds for the object of e.
func (s *site) holdsObject(e ManifestEntry) bool {
	info, err := lstatFile(s.objects, e.Key)
	if err != nil || info == nil || info.Size() != e.Size {
		return false
	}
	key, err := keyAs(s.objects, e.Key, e.Path, info)
	return err == nil && key == e.Key
}

func (a *adoption) keepManifest(r *settling) error {
	if a.manifest == nil {
		return nil
	}
	return writeManifest(r.s.revisions, a.old+manifestSuffix, a.manifest)
}

// fetch copies file e of the version in volume, which info describes, to the
// path to in site. The copy waits in dir and gets its name once what was
// written has the key of e, or without one that of the file on the volume.
func fetch(volume, site *os.Root, e ManifestEntry, dir, to string, info fs.FileInfo) error {
	tmp := dir + "/" + copyName
	if err := removeFile(site, tmp); err != nil {
		return err
	}
	err := copyChecked(volume, site, e, tmp, info)
	if err == nil {
		err = rename(site, tmp, to)
	}
	if err != nil {
		return errors.Join(held("copy %s from the volume: %w", e.Path, err), removeFile(site, tmp))
	}
	return nil
}

func copyChecked(volume, site *os.Root, e ManifestEntry, tmp string, info fs.FileInfo) error {
	want := e.Key
	if want == "" {
		var err error
		if want, err = fileKey(volume, e.Path, info); err != nil {
			return err
		}
	}
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	src, err := volume.OpenFile(e.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer src.Close() //nolint:errcheck // read-only
	dst, err := createFile(site, tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = copyBody(dst, io.LimitReader(src, info.Size()+1))
	if err == nil {
		// Whatever the umask of the worker.
		err = dst.Chmod(0o644)
	}
	if err == nil {
		err = flush(dst)
	}
	if err = errors.Join(err, closeFile(dst)); err != nil {
		return err
	}
	// Browsers know the file by its time.
	if err := site.Chtimes(tmp, info.ModTime(), info.ModTime()); err != nil {
		return err
	}
	made, err := site.Lstat(tmp)
	if err != nil {
		return err
	}
	got, err := keyAs(site, tmp, e.Path, made)
	if err != nil {
		return err
	}
	if got != want {
		return errors.New("the copy is not what the version holds")
	}
	return nil
}

// settle ends in the state every settling leaves. No history goes for room,
// and a version before that is still in the home is not given up either.
func (a *adoption) settle() error {
	done, err := settleAs(a.run.home, a.run.req.Domain, &settling{keep: a.run.keep, now: a.run.now, sparing: true, adopting: a.old})
	if done != nil {
		a.run.resp.Removed = append(a.run.resp.Removed, done.Removed...)
		for _, n := range done.notes {
			a.run.note(n)
		}
	}
	return err
}

// leave removes the link to the volume and then the site from it, once the home
// has everything.
func (a *adoption) leave() error {
	s, err := openSiteOf(a.m.home, a.m.domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	if s.dir != nil {
		linked, err := a.m.linked(s)
		if err != nil {
			return err
		}
		if err := settleStep("adopt managed link"); err != nil {
			return err
		}
		if linked {
			if err := removeFile(s.dir, managedLink); err != nil {
				return err
			}
		}
		if err := syncDirectory(s.dir, "."); err != nil {
			return fmt.Errorf("sync %s: %w", s.path, err)
		}
	}
	if err := settleStep("adopt volume"); err != nil {
		return err
	}
	if err := a.check(); err != nil {
		return err
	}
	if err := Remove(a.m.store, a.m.domain); err != nil {
		return err
	}
	if a.old == "" || a.manifest != nil || s.dir == nil {
		return nil
	}
	if err := settleStep("adopt sign"); err != nil {
		return err
	}
	if err := s.openRevisions(); err != nil {
		return err
	}
	return s.dropManifests(a.old, before{})
}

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
		if err != nil {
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
		if err != nil && !errors.Is(err, fs.ErrPermission) {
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
	if err != nil {
		return "", err
	}
	if listed {
		return id, nil
	}
	// Without a revision to keep only its assets tell.
	info, err := s.dir.Lstat(assetsFolder + "/" + id)
	switch {
	case err == nil && info.IsDir():
		return id, nil
	case err == nil, errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR), errors.Is(err, fs.ErrPermission):
		return "", nil
	}
	return "", fmt.Errorf("inspect kept assets of %s: %w", s.path, err)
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
// It gives space back before it needs any for the links. The manifest goes
// last: until then a run that is stopped here is repeated.
func (m managedSite) takeBack(s *site, was before) error {
	id, err := m.stopped(s)
	if err != nil || id == "" {
		return err
	}
	if err := s.freeAdopted(id, was); err != nil {
		return err
	}
	if err := m.leadBack(s); err != nil {
		return err
	}
	return s.endTakeBack(id, was)
}

// forget is takeBack of a version that is about to be deleted. Nothing has to
// lead to it any more, which also needs no room.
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
	return s.endTakeBack(id, before{})
}

// freeAdopted removes the objects and assets that adopting version id made.
func (s *site) freeAdopted(id string, was before) error {
	target, err := s.dir.Readlink(linkPrevious)
	if err == nil && target == assetsFolder+"/"+id {
		if err := removeFile(s.dir, linkPrevious); err != nil {
			return err
		}
	}
	if s.objects != nil {
		if err := removeOurFile(s.objects, copyName); err != nil {
			return err
		}
		if _, _, err := s.collectObjects(id); err != nil {
			return err
		}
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
		removed, err := removeNames(assets, func(e fs.DirEntry) bool { return e.IsDir() && e.Name() == id })
		if err == nil && removed > 0 {
			err = removeOurFile(assets, copyName)
		}
		if err != nil {
			return err
		}
	}
	if s.releases != nil && s.current.id != "" && !was.listed {
		// The settling lists the live version.
		if err := removeOurFile(s.releases, s.current.id+manifestSuffix); err != nil {
			return err
		}
	}
	// One that stays has to be written anew, which needs room.
	if ids, err := s.historyWithout(id, was); err != nil || len(ids) > 0 {
		return errors.Join(err, s.removeEmpty(was))
	}
	return errors.Join(s.setHistory(nil), s.removeEmpty(was))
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
	if err := s.dropManifests(id, was); err != nil {
		return err
	}
	ids, err := s.historyWithout(id, was)
	if err != nil {
		return err
	}
	return s.setHistory(ids)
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
