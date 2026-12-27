package sitefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// OpAdopt moves the version kept on the release volume into the home, as a
// revision or with Keep 0 as assets for open pages, and removes the site from
// the volume. It needs both Request.ManagedRoot and Request.Keep. A version
// that never was live goes with the volume, so with Request.ReleaseID naming
// one there the site stays.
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
// the home is taken back by its next operation. The next adoption makes it anew
// but for the files it finds whole.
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
	// repeated says that a stopped run had begun to make that revision.
	repeated bool
}

func adopt(home, store *os.Root, req Request, now time.Time) (*Response, error) {
	if req.Keep == nil || *req.Keep < 0 || *req.Keep > MaxRevisions {
		return nil, fmt.Errorf("site operation %s needs from 0 to %d revisions to keep", req.Op, MaxRevisions)
	}
	a := &adoption{
		m:   managedSite{home: home, store: store, domain: req.Domain, keeps: true},
		run: &revisionRun{home: home, req: req, keep: *req.Keep, now: now},
	}
	a.m.note = a.run.note
	return a.run.finish(a.adopt())
}

func (a *adoption) adopt() error {
	if err := a.m.adoptable(); err != nil {
		return a.hold(err)
	}
	if err := a.keepAsked(); err != nil {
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

// keepAsked holds the site when the caller is about to make a version live that
// only the volume has and that would not be adopted.
func (a *adoption) keepAsked() error {
	id := a.run.req.ReleaseID
	if id == "" {
		return nil
	}
	s, err := a.m.open()
	if err != nil {
		return err
	}
	defer s.close()
	if id == s.current.id || id == s.previous.id || id == s.keptAssets.id {
		return nil
	}
	volume, err := openSite(a.m.store, a.m.domain)
	if err != nil {
		return err
	}
	defer volume.close()
	stored, err := volume.version(id)
	if err == nil && stored {
		err = held("version %s is asked for", id)
	}
	return err
}

// holdable reports whether err leaves the site on the volume without being a
// failure: there is no room, or something has to be mended by hand first.
func holdable(err error) bool {
	var mistake *Error
	return errors.Is(err, errHeld) || errors.As(err, &mistake) || quotaFull(err) ||
		errors.Is(err, syscall.ENOSPC) || errors.Is(err, fs.ErrPermission)
}

// needsVolume reports whether anything ties the site to the volume: a folder
// of it there, the link to that, or a version that is served from it. What
// cannot be read counts, as the only copy of a version may be there.
func (m managedSite) needsVolume() bool {
	dir := "sites/" + m.domain
	if _, err := m.store.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return true
	}
	info, err := m.home.Lstat(dir + "/" + managedLink)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) || err == nil && info.Mode()&fs.ModeSymlink != 0 {
		return true
	}
	for _, name := range []string{linkCurrent, linkPrevious} {
		target, err := m.home.Readlink(dir + "/" + name)
		if err == nil && strings.HasPrefix(target, managedLink+"/") {
			return true
		}
	}
	return false
}

// hold answers that the site still needs the volume when that is what err says.
// A site that has nothing there works in the home whatever failed, and err is
// its failure: the managed way would prune what the home keeps.
func (a *adoption) hold(err error) error {
	if err == nil || !holdable(err) || !a.m.needsVolume() {
		return err
	}
	a.run.resp.Managed = true
	a.run.note(err)
	return nil
}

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
// site had. After a failure all stays for the repeat, or for the settling of a
// site that does not need the volume.
func (a *adoption) undo(cause error, was before) error {
	if !holdable(cause) || !a.m.needsVolume() {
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
	// A stopped adoption can do without it, as leadBack makes it again.
	if !linked && (s.current.managed || s.previous.managed && s.unfinished == "") {
		return held("%s/%s is missing", s.path, managedLink)
	}
	if err := m.checkUnfinished(s, volume); err != nil {
		return err
	}
	if s.keptAssets.present {
		// Removing the volume copy is the last step of an adoption, so with
		// its revision gone that copy is the only one.
		stored, err := volume.version(s.keptAssets.id)
		if err != nil {
			return err
		}
		if stored {
			return held("the home lost the revision of version %s, which only the volume has now", s.keptAssets.id)
		}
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
	a.repeated = err == nil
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

// keepFiles stores what the revision needs. An object that a stopped run left
// may not be on disk, or the customer wrote it anew since.
func (a *adoption) keepFiles(r *settling) error {
	_, found, err := a.storeMissing(r)
	if err != nil || !a.repeated {
		return err
	}
	keys := make([]string, 0, len(found))
	for key := range found {
		keys = append(keys, key)
	}
	var mu sync.Mutex
	var lost []string
	// It cannot fail: what cannot be put on disk is copied again.
	_ = atOnce(keys, func(key string) error {
		if syncFile(r.s.objects, key) != nil {
			mu.Lock()
			defer mu.Unlock()
			lost = append(lost, key)
		}
		return nil
	})
	for _, key := range lost {
		if err := removeTree(r.s.objects, key); err != nil {
			return fmt.Errorf("remove object %s: %w", key, err)
		}
		if err := a.storeFile(r, found[key]); err != nil {
			return err
		}
	}
	return nil
}

// storeMissing stores the files of the revision that are neither an object nor
// in the live version at the same path. It returns how many, and by key those it
// found as objects. It reads them all: the customer can change either at any
// time.
func (a *adoption) storeMissing(r *settling) (stored int, found map[string]ManifestEntry, err error) {
	if err := r.readLive(); err != nil || a.manifest == nil {
		return 0, nil, err
	}
	found = map[string]ManifestEntry{}
	for _, e := range a.manifest.Entries {
		if e.Key == "" || r.live.holds(e) {
			continue
		}
		if r.s.holdsObject(e) {
			found[e.Key] = e
			continue
		}
		if err := a.storeFile(r, e); err != nil {
			return stored, nil, err
		}
		stored++
	}
	return stored, found, nil
}

func (a *adoption) storeFile(r *settling, e ManifestEntry) error {
	info, err := lstatFile(r.folder, e.Path)
	if err != nil {
		return held("read %s: %w", e.Path, err)
	}
	if info == nil || info.Size() != e.Size {
		return held("%s changed on the volume", e.Path)
	}
	if err := settleStep("adopt file"); err != nil {
		return err
	}
	if err := r.store(e, info); err != nil {
		return fmt.Errorf("store %s: %w", e.Path, err)
	}
	return nil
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
		stored, _, err := a.storeMissing(r)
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
// and a version before that is still in the home is not given up either. The
// call that comes next can bring back or delete a revision, so none goes for
// the place of that one: the settling after that call trims.
func (a *adoption) settle() error {
	done, err := settleAs(a.run.home, a.run.req.Domain, &settling{keep: a.run.keepOneMore(), now: a.run.now, sparing: true, adopting: a.old}, a.run.asked()...)
	if done != nil {
		a.run.resp.Removed = append(a.run.resp.Removed, done.Removed...)
		for _, n := range done.notes {
			a.run.note(n)
		}
	}
	return err
}

// leave removes the site from the volume, once the home has everything, and
// then the link to it. That link shows the home's worker, which cannot see the
// volume, that the adoption is not finished, so it goes after the version, also
// on the disk.
func (a *adoption) leave() error {
	s, err := openSiteOf(a.m.home, a.m.domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	linked := false
	if s.dir != nil {
		if linked, err = a.m.linked(s); err != nil {
			return err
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
	if linked {
		if err := settleStep("adopt managed link"); err != nil {
			return err
		}
		if err := a.unlink(s); err != nil {
			// The site is in the home for good. The next adoption finds only
			// the link and removes it.
			a.run.note(err)
		}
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

func (a *adoption) unlink(s *site) error {
	for _, name := range []string{s.path + "/releases", s.path, "sites"} {
		if err := syncDirectory(a.m.store, name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sync %s on the volume: %w", name, err)
		}
	}
	if err := removeFile(s.dir, managedLink); err != nil {
		return err
	}
	if err := syncDirectory(s.dir, "."); err != nil {
		return fmt.Errorf("sync %s: %w", s.path, err)
	}
	return nil
}
