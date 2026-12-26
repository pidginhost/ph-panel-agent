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
// the home is taken back by its next operation, or used by the next adoption.
type adoption struct {
	m   managedSite
	run *revisionRun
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
		return a.undo(err, nil)
	}
	// A recovered switch can show what it hid.
	if err := a.m.adoptable(); err != nil {
		return a.undo(err, nil)
	}
	was, err := a.look()
	if err != nil {
		return a.undo(err, nil)
	}
	if err := a.convert(); err != nil {
		return a.undo(err, was)
	}
	if err := a.settle(); err != nil {
		return a.undo(err, was)
	}
	return a.hold(a.leave())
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
	history []string
	folders map[string]bool
	listed  bool // the live version had its list of files
}

// ourFolders are made for revisions and assets, the inner one first.
var ourFolders = []string{revisionsFolder + "/" + objectsFolder, revisionsFolder, assetsFolder}

func (a *adoption) look() (*before, error) {
	s, err := openSite(a.m.home, a.m.domain)
	if err != nil {
		return nil, err
	}
	defer s.close()
	was := &before{folders: map[string]bool{}}
	if s.dir == nil {
		return was, nil
	}
	for _, name := range ourFolders {
		_, err := s.dir.Lstat(name)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return nil, fmt.Errorf("inspect %s/%s: %w", s.path, name, err)
		}
		was.folders[name] = err == nil
	}
	if s.releases != nil {
		info, err := lstatFile(s.releases, s.current.id+manifestSuffix)
		if err != nil {
			return nil, err
		}
		was.listed = info != nil
	}
	was.history, err = s.readHistory()
	return was, err
}

// undo is hold that also takes out of the home what adopting added to what the
// site had, nil when that was not looked at yet. After a failure all stays for
// the repeat.
func (a *adoption) undo(cause error, was *before) error {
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

func (a *adoption) takeBack(was *before) error {
	s, err := a.m.open()
	if err != nil {
		return err
	}
	defer s.close()
	if s.dir == nil {
		return nil
	}
	errs := []error{a.m.takeBack(s)}
	if was == nil {
		return errs[0]
	}
	for _, name := range ourFolders {
		if !was.folders[name] {
			errs = append(errs, removeIfEmpty(s.dir, name))
		}
	}
	if !was.listed && s.releases != nil {
		errs = append(errs, removeOurFile(s.releases, s.current.id+manifestSuffix))
	}
	// What a step that failed could not remove itself.
	_, err = s.clearTempLinks()
	errs = append(errs, err, removeFile(s.dir, tmpPrefix+historyName))
	if !s.previous.managed && !s.previous.exists {
		// Settling got as far as setting the version before aside. It is a
		// revision by now, and the history has to know it.
		return errors.Join(errs...)
	}
	now, err := s.readHistory()
	errs = append(errs, err)
	switch {
	case err != nil, slices.Equal(now, was.history):
	case len(was.history) == 0:
		errs = append(errs, removeFile(s.dir, historyName))
	default:
		errs = append(errs, s.writeHistory(was.history))
	}
	return errors.Join(errs...)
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
	// Assets are what a stopped adoption left; the link may be gone by then.
	if !linked && (s.current.managed || s.previous.managed && !s.previous.assets) {
		return held("%s/%s is missing", s.path, managedLink)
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

// convert makes the version on the volume that previous leads to a revision,
// or with nothing to keep only its assets, and then leads previous there. One
// that is in the home is left to settle.
func (a *adoption) convert() error {
	s, err := openSiteOf(a.m.home, a.m.domain, true)
	if err != nil {
		return err
	}
	defer s.close()
	if s.badAssets != nil {
		return s.badAssets
	}
	if !s.previous.managed {
		return nil
	}
	id := s.previous.id
	volume, err := openSite(a.m.store, a.m.domain)
	if err != nil {
		return err
	}
	defer volume.close()
	folder, err := openFolder(volume.releases, id, s.path+"/releases/"+id)
	if err != nil {
		return err
	}
	if folder == nil {
		return held("the volume lacks version %s", id)
	}
	// It keeps 0 also when a revision is made: this one looks at the live
	// version itself, and writes no list of it that would have to go again.
	r := &settling{s: s, now: a.run.now, old: id, folder: folder}
	defer r.close()
	r.fetch = func(e ManifestEntry, dir, to string, info fs.FileInfo) error {
		return fetch(folder, s.dir, e, dir, to, info)
	}
	if a.run.keep > 0 {
		// It refuses what the settling at the end would.
		if _, err := s.readRevisions(); err != nil {
			return err
		}
		if r.manifest, err = scanManifest(folder, nil); err != nil {
			return held("read version %s: %w", id, err)
		}
		if err := volume.describe(r.manifest, id); err != nil {
			return held("read version %s: %w", id, err)
		}
		r.manifest.Replaced = a.run.now.UTC()
	}
	for _, step := range []struct {
		name string
		run  func(*settling) error
	}{
		{"begin", (*settling).begin},
		{"live", (*settling).readLive},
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
			return fmt.Errorf("adopt version %s of %s, step %s: %w", id, s.path, step.name, err)
		}
	}
	return nil
}

// keepFiles stores the files that the live version lacks at the same path. An
// empty manifest under its temporary name goes first: it tells the managed
// worker that the objects are ours to take back.
func (a *adoption) keepFiles(r *settling) error {
	if r.manifest == nil {
		return nil
	}
	if err := r.s.ensureRevisions(); err != nil {
		return err
	}
	if err := writeSynced(r.s.revisions, tmpPrefix+r.old+manifestSuffix, nil); err != nil {
		return fmt.Errorf("start revision %s: %w", r.old, err)
	}
	for _, e := range r.manifest.Entries {
		if e.Key == "" || r.live.holds(e) {
			continue
		}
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
	}
	return nil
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

func (a *adoption) keepManifest(r *settling) error {
	if r.manifest == nil {
		return nil
	}
	return writeManifest(r.s.revisions, r.old+manifestSuffix, r.manifest)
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
	done, err := settleKeeping(a.run.home, a.run.req.Domain, a.run.keep, a.run.now, true)
	if done != nil {
		a.run.resp.Removed = append(a.run.resp.Removed, done.Removed...)
		for _, n := range done.notes {
			a.run.note(n)
		}
	}
	return err
}

// leave removes the link to the volume and then the site from it. The home has
// everything by now.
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
	return Remove(a.m.store, a.m.domain)
}

// open opens the site in the home. Once a stopped adoption has led previous to
// the assets, the version on the volume is still the one before for as long as
// it is whole there.
func (m managedSite) open() (*site, error) {
	s, err := openSite(m.home, m.domain)
	if err != nil || !s.keptAssets.present {
		return s, err
	}
	stored, err := m.stored(s.keptAssets.id)
	if err != nil {
		s.close()
		return nil, err
	}
	if stored {
		s.previous = link{id: s.keptAssets.id, present: true, managed: true, assets: true}
		s.keptAssets = link{}
	}
	return s, nil
}

func (m managedSite) stored(id string) (bool, error) {
	volume, err := openSite(m.store, m.domain)
	if err != nil {
		return false, err
	}
	defer volume.close()
	return volume.version(id)
}

// leadBack leads previous to the volume again after a stopped adoption.
func (m managedSite) leadBack(s *site) error {
	if !s.previous.managed || !s.previous.assets {
		return nil
	}
	if err := m.prepareLinks(s); err != nil {
		return err
	}
	if err := s.pointTo(linkPrevious, managedLink+"/"+s.previous.id); err != nil {
		return err
	}
	s.previous.assets = false
	return syncDirectory(s.dir, ".")
}

// takeBack removes what a stopped adoption made of the version before, which
// is still whole where it was. Left there, it would come back as a revision
// after the version was deleted, or was live and changed. Without a trace of
// one it changes nothing: what lies there is the customer's.
func (m managedSite) takeBack(s *site) error {
	id := s.previous.id
	if !s.previous.managed && (!s.previous.exists || id == s.current.id) {
		return nil
	}
	if err := m.leadBack(s); err != nil {
		return err
	}
	// Folders that cannot be read are the customer's doing. They never kept
	// a managed site from working.
	if s.revisions == nil {
		if err := s.openOurRevisions(); err != nil && !errors.Is(err, fs.ErrPermission) {
			return err
		}
	}
	found := 0
	if s.revisions != nil {
		for _, name := range []string{id + manifestSuffix, tmpPrefix + id + manifestSuffix} {
			info, err := lstatFile(s.revisions, name)
			if err != nil {
				return err
			}
			if info != nil {
				found++
			}
		}
	}
	assets, err := ourFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil && !errors.Is(err, fs.ErrPermission) {
		return err
	}
	if assets != nil {
		defer assets.Close() //nolint:errcheck // the removals through it are checked
		removed, err := removeNames(assets, func(e fs.DirEntry) bool { return e.IsDir() && e.Name() == id })
		if err != nil {
			return err
		}
		if found += removed; removed > 0 {
			if err := removeOurFile(assets, copyName); err != nil {
				return err
			}
		}
	}
	if found == 0 {
		return nil
	}
	if err := removeIfEmpty(s.dir, assetsFolder); err != nil {
		return fmt.Errorf("remove %s/%s: %w", s.path, assetsFolder, err)
	}
	if s.releases != nil && s.current.id != "" {
		// The settling lists the live version.
		if err := removeOurFile(s.releases, s.current.id+manifestSuffix); err != nil {
			return err
		}
	}
	return s.dropRevision(id)
}

// dropRevision removes the revision id, finished or not, with the objects only
// it needs. Its temporary name goes last, as it says that they are ours.
func (s *site) dropRevision(id string) error {
	if s.revisions == nil {
		return nil
	}
	if err := removeFile(s.revisions, id+manifestSuffix); err != nil {
		return err
	}
	if s.objects != nil {
		if err := removeOurFile(s.objects, copyName); err != nil {
			return err
		}
		if _, _, err := s.collectObjects(); err != nil {
			return err
		}
	}
	if err := removeFile(s.revisions, tmpPrefix+id+manifestSuffix); err != nil {
		return err
	}
	// Only now: if the manifest comes back after a crash the version it lists
	// is still where it was, and the next take-back finds it.
	if err := syncDirectory(s.revisions, "."); err != nil {
		return fmt.Errorf("sync revisions of %s: %w", s.path, err)
	}
	if err := removeIfEmpty(s.revisions, objectsFolder); err != nil {
		return fmt.Errorf("remove %s/%s/%s: %w", s.path, revisionsFolder, objectsFolder, err)
	}
	if err := removeIfEmpty(s.dir, revisionsFolder); err != nil {
		return fmt.Errorf("remove %s/%s: %w", s.path, revisionsFolder, err)
	}
	return nil
}
