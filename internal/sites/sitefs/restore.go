package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// maxRestoredBytes bounds the files of a restored version. Tests lower it.
var maxRestoredBytes = MaxExtractedBytes

// restoring is one run of restore.
type restoring struct {
	s      *site
	id     string
	accept bool
	now    time.Time
	note   func(error) // takes what the restore goes on without
	// leftover says that the folder of the version is there and is to be
	// replaced.
	leftover bool
	// live are the files of the live version by path, and from its folder.
	live map[string]fs.FileInfo
	from string
	// passing are the files, by path, of the folders of ours that go by the
	// end of the settling: the leftover this version replaces and the assets
	// kept for open pages.
	passing []map[string]fs.FileInfo
	// left is how many bytes the files may still have.
	left uint64

	manifest *Manifest // of the version as it will be
	files    []verified
	x        Extracted
}

// verified is a file whose content was checked.
type verified struct {
	entry ManifestEntry // what it holds, and where it goes
	from  string        // its path in the folder of the site
	info  fs.FileInfo
	// changed is when anything about it last changed. Unlike the time of
	// its content the customer cannot set it back.
	changed unix.Timespec
}

// restore builds releases/<id> again, with its settings file and manifest,
// from the revision of that version, so it can be made live. It takes each
// file from the objects or from the live version, as a link where it can, so
// the caller must settle after the switch. It changes nothing else, and after
// an error nothing at all, but for temporary names and a leftover it had begun
// to replace.
//
// Content that is gone is refused with CodeRevisionIncomplete, and so is a
// revision marked incomplete: it may lack what no manifest can list, and then
// the refusal names no files. With accept a file that is gone is taken as the
// live version has it, or left out when that one has none.
//
// The folder is returned as it is when it is live or not settled yet, or when
// there is no revision to build it from. Any other folder of that name may
// share files with the live version that were edited since, so it is
// replaced.
//
// note takes what the restore went on without.
//
// The caller holds the lock of the account: every temporary name of the
// version is taken for a leftover.
func restore(home *os.Root, domain, id string, accept bool, now time.Time, note func(error)) (*Extracted, error) {
	if err := CheckSite(domain, id); err != nil {
		return nil, err
	}
	s, err := openSiteOf(home, domain, true)
	if err != nil {
		return nil, err
	}
	defer s.close()
	if s.badAssets != nil {
		return nil, s.badAssets
	}
	exists, err := s.version(id)
	if err != nil {
		return nil, err
	}
	folder := s.path + "/releases/" + id
	if l := s.links(); exists && (id == l.Current || id == l.Previous) {
		return countRestored(home, folder)
	}
	m, err := s.revisionToRestore(id)
	switch {
	case err != nil:
		return nil, err
	case m == nil && exists:
		return countRestored(home, folder)
	case m == nil:
		return nil, releaseMissing(id)
	}
	r := &restoring{s: s, id: id, accept: accept, now: now, note: note, leftover: exists, left: maxRestoredBytes}
	if err := settleStep("restore clear"); err != nil {
		return nil, err
	}
	if err := r.clear(); err != nil {
		return nil, err
	}
	if err := r.readFolders(); err != nil {
		return nil, err
	}
	if err := r.verify(m); err != nil {
		return nil, err
	}
	if err := settleStep("restore build"); err != nil {
		return nil, err
	}
	if err := r.write(home); err != nil {
		return nil, err
	}
	return &r.x, nil
}

// countRestored counts a version that is taken as it is.
func countRestored(home *os.Root, folder string) (*Extracted, error) {
	t, err := countFolder(home, folder)
	if err != nil {
		return nil, err
	}
	return &Extracted{Files: t.files, Bytes: t.bytes, HTMLFiles: t.html}, nil
}

// revisionToRestore reads the manifest of revision id, nil without one.
func (s *site) revisionToRestore(id string) (*Manifest, error) {
	if err := s.openRevisions(); err != nil || s.revisions == nil {
		return nil, err
	}
	m, err := readManifest(s.revisions, id+manifestSuffix, id)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, revisionDamaged(id, err)
	}
	return m, nil
}

// revisionDamaged says that the manifest of version id cannot be used. What
// the version held is unknown then, so it is as good as gone. The cause is for
// the log.
func revisionDamaged(id string, cause error) error {
	refusal := refuse(CodeReleaseMissing, "The list of files of version %s on the server is damaged, so it cannot be brought back.", quote(id))
	return fmt.Errorf("%w: %w", refusal, cause)
}

// clear removes what a killed run left under the temporary names of the
// version. It goes before the files are verified: these names can be second
// names of them, and losing one counts as a change of the file.
func (r *restoring) clear() error {
	if r.s.releases == nil {
		return nil
	}
	for _, suffix := range []string{"", ".toml", manifestSuffix} {
		if err := r.s.removeFolder(tmpPrefix + r.id + suffix); err != nil {
			return fmt.Errorf("remove leftover of version %s: %w", r.id, err)
		}
	}
	return nil
}

// readFolders lists the live version and the folders in passing.
func (r *restoring) readFolders() error {
	s := r.s
	if r.leftover {
		r.pass(s.releases, r.id, s.path+"/releases/"+r.id)
	}
	if !s.current.exists {
		// The assets go only when a version is replaced.
		return nil
	}
	r.from = "releases/" + s.current.id
	var err error
	if r.live, err = filesIn(s.releases, s.current.id, s.path+"/"+r.from); err != nil {
		return err
	}
	if !s.keptAssets.exists {
		return nil
	}
	shown := s.path + "/" + assetsFolder
	assets, err := openFolder(s.dir, assetsFolder, shown)
	if err != nil || assets == nil {
		return err
	}
	defer assets.Close() //nolint:errcheck // read-only
	r.pass(assets, s.keptAssets.id, shown+"/"+s.keptAssets.id)
	return nil
}

// pass notes the files of a folder in passing. One that cannot be listed counts
// as having no names of ours: a file with a name there is then copied instead
// of linked, which is always right.
func (r *restoring) pass(parent *os.Root, name, shown string) {
	files, err := filesIn(parent, name, shown)
	if err != nil {
		r.note(fmt.Errorf("list %s: %w", shown, err))
		return
	}
	r.passing = append(r.passing, files)
}

// filesIn lists the files of folder parent/name by path. It follows no links,
// so no file is listed under a folder that only leads to it.
func filesIn(parent *os.Root, name, shown string) (map[string]fs.FileInfo, error) {
	folder, err := openFolder(parent, name, shown)
	if err != nil || folder == nil {
		return nil, err
	}
	defer folder.Close() //nolint:errcheck // read-only
	files, _, err := regularFiles(folder)
	return files, err
}

// verify finds and reads every file of the manifest m, and writes nothing.
func (r *restoring) verify(m *Manifest) error {
	r.manifest = &Manifest{Format: manifestFormat, ID: r.id, Created: r.now.UTC(), Config: m.Config}
	folders := map[string]bool{".": true}
	refusal := Error{Code: CodeRevisionIncomplete}
	for _, e := range m.Entries {
		if !folders[path.Dir(e.Path)] {
			return revisionDamaged(r.id, fmt.Errorf("%s is in no folder", quote(e.Path)))
		}
		if e.Key == "" {
			folders[e.Path] = e.Dir
			r.manifest.Entries = append(r.manifest.Entries, e)
			continue
		}
		f, err := r.find(e)
		if err != nil {
			return err
		}
		if f == nil && !r.accept {
			refusal.Count++
			if len(refusal.Paths) < maxErrorPaths {
				refusal.Paths = append(refusal.Paths, e.Path)
			}
		}
		if f == nil {
			continue
		}
		r.files = append(r.files, *f)
		r.manifest.Entries = append(r.manifest.Entries, f.entry)
		r.x.Files++
		r.x.Bytes += uint64(f.entry.Size) // #nosec G115 -- a file size is never negative
		if r.x.HTMLFiles < 2 && isHTML(e.Path) {
			r.x.HTMLFiles++
		}
	}
	switch {
	case refusal.Count == 0 && (r.accept || !m.Incomplete):
		return nil
	case refusal.Count == 0:
		refusal.Message = fmt.Sprintf("The version %s cannot be brought back exactly. Something it had could not be kept.", quote(r.id))
	default:
		refusal.Message = fmt.Sprintf("The version %s cannot be brought back exactly. Files changed or deleted since then: %s.",
			quote(r.id), formatCount(uint64(refusal.Count))) // #nosec G115 -- counted up from 0
	}
	return &refusal
}

// find returns a file with the content of e, or with accept the live file at
// its path. It returns nil when there is none. What it reads must fit in left.
// An object and the live file read in its place are one file of the version,
// so they count once, with the larger size.
func (r *restoring) find(e ManifestEntry) (*verified, error) {
	var read int64
	defer func() { r.left -= uint64(read) }() // #nosec G115 -- sizes checked against left
	if r.s.objects != nil {
		info, err := lstatFile(r.s.objects, e.Key)
		if err != nil {
			return nil, err
		}
		if info != nil && info.Size() == e.Size {
			if !fitsBytes(e.Size, r.left) {
				return nil, tooLarge(Limits{ExtractedBytes: maxRestoredBytes})
			}
			read = e.Size
			f, err := r.read(revisionsFolder+"/"+objectsFolder+"/"+e.Key, e.Path, info)
			if err != nil && !unusable(err) {
				return nil, err
			}
			if err == nil && f.entry.Key == e.Key {
				return f, nil
			}
		}
	}
	info := r.live[e.Path]
	if info == nil || info.Size() != e.Size && !r.accept {
		return nil, nil
	}
	if !fitsBytes(info.Size(), r.left) {
		return nil, tooLarge(Limits{ExtractedBytes: maxRestoredBytes})
	}
	read = max(read, info.Size())
	f, err := r.read(r.from+"/"+e.Path, e.Path, info)
	switch {
	case err == nil && (r.accept || f.entry.Key == e.Key):
		return f, nil
	case err == nil, errors.Is(err, fs.ErrNotExist), !r.accept && unusable(err):
		return nil, nil
	case errors.Is(err, fs.ErrPermission):
		// The customer accepted to go without files that are gone, and
		// this one is there.
		return nil, refuse(CodePathConflict, "%s in the live version cannot be read; correct its permissions or delete it, and try again.", quote(e.Path))
	}
	return nil, meanwhile(e.Path, err)
}

// unusable reports whether err, from reading a file, is about what the
// customer did to it. Any other failure says nothing about its content.
func unusable(err error) bool {
	var changed *Error
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fs.ErrPermission) || errors.As(err, &changed)
}

// meanwhile makes a failure of the refusal of a file that changed while it
// was used: that one speaks of an upload, and a repeat finds the file as it
// is by then.
func meanwhile(name string, err error) error {
	var changed *Error
	if errors.As(err, &changed) && changed.Code == CodeChecksumMismatch {
		return fmt.Errorf("%s changed while the version was built", name)
	}
	return err
}

// read reads the file at from, which info describes, as file p of a version.
func (r *restoring) read(from, p string, info fs.FileInfo) (*verified, error) {
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	f, err := r.s.dir.OpenFile(from, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", from, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	// Before the content is read, so a change during that shows too.
	changed, err := lastChange(f)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", from, err)
	}
	if !os.SameFile(info, opened) {
		return nil, baseChanged()
	}
	key, err := keyAs(r.s.dir, from, p, info)
	if err != nil {
		return nil, err
	}
	return &verified{entry: ManifestEntry{Path: p, Size: info.Size(), Key: key}, from: from, info: info, changed: changed}, nil
}

// lastChange is when the content, mode or names of f last changed.
func lastChange(f *os.File) (unix.Timespec, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil { // #nosec G115 -- open descriptors fit in an int
		return unix.Timespec{}, fmt.Errorf("inspect %s: %w", f.Name(), err)
	}
	return st.Ctim, nil
}

// write makes the version from the verified files, or leaves nothing of it.
func (r *restoring) write(home *os.Root) error {
	s := r.s
	var created []string
	if s.releases == nil {
		created = append(created, s.path+"/releases")
		var err error
		if s.releases, err = makeFolder(s.dir, "releases", s.path+"/releases"); err != nil {
			return discard(home, nil, created, r.id, keptFiles{}, err)
		}
	}
	if err := s.settingsConflict(r.id); err != nil {
		return err
	}
	err := r.build()
	if err == nil {
		err = r.place()
	}
	if err != nil {
		// A leftover still there keeps the files beside it.
		ours := !r.leftover
		return discard(home, s.releases, created, r.id, keptFiles{settings: ours, manifest: ours}, err)
	}
	return nil
}

// build makes the version under its temporary name, and its settings file.
func (r *restoring) build() error {
	releases := r.s.releases
	tmp := tmpPrefix + r.id
	made := map[string]bool{}
	if err := makeFolders(releases, tmp, made); err != nil {
		return err
	}
	v, err := openFolder(releases, tmp, r.s.path+"/releases/"+tmp)
	if err != nil {
		return err
	}
	if v == nil {
		return fmt.Errorf("version %s was removed while it was built", r.id)
	}
	defer v.Close() //nolint:errcheck // every write through it is checked
	for _, e := range r.manifest.Entries {
		if e.Dir {
			if err := makeFolders(releases, tmp+"/"+e.Path, made); err != nil {
				return err
			}
		}
	}
	for i := range r.files {
		if err := settleStep("restore file"); err != nil {
			return err
		}
		if err := r.take(&r.files[i], "releases/"+tmp+"/"+r.files[i].entry.Path); err != nil {
			return err
		}
	}
	// Links last, so nothing is written through one. They are made as the
	// site had them, also one that leads nowhere.
	for _, e := range r.manifest.Entries {
		if e.Target == "" {
			continue
		}
		if err := makeLink(v, e.Target, e.Path); err != nil {
			return fmt.Errorf("create link %s: %w", e.Path, err)
		}
	}
	if err := settleStep("restore sync"); err != nil {
		return err
	}
	for d := range made {
		if err := releases.Chtimes(d, r.now, r.now); err != nil {
			return fmt.Errorf("set time of %s: %w", d, err)
		}
		if err := syncDirectory(releases, d); err != nil {
			return fmt.Errorf("sync %s: %w", d, err)
		}
	}
	if r.manifest.Config == nil {
		return nil
	}
	if err := writeSynced(releases, tmp+".toml", r.manifest.Config); err != nil {
		return fmt.Errorf("write settings file: %w", err)
	}
	return nil
}

// take makes to, a path in the folder of the site, from the verified file f.
func (r *restoring) take(f *verified, to string) error {
	site, name := r.s.dir, f.entry.Path
	src, err := referenceFile(site, f.from, f.entry.Size)
	if err != nil {
		return meanwhile(name, err)
	}
	defer src.Close() //nolint:errcheck // read-only
	before, err := src.Stat()
	if err != nil {
		return fmt.Errorf("inspect %s: %w", f.from, err)
	}
	changed, err := lastChange(src)
	if err != nil {
		return err
	}
	if !os.SameFile(f.info, before) || changed != f.changed {
		return meanwhile(name, baseChanged())
	}
	linked, err := linkOrCopy(site, f.from, to, src, f.entry.Size, r.names(f), nil, r.now)
	if err != nil {
		return meanwhile(name, err)
	}
	if linked {
		same, err := unchanged(src, before)
		if err == nil && !same {
			err = meanwhile(name, baseChanged())
		}
		return err
	}
	// The copy read the file once more, so the check of the first reading
	// says nothing about it.
	made, err := site.Lstat(to)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", to, err)
	}
	key, err := keyAs(site, to, name, made)
	if err == nil && key != f.entry.Key {
		err = baseChanged()
	}
	if err != nil {
		return meanwhile(name, err)
	}
	return syncFile(site, to)
}

// names counts the names of f that are ours: its own and those in passing. Any
// other name is the customer's, who may write to it at any time.
func (r *restoring) names(f *verified) uint64 {
	n := uint64(1)
	for _, files := range r.passing {
		if info := files[f.entry.Path]; info != nil && os.SameFile(info, f.info) {
			n++
		}
	}
	return n
}

// place gives the version its name, in the place of a leftover. The manifest
// comes first, as it is the last thing that needs space.
func (r *restoring) place() error {
	releases := r.s.releases
	tmp := tmpPrefix + r.id
	if err := settleStep("restore manifest"); err != nil {
		return err
	}
	if err := writeManifest(releases, r.id+manifestSuffix, r.manifest); err != nil {
		return err
	}
	if r.leftover {
		// Set aside first, so a run killed here leaves no version with
		// files missing. Settling removes this name.
		aside := tmp + manifestSuffix
		if err := settleStep("restore aside"); err != nil {
			return err
		}
		if err := rename(releases, r.id, aside); err != nil {
			return fmt.Errorf("set version %s aside: %w", r.id, err)
		}
		r.leftover = false
		if err := settleStep("restore leftover"); err != nil {
			return err
		}
		if err := r.s.removeFolder(aside); err != nil {
			return fmt.Errorf("remove leftover of version %s: %w", r.id, err)
		}
	}
	if err := settleStep("restore settings"); err != nil {
		return err
	}
	if err := r.s.removeSettings(r.id); err != nil {
		return err
	}
	if r.manifest.Config != nil {
		if err := rename(releases, tmp+".toml", r.id+".toml"); err != nil {
			return fmt.Errorf("move settings file into place: %w", err)
		}
	}
	if err := settleStep("restore place"); err != nil {
		return err
	}
	if err := rename(releases, tmp, r.id); err != nil {
		return fmt.Errorf("move version into place: %w", err)
	}
	return nil
}
