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

// restoring is one run of restore.
type restoring struct {
	s      *site
	id     string
	accept bool
	now    time.Time
	// leftover says that the folder of the version is there and is to be
	// replaced.
	leftover bool
	// live are the files of the live version by path, and from its folder.
	live map[string]fs.FileInfo
	from string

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
// an error nothing at all, but for a leftover it had begun to replace.
//
// Content that is gone is refused with CodeRevisionIncomplete. With accept
// such a file is taken as the live version has it, or left out when that one
// has none.
//
// The folder is returned as it is when it is live or not settled yet, or when
// there is no revision to build it from. Any other folder of that name may
// share files with the live version that were edited since, so it is
// replaced.
//
// The caller holds the lock of the account: every temporary name of the
// version is taken for a leftover.
func restore(home *os.Root, domain, id string, accept bool, now time.Time) (*Extracted, error) {
	if err := CheckSite(domain, id); err != nil {
		return nil, err
	}
	s, err := openSite(home, domain)
	if err != nil {
		return nil, err
	}
	defer s.close()
	exists, err := s.version(id)
	if err != nil {
		return nil, err
	}
	folder := s.path + "/releases/" + id
	if l := s.links(); exists && (id == l.Current || id == l.Previous) {
		return countVersion(home, folder)
	}
	m, err := s.revisionToRestore(id)
	switch {
	case err != nil:
		return nil, err
	case m == nil && exists:
		return countVersion(home, folder)
	case m == nil:
		return nil, releaseMissing(id)
	}
	r := &restoring{s: s, id: id, accept: accept, now: now, leftover: exists}
	if err := r.readLive(); err != nil {
		return nil, err
	}
	if err := r.verify(m); err != nil {
		return nil, err
	}
	if err := r.write(home); err != nil {
		return nil, err
	}
	return &r.x, nil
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
		return nil, revisionDamaged(id)
	}
	return m, nil
}

// revisionDamaged says that the manifest of version id cannot be used. What
// the version held is unknown then, so it is as good as gone.
func revisionDamaged(id string) error {
	return refuse(CodeReleaseMissing, "The list of files of version %s on the server is damaged, so it cannot be brought back.", quote(id))
}

func (r *restoring) readLive() error {
	s := r.s
	if !s.current.exists {
		return nil
	}
	r.from = "releases/" + s.current.id
	folder, err := openFolder(s.releases, s.current.id, s.path+"/"+r.from)
	if err != nil || folder == nil {
		return err
	}
	defer folder.Close() //nolint:errcheck // read-only
	// The list follows no links, so no file is in it under two folders.
	r.live, _, err = regularFiles(folder)
	return err
}

// verify finds and reads every file of the manifest m, and writes nothing.
func (r *restoring) verify(m *Manifest) error {
	r.manifest = &Manifest{Format: manifestFormat, ID: r.id, Created: r.now.UTC(), Config: m.Config}
	folders := map[string]bool{".": true}
	left := MaxExtractedBytes
	refusal := Error{Code: CodeRevisionIncomplete}
	for _, e := range m.Entries {
		if !folders[path.Dir(e.Path)] {
			return revisionDamaged(r.id)
		}
		if e.Key == "" {
			folders[e.Path] = e.Dir
			r.manifest.Entries = append(r.manifest.Entries, e)
			continue
		}
		// Bounds what is read, whatever the manifest claims.
		if !fitsBytes(e.Size, left) {
			return tooLarge(Limits{ExtractedBytes: MaxExtractedBytes})
		}
		left -= uint64(e.Size) // #nosec G115 -- size validated above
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
	}
	if refusal.Count > 0 {
		refusal.Message = fmt.Sprintf("The version %s cannot be brought back exactly. Files changed or deleted since then: %s.",
			quote(r.id), formatCount(uint64(refusal.Count))) // #nosec G115 -- counted up from 0
		return &refusal
	}
	return nil
}

// find returns a file with the content of e, or with accept the live file at
// its path. It returns nil when there is none.
func (r *restoring) find(e ManifestEntry) (*verified, error) {
	if r.s.objects != nil {
		info, err := lstatFile(r.s.objects, e.Key)
		if err != nil {
			return nil, err
		}
		if info != nil && info.Size() == e.Size {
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
	if !fitsBytes(info.Size(), MaxExtractedBytes-r.x.Bytes) {
		return nil, tooLarge(Limits{ExtractedBytes: MaxExtractedBytes})
	}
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
			return err
		}
	}
	if err := s.settingsConflict(r.id); err != nil {
		return err
	}
	for _, suffix := range []string{"", ".toml", manifestSuffix} {
		if err := s.releases.RemoveAll(tmpPrefix + r.id + suffix); err != nil {
			return fmt.Errorf("remove leftover of version %s: %w", r.id, err)
		}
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
		if err := v.Symlink(e.Target, e.Path); err != nil {
			return fmt.Errorf("create link %s: %w", e.Path, err)
		}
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

// names counts the names of f that are ours and go by the end of the
// settling: its own, the one among the assets kept for open pages, and the
// one in the leftover this version replaces. Any other name is the
// customer's, who may write to it at any time. The assets go only when a
// version is replaced.
func (r *restoring) names(f *verified) uint64 {
	others := []string{"releases/" + r.id}
	if r.s.current.exists && r.s.keptAssets.exists {
		others = append(others, assetsFolder+"/"+r.s.keptAssets.id)
	}
	n := uint64(1)
	for _, folder := range others {
		info, err := r.s.dir.Lstat(folder + "/" + f.entry.Path)
		if err == nil && os.SameFile(info, f.info) {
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
	if err := writeManifest(releases, r.id+manifestSuffix, r.manifest); err != nil {
		return err
	}
	if r.leftover {
		// Set aside first, so a run killed here leaves no version with
		// files missing. Settling removes this name.
		aside := tmp + manifestSuffix
		if err := releases.Rename(r.id, aside); err != nil {
			return fmt.Errorf("set version %s aside: %w", r.id, err)
		}
		r.leftover = false
		if err := releases.RemoveAll(aside); err != nil {
			return fmt.Errorf("remove leftover of version %s: %w", r.id, err)
		}
	}
	if err := r.s.removeSettings(r.id); err != nil {
		return err
	}
	if r.manifest.Config != nil {
		if err := releases.Rename(tmp+".toml", r.id+".toml"); err != nil {
			return fmt.Errorf("move settings file into place: %w", err)
		}
	}
	if err := releases.Rename(tmp, r.id); err != nil {
		return fmt.Errorf("move version into place: %w", err)
	}
	return nil
}
