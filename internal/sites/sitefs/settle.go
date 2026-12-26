package sitefs

import (
	"errors"
	"fmt"
	"io"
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
	// copyName is where a copy waits before it gets its name.
	copyName = tmpPrefix + "copy"
	// historyName lists the last versions that were live, one id a line, the
	// newest last. It is kept without revisions too.
	historyName    = ".history"
	maxHistory     = 50
	maxHistoryFile = 64 << 10
)

// Settled is what a settling did, also one that failed on the way.
type Settled struct {
	Removed    []string // revisions removed
	Unfinished string   // as Response.Unfinished
}

// settleStep runs as each step begins and between the parts of one. Tests
// replace it to stop a run there.
var settleStep = func(string) error { return nil }

// settling is one run of settle.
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
}

// settleSteps is the order that lets a run be stopped anywhere and repeated.
// Until aside the version replaced stays whole: it serves the assets of open
// pages, may be made live again, and a repeat can make anew what the steps
// before made of it. From aside on nothing needs it any more.
var settleSteps = []struct {
	name string
	run  func(*settling) error
}{
	{"begin", (*settling).begin},
	{"forget", (*settling).forget},
	{"history", (*settling).history},
	{"manifest", (*settling).writeRevision},
	{"promote", (*settling).promote},
	{"move", (*settling).move},
	{"assets", (*settling).buildAssets},
	{"sync", (*settling).sync},
	{"aside", (*settling).aside},
	{"link", (*settling).link},
	{"old", (*settling).removeOld},
	{"mark", (*settling).mark},
	{"trim", (*settling).trim},
	{"expire", (*settling).expire},
}

// settle follows a switch of versions. It turns the version replaced into a
// revision, or with keep 0 only into the assets open pages may still ask for,
// and ends the sharing of files with the live version. Then it removes the
// revisions past keep and what is too old. It may be stopped at any point and
// run again; without anything to do it changes nothing. A site without a live
// version is left as it is, as its other versions are all it has.
//
// The caller holds the lock of the account: every temporary name of the site
// is taken for a leftover.
func settle(home *os.Root, domain string, keep int, now time.Time) (*Settled, error) {
	if keep < 0 {
		return nil, fmt.Errorf("cannot keep %d revisions", keep)
	}
	s, err := openSite(home, domain)
	if err != nil {
		return nil, err
	}
	defer s.close()
	if !s.current.exists {
		return &Settled{}, nil
	}
	r := &settling{s: s, keep: keep, now: now}
	defer r.close()
	if s.previous.present && !s.previous.managed && s.previous.id != s.current.id {
		r.old = s.previous.id
		if r.folder, err = openFolder(s.releases, r.old, s.path+"/releases/"+r.old); err != nil {
			return nil, err
		}
	}
	for _, step := range settleSteps {
		err := settleStep(step.name)
		if err == nil {
			err = step.run(r)
		}
		if err != nil {
			err = fmt.Errorf("settle %s, step %s: %w", s.path, step.name, err)
			return &Settled{Removed: r.removed, Unfinished: cut(err.Error(), MaxUnfinishedBytes)}, err
		}
	}
	return &Settled{Removed: r.removed}, nil
}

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
	s := r.s
	if err := s.clearTempLinks(); err != nil {
		return err
	}
	if err := s.openRevisions(); err != nil {
		return err
	}
	if err := removeFile(s.dir, tmpPrefix+historyName); err != nil {
		return err
	}
	if err := s.clearReleases(false); err != nil {
		return err
	}
	if s.revisions != nil {
		err := removeNames(s.revisions, func(e fs.DirEntry) bool {
			id, ok := strings.CutPrefix(e.Name(), tmpPrefix)
			id, manifest := strings.CutSuffix(id, manifestSuffix)
			return ok && manifest && ValidReleaseID(id)
		})
		if err != nil {
			return err
		}
	}
	assets, err := openFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil {
		return err
	}
	if assets != nil {
		defer assets.Close() //nolint:errcheck // the removal through it is checked
	}
	for _, dir := range []*os.Root{s.objects, assets} {
		if dir == nil {
			continue
		}
		if err := removeFile(dir, copyName); err != nil {
			return err
		}
	}
	return syncDirectory(s.dir, ".")
}

// clearReleases removes the temporary names of the folder of versions and,
// with orphans, the files beside a version that is gone.
func (s *site) clearReleases(orphans bool) error {
	return removeNames(s.releases, func(e fs.DirEntry) bool {
		id, tmp := strings.CutPrefix(e.Name(), tmpPrefix)
		id, settings := strings.CutSuffix(id, ".toml")
		id, manifest := strings.CutSuffix(id, manifestSuffix)
		switch {
		case !ValidReleaseID(id) || settings && manifest:
			return false
		case tmp:
			return true
		case !orphans || !settings && !manifest || e.IsDir() || id == s.current.id:
			return false
		}
		_, err := s.releases.Lstat(id)
		return errors.Is(err, fs.ErrNotExist)
	})
}

// removeNames removes the entries of dir that doomed picks.
func removeNames(dir *os.Root, doomed func(fs.DirEntry) bool) error {
	var names []string
	err := visitFolder(dir, ".", maxScanned, func(e fs.DirEntry) error {
		if doomed(e) {
			names = append(names, e.Name())
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := dir.RemoveAll(name); err != nil {
			return fmt.Errorf("remove %s: %w", name, err)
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
	if err := removeFile(r.s.revisions, r.s.current.id+manifestSuffix); err != nil {
		return err
	}
	return syncDirectory(r.s.revisions, ".")
}

func (r *settling) history() error {
	if r.old == "" {
		return nil
	}
	return r.s.remember(r.old)
}

// remember notes that version id was live.
func (s *site) remember(id string) error {
	ids, err := s.readHistory()
	if err != nil {
		return err
	}
	if len(ids) > 0 && ids[len(ids)-1] == id {
		return nil
	}
	ids = append(slices.DeleteFunc(ids, func(was string) bool { return was == id }), id)
	ids = ids[max(0, len(ids)-maxHistory):]
	tmp := tmpPrefix + historyName
	if err := removeFile(s.dir, tmp); err != nil {
		return err
	}
	if err := writeSynced(s.dir, tmp, []byte(strings.Join(ids, "\n")+"\n")); err != nil {
		return errors.Join(fmt.Errorf("write %s/%s: %w", s.path, historyName, err), removeFile(s.dir, tmp))
	}
	if err := s.dir.Rename(tmp, historyName); err != nil {
		return fmt.Errorf("replace %s/%s: %w", s.path, historyName, err)
	}
	return syncDirectory(s.dir, ".")
}

// readHistory returns the ids of the history, the newest last. Lines that are
// no ids are the customer's and count for nothing.
func (s *site) readHistory() ([]string, error) {
	if s.dir == nil {
		return nil, nil
	}
	shown := s.path + "/" + historyName
	info, err := s.dir.Lstat(historyName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", shown, err)
	}
	if !info.Mode().IsRegular() {
		return nil, notAFile(shown)
	}
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	f, err := s.dir.OpenFile(historyName, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", shown, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	raw, err := io.ReadAll(io.LimitReader(f, maxHistoryFile))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", shown, err)
	}
	ids := slices.DeleteFunc(strings.Split(string(raw), "\n"), func(id string) bool { return !ValidReleaseID(id) })
	return ids[max(0, len(ids)-maxHistory):], nil
}

// wasLive reports whether version id is among the last ones that were live
// and then replaced.
func (s *site) wasLive(id string) (bool, error) {
	ids, err := s.readHistory()
	return slices.Contains(ids, id), err
}

// node identifies a file whatever its name.
type node struct{ dev, ino uint64 }

func nodeOf(info fs.FileInfo) (node, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return node{}, errors.New("the system does not tell files apart")
	}
	return node{uint64(st.Dev), st.Ino}, nil // #nosec G115 -- only compared, never used as a number
}

// liveVersion is what the live version holds right now.
type liveVersion struct {
	folder *os.Root
	files  map[string]fs.FileInfo
	dirs   []string
	nodes  map[node]bool
	// keys are the keys of its files, only when revisions are kept.
	keys map[string]string
}

// readLive looks at the live version again, as the customer may change it at
// any time.
func (r *settling) readLive() error {
	if r.live != nil {
		_ = r.live.folder.Close() // read-only
		r.live = nil
	}
	s := r.s
	id := s.current.id
	folder, err := openFolder(s.releases, id, s.path+"/releases/"+id)
	if err != nil {
		return err
	}
	if folder == nil {
		return releaseMissing(id)
	}
	l := &liveVersion{folder: folder, nodes: map[node]bool{}}
	r.live = l
	if l.files, l.dirs, err = regularFiles(folder); err != nil {
		return err
	}
	for _, info := range l.files {
		n, err := nodeOf(info)
		if err != nil {
			return err
		}
		l.nodes[n] = true
	}
	if r.keep == 0 {
		return nil
	}
	m, err := s.liveManifest(folder)
	if err != nil {
		return err
	}
	l.readKeys(m)
	return nil
}

// liveManifest returns the list of files of the live version, in folder. A
// version made without one, or one whose list is damaged, gets a new one.
func (s *site) liveManifest(folder *os.Root) (*Manifest, error) {
	id := s.current.id
	name := id + manifestSuffix
	m, err := readManifest(s.releases, name, id)
	if err == nil {
		return m, nil
	}
	if m, err = scanManifest(folder, nil); err != nil {
		return nil, err
	}
	if err := s.describe(m, id); err != nil {
		return nil, err
	}
	return m, writeManifest(s.releases, name, m)
}

// describe fills in what the folder of version id does not hold.
func (s *site) describe(m *Manifest, id string) error {
	info, err := s.releases.Lstat(id)
	if err != nil {
		return fmt.Errorf("inspect version %s: %w", id, err)
	}
	m.ID, m.Created = id, info.ModTime().UTC()
	if m.Config, err = s.settings(id); err != nil {
		return err
	}
	if len(m.Config) > maxSettingsBytes {
		// The customer's own edit; no manifest can hold it.
		m.Config, m.Incomplete = nil, true
	}
	return nil
}

// readKeys takes the keys from the manifest m. A file changed after the
// version was made no longer is what m says and is read; one that cannot be
// read gets no key, so nothing relies on it. An upload of the same size that
// keeps an older time is not noticed until the next publish.
func (l *liveVersion) readKeys(m *Manifest) {
	known := make(map[string]ManifestEntry, len(m.Entries))
	for _, e := range m.Entries {
		known[e.Path] = e
	}
	l.keys = make(map[string]string, len(l.files))
	for p, info := range l.files {
		if e := known[p]; e.Key != "" && e.Size == info.Size() && !info.ModTime().After(m.Created) {
			l.keys[p] = e.Key
		} else if key, err := fileKey(l.folder, p, info); err == nil {
			l.keys[p] = key
		}
	}
}

// regularFiles lists the files of v by path, and its folders, parents first
// and v itself as ".". Names no manifest can hold are left out.
func regularFiles(v *os.Root) (map[string]fs.FileInfo, []string, error) {
	files := map[string]fs.FileInfo{}
	dirs := []string{"."}
	left := MaxEntries
	for i := 0; i < len(dirs); i++ {
		parent := dirs[i]
		if parent == "." {
			parent = ""
		}
		err := visitFolder(v, dirs[i], left, func(e fs.DirEntry) error {
			left--
			p := join(parent, e.Name())
			if clean, err := cleanPath(p); err != nil || clean != p {
				return nil //nolint:nilerr // left out, as in scanManifest
			}
			if e.IsDir() {
				dirs = append(dirs, p)
				return nil
			}
			if !e.Type().IsRegular() {
				return nil
			}
			info, err := e.Info()
			if err != nil {
				return fmt.Errorf("inspect %s: %w", p, err)
			}
			files[p] = info
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	return files, dirs, nil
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
// changes the customer made since it was published are in it. A manifest a
// stopped run left stays. One that is gone or damaged is made again, as the
// version is still whole.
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
	m, err := readManifest(s.revisions, name, r.old)
	if err == nil {
		r.manifest = m
		return nil
	}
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
	if m, err = scanManifest(r.folder, known); err != nil {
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
		if err := removeFile(r.s.objects, key); err != nil {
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
		// version replaced has the last good copy then.
		key, err := keyAs(s.objects, e.Key, e.Path, there)
		if err == nil && key == e.Key {
			return nil
		}
	default:
		if err := s.objects.RemoveAll(e.Key); err != nil {
			return fmt.Errorf("remove broken object %s: %w", e.Key, err)
		}
	}
	dir := revisionsFolder + "/" + objectsFolder
	return r.linkFile("releases/"+r.old+"/"+e.Path, dir, dir+"/"+e.Key, info)
}

// linkFile makes to a second name of file from, which info describes, or a
// copy when it may not have one or is a live file. Both are paths in the
// folder of the site. The new file waits in dir, so to is replaced whole or
// not at all.
func (r *settling) linkFile(from, dir, to string, info fs.FileInfo) error {
	site := r.s.dir
	tmp := dir + "/" + copyName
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
	if err := syncFile(site, tmp); err != nil {
		return errors.Join(err, removeFile(site, tmp))
	}
	if err := site.Rename(tmp, to); err != nil {
		return errors.Join(err, removeFile(site, tmp))
	}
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
	_, err = linkOrCopy(r.s.dir, from, to, src, nil, r.now)
	return err
}

func syncFile(dir *os.Root, name string) error {
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("sync %s: %w", name, err)
	}
	return nil
}

// sync puts on disk what replaces the old version before that one goes: the
// objects, and the files an extraction wrote and did not sync.
func (r *settling) sync() error {
	if r.folder == nil {
		return nil
	}
	if r.live == nil {
		if err := r.readLive(); err != nil {
			return err
		}
	}
	for p, info := range r.live.files {
		old, err := lstatFile(r.folder, p)
		if err != nil {
			return err
		}
		if old != nil && os.SameFile(old, info) {
			continue
		}
		err = syncFile(r.live.folder, p)
		// The customer removed it or took the right to read it meanwhile,
		// which is no reason to keep the old version.
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return err
		}
	}
	for _, d := range slices.Backward(r.live.dirs) {
		if err := syncDirectory(r.live.folder, d); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("sync live folder %s: %w", d, err)
		}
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

// aside takes the version replaced out of the versions while previous still
// says it was one. Once previous leads elsewhere, a folder of that name can
// only be a candidate.
func (r *settling) aside() error {
	if r.folder == nil {
		return nil
	}
	tmp := tmpPrefix + r.old
	if err := r.s.releases.RemoveAll(tmp); err != nil {
		return fmt.Errorf("remove leftover %s: %w", tmp, err)
	}
	if err := r.s.releases.Rename(r.old, tmp); err != nil {
		return fmt.Errorf("set version %s aside: %w", r.old, err)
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

// removeOld removes the version set aside, files beside versions that are
// gone, and all assets but those previous leads to.
func (r *settling) removeOld() error {
	if err := r.s.clearReleases(true); err != nil {
		return err
	}
	if err := settleStep("old assets"); err != nil {
		return err
	}
	keep := ""
	if r.s.keptAssets.present {
		keep = r.s.keptAssets.id
	}
	return r.s.removeAssets(keep)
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
		if err := settleStep("trim revision"); err != nil {
			return err
		}
		if err := removeFile(s.revisions, list[i].ID+manifestSuffix); err != nil {
			return err
		}
		r.removed = append(r.removed, list[i].ID)
	}
	// A manifest that came back after a crash would miss its objects.
	if err := syncDirectory(s.revisions, "."); err != nil {
		return err
	}
	if err := settleStep("trim objects"); err != nil {
		return err
	}
	if _, _, err := s.collectObjects(); err != nil {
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
			if err := s.removeAssets(""); err != nil {
				return err
			}
		}
	}
	c, err := s.scan()
	if err != nil {
		return err
	}
	for _, v := range slices.Backward(c.versions) {
		if v.name == s.current.id || v.name == s.previous.id || !v.made.Before(r.now.Add(-candidateAge)) {
			continue
		}
		if err := settleStep("expire candidate"); err != nil {
			return err
		}
		if err := s.removeVersion(v.name); err != nil {
			return err
		}
	}
	return s.clearReleases(true)
}
