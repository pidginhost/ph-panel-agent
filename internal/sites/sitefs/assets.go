package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// assetsFolder holds, for pages opened before the last switch, the hashed
// assets of the version before that the live one lacks, as assets/<id>.
const assetsFolder = "assets"

// readyAssets is how previous names assets/<id> while version id is not
// settled yet. The way there is the same, so open pages load, and the other
// spelling keeps telling that the version was replaced: with "assets/<id>" its
// folder would pass for one built anew to go back to.
const readyAssets = "./" + assetsFolder + "/"

// leadToVersion makes previous name the folder of a version replaced again,
// before the assets it leads to are made anew or removed.
func (s *site) leadToVersion() error {
	if !s.previous.ready || !s.previous.exists {
		return nil
	}
	if _, err := s.clearTempLinks(); err != nil {
		return err
	}
	if err := s.point(linkPrevious, s.previous.id); err != nil {
		return err
	}
	s.previous.ready = false
	return syncDirectory(s.dir, ".")
}

// hashedAsset is staticBroadHash of the nginx provisioner. A test there
// compares the two.
var hashedAsset = regexp.MustCompile(`^/(?:(?:_next/static|_astro|_nuxt|_app/immutable)/.*[^/]\z|assets/(?:[^/]*/)*[^/]*-[A-Za-z0-9_-]{8}\.[A-Za-z0-9]+\z)`)

// HashedAsset reports whether nginx looks up path, relative to the version,
// in previous when the live version lacks it.
func HashedAsset(path string) bool { return hashedAsset.MatchString("/" + path) }

// hasAssets reports whether assets/<id> is there.
func (s *site) hasAssets(id string) (bool, error) {
	shown := s.path + "/" + assetsFolder
	assets, err := openFolder(s.dir, assetsFolder, shown)
	if err != nil || assets == nil {
		return false, err
	}
	defer assets.Close() //nolint:errcheck // read-only
	info, err := assets.Lstat(id)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect %s/%s: %w", shown, id, err)
	}
	if !info.IsDir() {
		return false, pathConflict(shown + "/" + id)
	}
	return true, nil
}

// removeAssets removes the assets of every version but the ones to keep. Other
// names in the folder are the customer's.
func (s *site) removeAssets(keep ...string) (int, error) {
	assets, err := openFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil || assets == nil {
		return 0, err
	}
	defer assets.Close() //nolint:errcheck // the removals through it are checked
	removed, err := clearAssets(assets)
	if err != nil {
		return removed, err
	}
	names, err := pickNames(assets, func(e fs.DirEntry) bool {
		return e.IsDir() && ValidReleaseID(e.Name()) && !slices.Contains(keep, e.Name())
	})
	if err != nil {
		return removed, err
	}
	for _, id := range names {
		if err := removeAssetsOf(assets, id); err != nil {
			return removed, err
		}
		removed++
	}
	if err := removeIfEmpty(s.dir, assetsFolder); err != nil {
		return removed, fmt.Errorf("remove %s/%s: %w", s.path, assetsFolder, err)
	}
	return removed, nil
}

// clearAssets removes the assets that a killed run was removing, and returns of
// how many versions.
func clearAssets(assets *os.Root) (int, error) {
	return removeNames(assets, func(e fs.DirEntry) bool {
		id, tmp := strings.CutPrefix(e.Name(), tmpPrefix)
		return tmp && e.IsDir() && ValidReleaseID(id)
	})
}

// removeAssetsOf removes assets/<id>. It is first renamed to its temporary
// name: half of it under its own would pass for the assets of open pages.
func removeAssetsOf(assets *os.Root, id string) error {
	tmp := tmpPrefix + id
	if err := removeTree(assets, tmp); err != nil {
		return fmt.Errorf("remove leftover %s: %w", tmp, err)
	}
	err := rename(assets, id, tmp)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case noRoomForLink(err):
		// A full account has to get rid of them all the same.
		tmp = id
	case err != nil:
		return fmt.Errorf("set assets of %s aside: %w", id, err)
	default:
		if err := syncDirectory(assets, "."); err != nil && !noRoomForLink(err) {
			return fmt.Errorf("sync kept assets: %w", err)
		}
	}
	if err := removeTree(assets, tmp); err != nil {
		return fmt.Errorf("remove assets of %s: %w", id, err)
	}
	return nil
}

// keepAssets is buildAssets that goes without them on a full quota. A revision
// is worth more than the assets of open pages, so only older assets make room
// for these: nothing leads to those any more.
func (r *settling) keepAssets() error {
	err := r.s.leadToVersion()
	if outOfQuota(err) {
		finished, lookErr := r.s.hasAssets(r.old)
		switch {
		case lookErr != nil:
			return lookErr
		case finished:
			// Those a stopped run made are still good.
			return nil
		case r.sparing:
			return err
		}
		// Undoing an adoption or a purge removed them.
		r.note(fmt.Errorf("no assets are kept for open pages: %w", err))
		return nil
	}
	if err != nil {
		return err
	}
	err = r.buildAssets()
	if r.sparing || !outOfQuota(err) {
		return err
	}
	if err := r.clearing(r.s.removeAssets()); err != nil {
		return err
	}
	if err = r.buildAssets(); !outOfQuota(err) {
		return err
	}
	r.note(fmt.Errorf("no assets are kept for open pages: %w", err))
	return r.clearing(r.s.removeAssets())
}

// buildAssets makes assets/<old>. The files are links to objects or to the
// version replaced, which stays whole, or copies of one on the volume. Without
// that version the assets were finished before it was set aside.
func (r *settling) buildAssets() error {
	if r.folder == nil {
		return nil
	}
	s := r.s
	if r.live == nil {
		if err := r.readLive(); err != nil {
			return err
		}
	}
	wanted, err := r.wantedAssets()
	if err != nil {
		return err
	}
	assets, err := openFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil {
		return err
	}
	if assets == nil {
		if len(wanted) == 0 {
			return nil
		}
		if assets, err = makeFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder); err != nil {
			return err
		}
	}
	defer assets.Close() //nolint:errcheck // every write through it is checked
	// Nothing leads here yet, so what a stopped run made is made anew. Only
	// copies take so long that it has to go on from there: made are the folders
	// and found the files that are there.
	made, found := map[string]bool{}, map[string]ManifestEntry{}
	if r.copiesAssets() && len(wanted) > 0 {
		err = r.findAssets(assets, wanted, made, found)
	} else {
		err = removeTree(assets, r.old)
	}
	if err != nil {
		return fmt.Errorf("remove unfinished assets: %w", err)
	}
	if len(wanted) == 0 {
		return nil
	}
	makeAsset := func(e ManifestEntry) error {
		if err := settleStep("assets file"); err != nil {
			return err
		}
		if err := makeFolders(assets, path.Dir(r.old+"/"+e.Path), made); err != nil {
			return err
		}
		if err := r.keepAsset(e); err != nil {
			return fmt.Errorf("keep asset %s: %w", e.Path, err)
		}
		return nil
	}
	err = r.together(func() error {
		for _, e := range wanted {
			if _, there := found[e.Path]; there {
				continue
			}
			if err := makeAsset(e); err != nil {
				return err
			}
		}
		// Last, so that every run makes some more, however slowly it reads.
		for _, e := range r.wrongAssets(assets, found) {
			// By now the customer can have put a folder there.
			if err := removeTree(assets, r.old+"/"+e.Path); err != nil {
				return fmt.Errorf("remove wrong asset %s: %w", e.Path, err)
			}
			if err := makeAsset(e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// The age of the folder says when open pages have had their time.
	if err := assets.Chtimes(r.old, r.now, r.now); err != nil {
		return fmt.Errorf("set time of kept assets: %w", err)
	}
	err = atOnce(slices.Collect(maps.Keys(made)), func(d string) error { return syncDirectory(assets, d) })
	if err != nil {
		return fmt.Errorf("sync kept assets: %w", err)
	}
	return syncDirectory(assets, ".")
}

// copiesAssets reports whether the assets are copied from the volume. A
// revision has them as objects to link to.
func (r *settling) copiesAssets() bool { return r.fetch != nil && r.manifest == nil }

// findAssets removes what a stopped run or the customer left in assets/<old>
// but the folders of the wanted files, noted in made, and the files that can be
// wanted ones, noted in found. Their content is not looked at.
func (r *settling) findAssets(assets *os.Root, wanted []ManifestEntry, made map[string]bool, found map[string]ManifestEntry) error {
	info, err := assets.Lstat(r.old)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case err != nil:
		return err
	case !info.IsDir():
		return removeTree(assets, r.old)
	}
	files, folders := map[string]ManifestEntry{}, map[string]bool{".": true}
	for _, e := range wanted {
		files[e.Path] = e
		for d := path.Dir(e.Path); !folders[d]; d = path.Dir(d) {
			folders[d] = true
		}
	}
	left := MaxEntries
	dirs := []string{"."}
	for i := 0; i < len(dirs); i++ {
		dir := path.Join(r.old, dirs[i])
		var others []string
		look := func(e fs.DirEntry) error {
			left--
			p := path.Join(dirs[i], e.Name())
			if e.IsDir() && folders[p] {
				dirs = append(dirs, p)
				return nil
			}
			if want, ok := files[p]; ok && e.Type().IsRegular() {
				info, err := e.Info()
				if err != nil {
					return err
				}
				if info.Size() == want.Size && linkable(info) {
					found[p] = want
					return nil
				}
			}
			others = append(others, e.Name())
			return nil
		}
		// The customer can have changed the mode.
		err := assets.Chmod(dir, 0o755)
		if err == nil {
			err = visitFolder(assets, dir, left, look)
		}
		if err != nil {
			// Too much of the customer's to look through, or it changes
			// meanwhile.
			clear(made)
			clear(found)
			return removeTree(assets, r.old)
		}
		made[dir] = true
		for _, name := range others {
			if err := removeTree(assets, dir+"/"+name); err != nil {
				return err
			}
		}
	}
	return nil
}

// wrongAssets returns those of the files found in assets/<old> that are not
// what the version on the volume holds.
func (r *settling) wrongAssets(assets *os.Root, found map[string]ManifestEntry) []ManifestEntry {
	var mu sync.Mutex
	var wrong []ManifestEntry
	// It cannot fail: what cannot be read is copied again, and that says why.
	_ = atOnce(slices.Collect(maps.Keys(found)), func(p string) error {
		if !r.holdsAsset(assets, found[p]) {
			mu.Lock()
			defer mu.Unlock()
			wrong = append(wrong, found[p])
		}
		return nil
	})
	return wrong
}

// holdsAsset reads file e in assets/<old> and reports whether it is e, with the
// right time and on disk: the customer can have written it anew. Without a
// revision nothing has the key of e, so the file on the volume is read too.
func (r *settling) holdsAsset(assets *os.Root, e ManifestEntry) bool {
	name := r.old + "/" + e.Path
	info, err := lstatFile(assets, name)
	if err != nil || info == nil || !linkable(info) {
		return false
	}
	from, err := lstatFile(r.folder, e.Path)
	if err != nil || from == nil {
		return false
	}
	want, err := fileKey(r.folder, e.Path, from)
	if err != nil {
		return false
	}
	key, err := keyAs(assets, name, e.Path, info)
	if err != nil || key != want {
		return false
	}
	if !info.ModTime().Equal(from.ModTime()) && assets.Chtimes(name, from.ModTime(), from.ModTime()) != nil {
		return false
	}
	return syncFile(assets, name) == nil
}

// wantedAssets lists the hashed assets of the version replaced that the live
// one lacks, with their keys when a revision is made of it.
func (r *settling) wantedAssets() ([]ManifestEntry, error) {
	files, _, err := regularFiles(r.folder)
	if err != nil {
		return nil, err
	}
	keys := map[string]string{}
	if r.manifest != nil {
		for _, e := range r.manifest.Entries {
			keys[e.Path] = e.Key
		}
	}
	var wanted []ManifestEntry
	for p, info := range files {
		if !HashedAsset(p) {
			continue
		}
		_, err := r.live.folder.Lstat(p)
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			wanted = append(wanted, ManifestEntry{Path: p, Size: info.Size(), Key: keys[p]})
		default:
			return nil, fmt.Errorf("inspect live %s: %w", p, err)
		}
	}
	return wanted, nil
}

// keepAsset gives e its name in assets/<old>. It is a link to the object if
// there is one, so it takes no space of its own.
func (r *settling) keepAsset(e ManifestEntry) error {
	s := r.s
	from := revisionsFolder + "/" + objectsFolder + "/" + e.Key
	var info fs.FileInfo
	var err error
	if e.Key != "" {
		if info, err = lstatFile(s.objects, e.Key); err != nil {
			return err
		}
	}
	if info == nil || info.Size() != e.Size {
		from = "releases/" + r.old + "/" + e.Path
		// The customer may have removed it meanwhile.
		if info, err = lstatFile(r.folder, e.Path); err != nil || info == nil {
			return err
		}
		if r.fetch != nil {
			return r.fetch(e, assetsFolder, assetsFolder+"/"+r.old+"/"+e.Path, info)
		}
	}
	return r.linkFile(from, assetsFolder, assetsFolder+"/"+r.old+"/"+e.Path, info)
}

// makeFolders creates folder name of dir with its parents, and notes in made
// which are there.
func makeFolders(dir *os.Root, name string, made map[string]bool) error {
	var missing []string
	for ; name != "." && !made[name]; name = path.Dir(name) {
		missing = append(missing, name)
	}
	for _, d := range slices.Backward(missing) {
		if err := makeDir(dir, d, 0o755); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
		// Whatever the umask of the worker.
		if err := dir.Chmod(d, 0o755); err != nil {
			return fmt.Errorf("set mode of %s: %w", d, err)
		}
		made[d] = true
	}
	return nil
}
