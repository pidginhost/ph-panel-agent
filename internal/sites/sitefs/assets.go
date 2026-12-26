package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"syscall"
)

// assetsFolder holds, for pages opened before the last switch, the hashed
// assets of the version before that the live one lacks, as assets/<id>.
const assetsFolder = "assets"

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

// removeAssets removes the assets of every version but keep. Other names in
// the folder are the customer's.
func (s *site) removeAssets(keep string) error {
	assets, err := openFolder(s.dir, assetsFolder, s.path+"/"+assetsFolder)
	if err != nil || assets == nil {
		return err
	}
	defer assets.Close() //nolint:errcheck // the removals through it are checked
	err = removeNames(assets, func(e fs.DirEntry) bool {
		return e.IsDir() && ValidReleaseID(e.Name()) && e.Name() != keep
	})
	if err != nil {
		return err
	}
	if err := removeIfEmpty(s.dir, assetsFolder); err != nil {
		return fmt.Errorf("remove %s/%s: %w", s.path, assetsFolder, err)
	}
	return nil
}

// buildAssets makes assets/<old>. The files are links to objects, or to the
// version replaced, which stays whole: with another setting the repeat of a
// stopped run may still have to make a revision of it. Without that version
// the assets were finished before it was set aside.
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
	// Nothing leads here yet, so what a stopped run made is made anew.
	if err := assets.RemoveAll(r.old); err != nil {
		return fmt.Errorf("remove unfinished assets: %w", err)
	}
	if len(wanted) == 0 {
		return nil
	}
	made := map[string]bool{}
	for _, e := range wanted {
		if err := settleStep("assets file"); err != nil {
			return err
		}
		if err := makeFolders(assets, path.Dir(r.old+"/"+e.Path), made); err != nil {
			return err
		}
		if err := r.keepAsset(e); err != nil {
			return fmt.Errorf("keep asset %s: %w", e.Path, err)
		}
	}
	// The age of the folder says when open pages have had their time.
	if err := assets.Chtimes(r.old, r.now, r.now); err != nil {
		return fmt.Errorf("set time of kept assets: %w", err)
	}
	for d := range made {
		if err := syncDirectory(assets, d); err != nil {
			return fmt.Errorf("sync kept assets: %w", err)
		}
	}
	return syncDirectory(assets, ".")
}

// wantedAssets lists the hashed assets of the version replaced that the live
// one lacks. Those an earlier run moved to objects are only in its manifest.
func (r *settling) wantedAssets() ([]ManifestEntry, error) {
	m := r.manifest
	if m == nil && r.s.revisions != nil {
		if there, err := readManifest(r.s.revisions, r.old+manifestSuffix, r.old); err == nil {
			m = there
		}
	}
	var entries []ManifestEntry
	if m != nil {
		entries = m.Entries
	} else {
		files, _, err := regularFiles(r.folder)
		if err != nil {
			return nil, err
		}
		for p, info := range files {
			entries = append(entries, ManifestEntry{Path: p, Size: info.Size()})
		}
	}
	var wanted []ManifestEntry
	for _, e := range entries {
		if e.Dir || e.Target != "" || !HashedAsset(e.Path) {
			continue
		}
		_, err := r.live.folder.Lstat(e.Path)
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
			wanted = append(wanted, e)
		default:
			return nil, fmt.Errorf("inspect live %s: %w", e.Path, err)
		}
	}
	return wanted, nil
}

// keepAsset gives e its name in assets/<old>. Its content may be gone, when
// the customer changed the old version meanwhile; then it is left out.
func (r *settling) keepAsset(e ManifestEntry) error {
	s := r.s
	from := revisionsFolder + "/" + objectsFolder + "/" + e.Key
	var info fs.FileInfo
	var err error
	if e.Key != "" && s.objects != nil {
		if info, err = lstatFile(s.objects, e.Key); err != nil {
			return err
		}
	}
	if info == nil || info.Size() != e.Size {
		from = "releases/" + r.old + "/" + e.Path
		if info, err = lstatFile(r.folder, e.Path); err != nil || info == nil {
			return err
		}
	}
	to := assetsFolder + "/" + r.old + "/" + e.Path
	n, err := nodeOf(info)
	if err != nil {
		return err
	}
	if !r.live.nodes[n] {
		err := hardLink(s.dir, from, to)
		if err == nil {
			return syncFile(s.dir, to)
		}
		if !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EMLINK) && !errors.Is(err, syscall.EXDEV) {
			return err
		}
	}
	return r.copyFile(from, assetsFolder, to, info.Size())
}

// makeFolders creates folder name of dir with its parents, and notes in made
// which are there.
func makeFolders(dir *os.Root, name string, made map[string]bool) error {
	var missing []string
	for ; name != "." && !made[name]; name = path.Dir(name) {
		missing = append(missing, name)
	}
	for _, d := range slices.Backward(missing) {
		if err := dir.Mkdir(d, 0o755); err != nil {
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
