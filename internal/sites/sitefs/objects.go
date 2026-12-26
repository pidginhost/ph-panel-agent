package sitefs

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
)

// An earlier version is kept as revisions/<id>.manifest, and each of its
// files that is no longer in the live version as revisions/objects/<key>.
// Other names in these folders are the customer's and are left alone.
const (
	revisionsFolder = "revisions"
	objectsFolder   = "objects"
	manifestSuffix  = ".manifest"
)

// maxObjects bounds how many names of the object folder one call reads:
// every file of five revisions and of one more being settled.
const maxObjects = 6 * MaxEntries

// maxManifests bounds the manifests of a site, a few more than the
// revisions one keeps. Decoding one takes far more memory than its file, and
// the worker runs outside the memory limits of the account.
const maxManifests = 16

// revision is an earlier version as listed: counts, not the files, so a list
// takes little memory. A damaged one has only its ID.
type revision struct {
	ID                string
	Created, Replaced time.Time
	Incomplete        bool
	damaged           bool
	Files             int
	Bytes             uint64
	HTMLFiles         int // at most 2, as in tally
	// stored is the size of the objects that only this revision names.
	stored uint64
}

func summary(id string, m *Manifest) revision {
	if m == nil {
		return revision{ID: id, damaged: true}
	}
	r := revision{ID: id, Created: m.Created, Replaced: m.Replaced, Incomplete: m.Incomplete}
	for _, e := range m.Entries {
		if e.Dir || e.Target != "" {
			continue
		}
		r.Files++
		r.Bytes += uint64(e.Size) // #nosec G115 -- check refuses a negative size
		if r.HTMLFiles < 2 && isHTML(e.Path) {
			r.HTMLFiles++
		}
	}
	return r
}

func validKey(key string) bool {
	if len(key) != hex.EncodedLen(sha256.Size) {
		return false
	}
	for _, c := range []byte(key) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// openRevisions opens revisions/ and revisions/objects, nil when absent.
// Only what deals with revisions calls it: an account without them may keep
// anything under these names, and nothing else may trip over it.
func (s *site) openRevisions() error {
	var err error
	shown := s.path + "/" + revisionsFolder
	if s.revisions == nil {
		if s.revisions, err = openFolder(s.dir, revisionsFolder, shown); err != nil {
			return err
		}
	}
	if s.objects == nil {
		s.objects, err = openFolder(s.revisions, objectsFolder, shown+"/"+objectsFolder)
	}
	return err
}

// ensureRevisions makes revisions/ and revisions/objects in the folder of a
// site that exists.
func (s *site) ensureRevisions() error {
	if s.dir == nil {
		return fmt.Errorf("%s does not exist", s.path)
	}
	if err := s.openRevisions(); err != nil {
		return err
	}
	var err error
	shown := s.path + "/" + revisionsFolder
	if s.revisions == nil {
		if s.revisions, err = makeFolder(s.dir, revisionsFolder, shown); err != nil {
			return err
		}
	}
	if s.objects == nil {
		s.objects, err = makeFolder(s.revisions, objectsFolder, shown+"/"+objectsFolder)
	}
	return err
}

// makeFolder creates parent/name unless it is there, and opens it.
func makeFolder(parent *os.Root, name, shown string) (*os.Root, error) {
	switch err := makeDir(parent, name, 0o755); {
	case err == nil:
		// Whatever the umask of the worker.
		if err := parent.Chmod(name, 0o755); err != nil {
			return nil, fmt.Errorf("set mode of %s: %w", shown, err)
		}
	case !errors.Is(err, fs.ErrExist):
		return nil, fmt.Errorf("create %s: %w", shown, err)
	}
	r, err := openFolder(parent, name, shown)
	if err == nil && r == nil {
		err = fmt.Errorf("%s was removed meanwhile", shown)
	}
	return r, err
}

// eachManifest calls visit for every manifest of revisions/, with a nil
// Manifest for a damaged one. They are decoded one at a time, and visit must
// not keep one.
func (s *site) eachManifest(visit func(id string, m *Manifest)) error {
	if s.revisions == nil {
		return nil
	}
	var ids []string
	err := visitFolder(s.revisions, ".", maxScanned, func(e fs.DirEntry) error {
		id, ok := strings.CutSuffix(e.Name(), manifestSuffix)
		if !ok || !ValidReleaseID(id) {
			return nil
		}
		if len(ids) == maxManifests {
			return refuse(CodeLimitExceeded, "%s holds more than %d manifests of earlier versions; delete some and try again.", quote(s.path+"/"+revisionsFolder), maxManifests)
		}
		ids = append(ids, id)
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range ids {
		m, err := readManifest(s.revisions, id+manifestSuffix, id)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		visit(id, m)
	}
	return nil
}

// eachObject calls visit for every object.
func (s *site) eachObject(visit func(key string, info fs.FileInfo) error) error {
	if s.objects == nil {
		return nil
	}
	return visitFolder(s.objects, ".", maxObjects, func(e fs.DirEntry) error {
		if !validKey(e.Name()) || !e.Type().IsRegular() {
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return fmt.Errorf("inspect object %s: %w", e.Name(), err)
		}
		return visit(e.Name(), info)
	})
}

// objectSizes maps the key of each object to its size.
func (s *site) objectSizes() (map[string]uint64, error) {
	sizes := map[string]uint64{}
	err := s.eachObject(func(key string, info fs.FileInfo) error {
		sizes[key] = uint64(info.Size()) // #nosec G115 -- a file size is never negative
		return nil
	})
	return sizes, err
}

// readRevisions lists the revisions, newest first. Damaged ones have no
// time and come last.
func (s *site) readRevisions() ([]revision, error) {
	if err := s.openRevisions(); err != nil {
		return nil, err
	}
	sizes, err := s.objectSizes()
	if err != nil {
		return nil, err
	}
	// owner is the one revision that names an object, "" when more do.
	owner := map[string]string{}
	var list []revision
	err = s.eachManifest(func(id string, m *Manifest) {
		list = append(list, summary(id, m))
		if m == nil {
			return
		}
		for _, e := range m.Entries {
			if _, ok := sizes[e.Key]; !ok {
				continue
			}
			if was, named := owner[e.Key]; !named {
				owner[e.Key] = id
			} else if was != id {
				owner[e.Key] = ""
			}
		}
	})
	if err != nil {
		return nil, err
	}
	stored := map[string]uint64{}
	for key, id := range owner {
		stored[id] += sizes[key]
	}
	for i := range list {
		list[i].stored = stored[list[i].ID]
	}
	slices.SortFunc(list, func(a, b revision) int {
		return cmp.Or(b.Replaced.Compare(a.Replaced), strings.Compare(b.ID, a.ID))
	})
	return list, nil
}

// collectObjects removes the objects no manifest names. While a manifest is
// damaged it removes none, as that one may name any of them. freed is what the
// disk gets back: an object that is also a kept asset or in a version gives
// nothing. The manifests of the versions but names count for nothing.
func (s *site) collectObjects(but ...string) (removed int, freed uint64, err error) {
	if err := s.openRevisions(); err != nil {
		return 0, 0, err
	}
	unnamed, err := s.objectSizes()
	if err != nil {
		return 0, 0, err
	}
	damaged := false
	err = s.eachManifest(func(id string, m *Manifest) {
		if slices.Contains(but, id) {
			return
		}
		if m == nil {
			damaged = true
			return
		}
		for _, e := range m.Entries {
			delete(unnamed, e.Key)
		}
	})
	if err != nil || damaged {
		return 0, 0, err
	}
	for key := range unnamed {
		info, err := lstatFile(s.objects, key)
		if err != nil {
			return removed, freed, err
		}
		if info == nil {
			continue
		}
		object, err := fileNames(info)
		if err != nil {
			return removed, freed, err
		}
		if err := settleStep("collect object"); err != nil {
			return removed, freed, err
		}
		if err := s.objects.Remove(key); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return removed, freed, fmt.Errorf("remove object %s: %w", key, err)
		}
		removed++
		if object.names == 1 {
			freed += object.blocks
		}
	}
	return removed, freed, nil
}
