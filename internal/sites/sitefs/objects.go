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

// revision is an earlier version as listed. A damaged one has only its ID.
type revision struct {
	*Manifest
	damaged bool
	// stored is the size of the objects that only this revision names.
	stored uint64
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
	switch err := parent.Mkdir(name, 0o755); {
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
// Manifest for a damaged one.
func (s *site) eachManifest(visit func(id string, m *Manifest)) error {
	if s.revisions == nil {
		return nil
	}
	var ids []string
	err := visitFolder(s.revisions, ".", maxScanned, func(e fs.DirEntry) error {
		if id, ok := strings.CutSuffix(e.Name(), manifestSuffix); ok && ValidReleaseID(id) {
			ids = append(ids, id)
		}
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

// objectSizes maps the key of each object to its size.
func (s *site) objectSizes() (map[string]uint64, error) {
	sizes := map[string]uint64{}
	if s.objects == nil {
		return sizes, nil
	}
	err := visitFolder(s.objects, ".", maxObjects, func(e fs.DirEntry) error {
		if !validKey(e.Name()) || !e.Type().IsRegular() {
			return nil
		}
		info, err := e.Info()
		if err != nil {
			return fmt.Errorf("inspect object %s: %w", e.Name(), err)
		}
		sizes[e.Name()] = uint64(info.Size()) // #nosec G115 -- a file size is never negative
		return nil
	})
	return sizes, err
}

// readRevisions lists the revisions, newest first, up to maxListed. Damaged
// ones have no time and come last.
func (s *site) readRevisions() ([]revision, error) {
	if err := s.openRevisions(); err != nil {
		return nil, err
	}
	sizes, err := s.objectSizes()
	if err != nil {
		return nil, err
	}
	// owner is the one revision that names an object, "" when more do. All
	// manifests decide it, also those left off the list.
	owner := map[string]string{}
	var list []revision
	err = s.eachManifest(func(id string, m *Manifest) {
		r := revision{Manifest: m}
		if m == nil {
			r = revision{Manifest: &Manifest{ID: id}, damaged: true}
		}
		for _, e := range r.Entries {
			if _, ok := sizes[e.Key]; !ok {
				continue
			}
			if was, named := owner[e.Key]; !named {
				owner[e.Key] = id
			} else if was != id {
				owner[e.Key] = ""
			}
		}
		list = append(list, r)
		slices.SortFunc(list, func(a, b revision) int {
			return cmp.Or(b.Replaced.Compare(a.Replaced), strings.Compare(b.ID, a.ID))
		})
		list = list[:min(len(list), maxListed)]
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
	return list, nil
}

// collectObjects removes the objects no manifest names. While a manifest is
// damaged it removes none, as that one may name any of them.
func (s *site) collectObjects() (removed int, freed uint64, err error) {
	if err := s.openRevisions(); err != nil {
		return 0, 0, err
	}
	unnamed, err := s.objectSizes()
	if err != nil {
		return 0, 0, err
	}
	damaged := false
	err = s.eachManifest(func(_ string, m *Manifest) {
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
	for key, size := range unnamed {
		if err := s.objects.Remove(key); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return removed, freed, fmt.Errorf("remove object %s: %w", key, err)
		}
		removed++
		freed += size
	}
	return removed, freed, nil
}
