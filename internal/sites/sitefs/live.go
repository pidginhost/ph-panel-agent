package sitefs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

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
	r.unlisted = nil
	if m != nil && quotaFull(err) {
		// The list only saves reading the files again next time, which is
		// not worth a revision.
		r.unlisted, err = err, nil
	}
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
