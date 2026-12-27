package sitefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// LiveBytes sums published files and saved settings across this account.
// A candidate replaces its own site in the sum. Aliases share a single
// site directory. Never trust a cached size or a truncated listing.
func LiveBytes(home *os.Root, domain, candidate string) (uint64, error) {
	return liveBytes(home, domain, candidate, MaxEntries, false)
}

// liveBytes is LiveBytes with a limit on the entries of a site. With keeps, for
// an account with revisions, the assets a site keeps for open pages count for
// nothing, also when they cannot be used.
func liveBytes(home *os.Root, domain, candidate string, limit int, keeps bool) (uint64, error) {
	if domain != "" || candidate != "" {
		if err := CheckSite(domain, candidate); err != nil {
			return 0, err
		}
	}
	top, err := openFolder(home, "sites", "sites")
	if err != nil {
		return 0, err
	}
	if top == nil {
		if candidate != "" {
			return 0, releaseMissing(candidate)
		}
		return 0, nil
	}
	defer top.Close() //nolint:errcheck // read-only
	var total uint64
	found := candidate == ""
	err = visitFolder(top, ".", MaxEntries, func(e fs.DirEntry) error {
		if !ValidDomain(e.Name()) || !e.IsDir() {
			return pathConflict("sites/" + e.Name())
		}
		id := ""
		if e.Name() == domain {
			id = candidate
			found = true
		}
		n, err := siteBytes(home, e.Name(), id, limit, keeps)
		if err != nil {
			return err
		}
		total += n // Each of at most MaxEntries sites is bounded by MaxExtractedBytes plus settings.
		return nil
	})
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, releaseMissing(candidate)
	}
	return total, nil
}

func siteBytes(home *os.Root, domain, id string, limit int, keeps bool) (uint64, error) {
	s, err := openSiteOf(home, domain, keeps)
	if err != nil {
		return 0, err
	}
	defer s.close()
	if id == "" {
		// Only the managed worker can resolve a live link on the other
		// volume. A restored home may have a different tree with this ID.
		if s.current.managed {
			return 0, pathConflict(s.path + "/current")
		}
		if !s.current.present {
			return 0, nil
		}
		id = s.current.id
	}
	root, err := openFolder(s.releases, id, s.path+"/releases/"+id)
	if err != nil {
		return 0, err
	}
	if root == nil {
		return 0, releaseMissing(id)
	}
	defer root.Close() //nolint:errcheck // read-only
	raw, err := s.settings(id)
	if err != nil {
		return 0, err
	}
	if len(raw) > maxSettingsBytes {
		return 0, refuse(CodeLimitExceeded, "The saved site settings are too large.")
	}
	var used uint64
	dirs := []string{""}
	for len(dirs) > 0 {
		parent := dirs[0]
		dirs = dirs[1:]
		name := parent
		if name == "" {
			name = "."
		}
		err = visitFolder(root, name, limit, func(e fs.DirEntry) error {
			limit--
			p := join(parent, e.Name())
			if len(p) > maxPathBytes {
				return pathConflict(p)
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			switch {
			case info.IsDir():
				dirs = append(dirs, p)
			case info.Mode()&fs.ModeSymlink != 0:
				// What it leads to is counted where it is.
				if !linkStaysInside(root, p) {
					return notAFile(p)
				}
			case !info.Mode().IsRegular():
				return notAFile(p)
			case !fitsBytes(info.Size(), MaxExtractedBytes-used):
				return tooLarge(Limits{ExtractedBytes: MaxExtractedBytes})
			default:
				used += uint64(info.Size()) // #nosec G115 -- checked against remaining space above
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	return used + uint64(len(raw)), nil
}

// linkStaysInside reports whether link p leads to a file or folder of the same
// version, the links an extraction accepts. The root refuses to leave it.
func linkStaysInside(root *os.Root, p string) bool {
	info, err := root.Stat(p)
	return err == nil && (info.IsDir() || info.Mode().IsRegular())
}

// openDir opens a folder to read or flush it. The customer can swap it for a
// pipe meanwhile, which fails at once and must not hang the worker.
func openDir(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
}

// Read one entry beyond the bound so an exactly full release still fits.
func visitFolder(root *os.Root, name string, left int, visit func(fs.DirEntry) error) error {
	dir, err := openDir(root, name)
	if err != nil {
		return fmt.Errorf("open %s for accounting: %w", name, err)
	}
	defer dir.Close() //nolint:errcheck // read-only
	for {
		batch, readErr := dir.ReadDir(256)
		for _, e := range batch {
			if left == 0 {
				return refuse(CodeLimitExceeded, "Too many entries to determine static site usage.")
			}
			left--
			if err := visit(e); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return fmt.Errorf("account for %s: %w", name, readErr)
		}
	}
}

func fitsBytes(size int64, remaining uint64) bool {
	if size < 0 {
		return false
	}
	return uint64(size) <= remaining
}
