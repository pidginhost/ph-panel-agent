package sitefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"
)

// A managed copy always goes to a new tree, never into a writable live
// directory. Preserve mtime so retry ordering survives a volume change.
func copyVersion(from, to *os.Root, domain, id string) (result error) {
	if err := CheckSite(domain, id); err != nil {
		return err
	}
	if _, err := siteBytes(from, domain, id, MaxEntries, false); err != nil {
		return err
	}
	s, err := openSite(from, domain)
	if err != nil {
		return err
	}
	defer s.close()
	v, err := openFolder(s.releases, id, id)
	if err != nil {
		return err
	}
	if v == nil {
		return releaseMissing(id)
	}
	defer v.Close() //nolint:errcheck // read-only
	info, err := v.Stat(".")
	if err != nil {
		return err
	}
	config, err := s.settings(id)
	if err != nil {
		return err
	}
	dest, err := openSite(to, domain)
	if err != nil {
		return err
	}
	defer dest.close()
	if dest.releases == nil {
		return errors.New("missing managed release directory")
	}
	releases := dest.releases
	tmp := tmpPrefix + id
	if err := removeTemporary(releases, id); err != nil {
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, removeTemporary(releases, id))
		}
	}()
	if err := releases.Mkdir(tmp, 0755); err != nil {
		return err
	}
	if err := releases.Chmod(tmp, 0755); err != nil {
		return err
	}
	folder, err := releases.OpenRoot(tmp)
	if err != nil {
		return err
	}
	defer folder.Close() //nolint:errcheck // individual writes are checked
	if err := copyTree(v, folder); err != nil {
		return err
	}
	if err := releases.Chtimes(tmp, info.ModTime(), info.ModTime()); err != nil {
		return err
	}
	if ok, err := dest.version(id); err != nil {
		return err
	} else if ok {
		if err := dest.removeVersionCopy(id); err != nil {
			return err
		}
	}
	if err := dest.removeSettings(id); err != nil {
		return err
	}
	if config != nil {
		p := plan{settings: config}
		if _, err := p.keepSettings(releases, id, time.Now()); err != nil {
			return err
		}
	}
	if config != nil {
		f, e := releases.Open(id + ".toml")
		if e != nil {
			return e
		}
		if e = errors.Join(f.Sync(), f.Close()); e != nil {
			return e
		}
	}
	if err := releases.Rename(tmp, id); err != nil {
		return err
	}
	return syncDirectory(releases, ".")
}

// Do not use removeVersion here. Its temporary name belongs to the new copy.
func (s *site) removeVersionCopy(id string) error {
	if err := s.releases.RemoveAll(id); err != nil {
		return fmt.Errorf("replace stale managed copy: %w", err)
	}
	return nil
}

func syncDirectory(root *os.Root, name string) error {
	d, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(flush(d), d.Close())
}

func copyTree(src, dst *os.Root) error {
	dirs := []string{""}
	var links []string
	left := MaxEntries
	remaining := MaxExtractedBytes
	for i := 0; i < len(dirs); i++ {
		parent := dirs[i]
		name := parent
		if name == "" {
			name = "."
		}
		err := visitFolder(src, name, left, func(e fs.DirEntry) error {
			left--
			p := join(parent, e.Name())
			if len(p) > maxPathBytes {
				return pathConflict(p)
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			if info.IsDir() {
				dirs = append(dirs, p)
				if err := dst.Mkdir(p, 0755); err != nil {
					return err
				}
				return dst.Chmod(p, 0755)
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				target, err := src.Readlink(p)
				if err != nil {
					return err
				}
				links = append(links, p)
				return dst.Symlink(target, p)
			}
			if !info.Mode().IsRegular() || !fitsBytes(info.Size(), remaining) {
				return pathConflict(p)
			}
			remaining -= uint64(info.Size()) // #nosec G115 -- size validated above
			return copyRegular(src, dst, p, info)
		})
		if err != nil {
			return err
		}
	}
	// Checked on the copy, once all it can lead through exists: the source may
	// have changed since it was counted.
	for _, p := range links {
		if !linkStaysInside(dst, p) {
			return pathConflict(p)
		}
	}
	for i := len(dirs) - 1; i > 0; i-- {
		if err := syncDirectory(dst, dirs[i]); err != nil {
			return err
		}
	}
	return syncDirectory(dst, ".")
}

func copyRegular(src, dst *os.Root, p string, info fs.FileInfo) error {
	in, err := referenceFile(src, p, info.Size())
	if err != nil {
		return err
	}
	defer in.Close() //nolint:errcheck // read-only
	out, err := dst.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, err := copyBody(out, io.LimitReader(in, info.Size()+1))
	if err == nil {
		err = out.Chmod(info.Mode().Perm())
	}
	if err == nil {
		err = flush(out)
	}
	if err = errors.Join(err, out.Close()); err != nil {
		return err
	}
	end, err := src.Lstat(p)
	if err != nil || n != info.Size() || !os.SameFile(info, end) || !end.ModTime().Equal(info.ModTime()) || info.Size() != end.Size() {
		return baseChanged()
	}
	return dst.Chtimes(p, info.ModTime(), info.ModTime())
}
