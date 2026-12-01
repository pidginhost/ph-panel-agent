package files

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// maxWriteLinks bounds the symbolic links one write may follow, the same
// limit the kernel applies to a single path lookup.
const maxWriteLinks = 40

// errWriteOutsideHome reports a path, or a link on it, that leads out of the
// tenant home.
var errWriteOutsideHome = errors.New("path leads outside the home directory")

// openWriteTarget resolves relPath below baseDir for a write and returns the
// directory that holds the target and the target's name in it, following
// links as resolveEntry does. Missing directories on the way are created
// with mode 0755. The caller closes the returned directory.
func openWriteTarget(baseDir, relPath string) (*tenantfs.Dir, string, error) {
	dir, name, err := resolveEntry(baseDir, relPath, true, 0o755)
	if err == nil && name == "" {
		err = errors.Join(fmt.Errorf("write %s: is a directory", relPath), dir.Close())
	}
	return dir, name, err
}

// resolveEntry resolves relPath below baseDir and returns the directory that
// holds the entry it names and the entry's name, or the home and an empty
// name when relPath names the home itself. The file manager follows symbolic links inside the home, so this
// does too, but one entry at a time: every directory is opened without
// following links, a link is read and its target walked from the directory
// that holds it, and ".." climbs the directories this walk entered, never
// past the home. Absolute links and links leading out of the home are
// refused, as openat2(RESOLVE_BENEATH) refuses them. followFinal also
// follows a link in the last position, as open, stat and chmod do; without
// it the link itself is the entry, as delete and rename treat it. A missing
// directory on the way is created with createPerm, or is an error when
// createPerm is 0. The caller closes the returned directory.
func resolveEntry(baseDir, relPath string, followFinal bool, createPerm os.FileMode) (dir *tenantfs.Dir, name string, retErr error) {
	// SplitPath validates the boundary, but its lexical cleaning is not a
	// filesystem lookup: link/../file may name a different file than file.
	// Keep every original component for the descriptor-relative walk, also
	// preserving trailing slashes and dots that require a directory.
	if relPath == "" {
		relPath = "."
	}
	if _, err := tenantfs.SplitPath(relPath); err != nil {
		return nil, "", err
	}
	pending := strings.Split(relPath, "/")
	home, err := tenantfs.OpenRootForLookup(baseDir)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if err := home.Close(); err != nil {
			retErr = errors.Join(retErr, err, dir.Close())
			dir = nil
		}
	}()
	current, err := home.OpenPath()
	if err != nil {
		return nil, "", err
	}
	// The entries leading from the home to current, none of them a link.
	var walked []string
	links := 0
	for len(pending) > 0 {
		entry := pending[0]
		pending = pending[1:]
		switch entry {
		case "", ".":
			continue
		case "..":
			if len(walked) == 0 {
				return nil, "", errors.Join(fmt.Errorf("%s: %w", relPath, errWriteOutsideHome), current.Close())
			}
			walked = walked[:len(walked)-1]
			parent, err := home.OpenPath(walked...)
			if err := errors.Join(err, current.Close()); err != nil {
				return nil, "", errors.Join(err, parent.Close())
			}
			current = parent
			continue
		}
		info, err := current.Lstat(entry)
		last := !slices.ContainsFunc(pending, func(p string) bool { return p != "" && p != "." })
		if err == nil && info.IsSymlink() && (followFinal || !last) {
			links++
			if links > maxWriteLinks {
				return nil, "", errors.Join(fmt.Errorf("%s: too many levels of symbolic links", relPath), current.Close())
			}
			target, err := current.Readlink(entry)
			if err != nil {
				return nil, "", errors.Join(err, current.Close())
			}
			if path.IsAbs(target) {
				return nil, "", errors.Join(fmt.Errorf("%s: link %q: %w", relPath, target, errWriteOutsideHome), current.Close())
			}
			if target == "" {
				return nil, "", errors.Join(fmt.Errorf("%s: empty symbolic link %s", relPath, entry), current.Close())
			}
			pending = append(strings.Split(target, "/"), pending...)
			continue
		}
		if len(pending) == 0 {
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, "", errors.Join(err, current.Close())
			}
			return current, entry, nil
		}
		var child *tenantfs.Dir
		switch {
		case errors.Is(err, fs.ErrNotExist) && createPerm != 0:
			child, err = current.EnsureDir(entry, createPerm)
		case err != nil:
		case info.IsDir():
			child, err = current.OpenDir(entry)
		default:
			err = fmt.Errorf("%s: %s is not a directory", relPath, entry)
		}
		if err := errors.Join(err, current.Close()); err != nil {
			return nil, "", errors.Join(err, child.Close())
		}
		current = child
		walked = append(walked, entry)
	}
	// The path ended in ".", ".." or a slash, so it names the directory the
	// walk stopped in. Return that directory's own entry in its parent.
	if len(walked) == 0 {
		return current, "", nil
	}
	parent, err := home.OpenPath(walked[:len(walked)-1]...)
	if err := errors.Join(err, current.Close()); err != nil {
		return nil, "", errors.Join(err, parent.Close())
	}
	return parent, walked[len(walked)-1], nil
}
