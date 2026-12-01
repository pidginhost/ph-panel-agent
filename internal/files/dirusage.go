package files

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxDirectoryUsageEntries = 10000
	directoryReadBatch       = 256
)

// DirUsageEntry is one immediate child of the queried directory. For a
// directory, Size is the recursive total of its whole subtree; for a
// file, Size is its own size. This is the du-style breakdown the disk
// explorer drills into one level at a time.
type DirUsageEntry struct {
	Name  string
	Path  string // base-relative, slash-separated
	IsDir bool
	Size  int64
}

// DirectoryUsage returns the per-child disk usage of relPath within
// baseDir, sorted largest-first. Directories report their recursive
// subtree total. os.Root anchors every lookup to baseDir and each path
// component must be a real directory, so symlinks are never followed.
func DirectoryUsage(baseDir, relPath string) (out []DirUsageEntry, retErr error) {
	if _, err := ConfinePath(baseDir, relPath); err != nil {
		return nil, err
	}

	baseRoot, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, fmt.Errorf("open directory usage root: %w", err)
	}
	defer closeRoot(&retErr, baseRoot, "directory usage root")

	cleanRelPath := filepath.Clean(relPath)
	dirRoot, err := openDirectoryPath(baseRoot, cleanRelPath)
	if err != nil {
		return nil, fmt.Errorf("open directory %q: %w", relPath, err)
	}
	defer closeRoot(&retErr, dirRoot, "queried directory")

	dirEntries, err := readDirectoryEntries(dirRoot, maxDirectoryUsageEntries)
	if err != nil {
		return nil, err
	}

	out = make([]DirUsageEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		info, err := de.Info()
		if err != nil {
			return nil, fmt.Errorf("stat directory entry %q: %w", de.Name(), err)
		}

		entry := DirUsageEntry{
			Name:  de.Name(),
			Path:  filepath.ToSlash(filepath.Join(relPathClean(relPath), de.Name())),
			IsDir: info.IsDir(),
		}
		switch {
		case info.IsDir():
			childRoot, err := openListedDirectory(dirRoot, de.Name(), info)
			if err != nil {
				return nil, fmt.Errorf("open directory %q: %w", entry.Path, err)
			}
			entry.Size, err = subtreeSize(childRoot, entry.Path)
			closeErr := childRoot.Close()
			if err != nil {
				if closeErr != nil {
					err = errors.Join(err, fmt.Errorf("close directory %q: %w", entry.Path, closeErr))
				}
				return nil, err
			}
			if closeErr != nil {
				return nil, fmt.Errorf("close directory %q: %w", entry.Path, closeErr)
			}
		case info.Mode().IsRegular():
			entry.Size, err = addFileSize(0, info.Size(), entry.Path)
			if err != nil {
				return nil, err
			}
		default:
			// Symlinks, sockets, and devices are listed but never opened
			// or counted.
			entry.Size = 0
		}
		out = append(out, entry)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Size != out[j].Size {
			return out[i].Size > out[j].Size
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func openDirectoryPath(baseRoot *os.Root, relPath string) (*os.Root, error) {
	current, err := baseRoot.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	if relPath == "." {
		return current, nil
	}

	for _, component := range strings.Split(relPath, string(filepath.Separator)) {
		info, err := current.Lstat(component)
		if err != nil {
			return nil, closeRootWithError(current, err, "directory path")
		}
		next, err := openListedDirectory(current, component, info)
		if err != nil {
			return nil, closeRootWithError(current, err, "directory path")
		}
		if err := current.Close(); err != nil {
			return nil, closeRootWithError(next, fmt.Errorf("close directory path: %w", err), "next directory path")
		}
		current = next
	}
	return current, nil
}

func openListedDirectory(parent *os.Root, name string, listedInfo os.FileInfo) (*os.Root, error) {
	if listedInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symbolic link not allowed: %s", name)
	}
	if !listedInfo.IsDir() {
		return nil, fmt.Errorf("not a directory: %s", name)
	}

	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	openedInfo, err := child.Stat(".")
	if err != nil {
		return nil, closeRootWithError(child, err, "opened directory")
	}
	if !os.SameFile(listedInfo, openedInfo) {
		err := fmt.Errorf("directory changed while scanning: %s", name)
		return nil, closeRootWithError(child, err, "changed directory")
	}
	return child, nil
}

func readDirectoryEntries(root *os.Root, limit int) (entries []os.DirEntry, retErr error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open directory listing: %w", err)
	}
	defer closeFile(&retErr, dir, "directory listing")

	for {
		batch, err := dir.ReadDir(directoryReadBatch)
		entries = append(entries, batch...)
		if len(entries) > limit {
			return nil, fmt.Errorf("directory contains more than %d entries", limit)
		}
		if errors.Is(err, io.EOF) {
			return entries, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read directory listing: %w", err)
		}
	}
}

func subtreeSize(root *os.Root, displayPath string) (total int64, retErr error) {
	dir, err := root.Open(".")
	if err != nil {
		return 0, fmt.Errorf("open directory %q: %w", displayPath, err)
	}
	defer closeFile(&retErr, dir, "directory subtree")

	for {
		entries, readErr := dir.ReadDir(directoryReadBatch)
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				return 0, fmt.Errorf("stat %q: %w", filepath.Join(displayPath, entry.Name()), err)
			}
			childPath := filepath.ToSlash(filepath.Join(displayPath, entry.Name()))
			switch {
			case info.IsDir():
				childRoot, err := openListedDirectory(root, entry.Name(), info)
				if err != nil {
					return 0, fmt.Errorf("open directory %q: %w", childPath, err)
				}
				size, sizeErr := subtreeSize(childRoot, childPath)
				closeErr := childRoot.Close()
				if sizeErr != nil {
					if closeErr != nil {
						sizeErr = errors.Join(sizeErr, fmt.Errorf("close directory %q: %w", childPath, closeErr))
					}
					return 0, sizeErr
				}
				if closeErr != nil {
					return 0, fmt.Errorf("close directory %q: %w", childPath, closeErr)
				}
				total, err = addFileSize(total, size, childPath)
				if err != nil {
					return 0, err
				}
			case info.Mode().IsRegular():
				total, err = addFileSize(total, info.Size(), childPath)
				if err != nil {
					return 0, err
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			return total, nil
		}
		if readErr != nil {
			return 0, fmt.Errorf("read directory %q: %w", displayPath, readErr)
		}
	}
}

func addFileSize(total, size int64, path string) (int64, error) {
	if size < 0 {
		return 0, fmt.Errorf("negative file size for %q", path)
	}
	if total > math.MaxInt64-size {
		return 0, fmt.Errorf("directory size overflow at %q", path)
	}
	return total + size, nil
}

func closeRoot(retErr *error, root *os.Root, description string) {
	if err := root.Close(); err != nil {
		*retErr = errors.Join(*retErr, fmt.Errorf("close %s: %w", description, err))
	}
}

func closeFile(retErr *error, file *os.File, description string) {
	if err := file.Close(); err != nil {
		*retErr = errors.Join(*retErr, fmt.Errorf("close %s: %w", description, err))
	}
}

func closeRootWithError(root *os.Root, original error, description string) error {
	if err := root.Close(); err != nil {
		return errors.Join(original, fmt.Errorf("close %s: %w", description, err))
	}
	return original
}

// relPathClean normalises the requested relative path for prefixing
// child paths. "." and "" become empty so children render as
// "child" rather than "./child".
func relPathClean(relPath string) string {
	cleaned := filepath.Clean(relPath)
	if cleaned == "." {
		return ""
	}
	return cleaned
}
