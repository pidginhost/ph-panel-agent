package tenantfs

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// SplitPath turns a relative path into the entries OpenPath and EnsurePath
// take. It refuses an empty, absolute or escaping path; "." yields no entries.
// Cleaning is lexical only: the entries are then opened one at a time, so a
// link at any of them is still refused.
func SplitPath(rel string) ([]string, error) {
	if rel == "" {
		return nil, errors.New("empty relative path")
	}
	clean := filepath.Clean(rel)
	if filepath.IsAbs(clean) {
		return nil, fmt.Errorf("path %q is absolute", rel)
	}
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("path %q escapes its starting directory", rel)
	}
	if clean == "." {
		return nil, nil
	}
	return strings.Split(clean, string(filepath.Separator)), nil
}

// OpenPath opens the directory reached from d through names, one entry at a
// time with OpenDir, so a link at any step is refused with ErrSymlink and a
// missing entry satisfies errors.Is(err, fs.ErrNotExist). With no names it
// opens d itself again. d stays open and owned by the caller.
func (d *Dir) OpenPath(names ...string) (*Dir, error) {
	return d.walk(names, func(dir *Dir, name string) (*Dir, error) { return dir.OpenDir(name) }, nil)
}

// EnsurePath is OpenPath that creates each missing entry with EnsureDir and
// perm. each, when not nil, is called with every directory reached below d,
// in order, before the walk descends further; an error from it stops the
// walk.
func (d *Dir) EnsurePath(perm os.FileMode, each func(*Dir) error, names ...string) (*Dir, error) {
	return d.walk(names, func(dir *Dir, name string) (*Dir, error) { return dir.EnsureDir(name, perm) }, each)
}

func (d *Dir) walk(names []string, step func(*Dir, string) (*Dir, error), each func(*Dir) error) (*Dir, error) {
	if len(names) == 0 {
		return d.reopen()
	}
	current := d
	for _, name := range names {
		next, err := step(current, name)
		if err == nil && each != nil {
			err = each(next)
		}
		if current != d {
			err = errors.Join(err, current.Close())
		}
		if err != nil {
			return nil, errors.Join(err, next.Close())
		}
		current = next
	}
	return current, nil
}

// File returns a new close-on-exec descriptor for d as an *os.File, for
// handing the directory to a child process (through exec.Cmd.ExtraFiles)
// without naming its path. The descriptor keeps naming this directory
// whatever the tenant later does to the path it was reached through. The
// caller closes it; d stays open and owned by the caller.
func (d *Dir) File() (*os.File, error) {
	dup, err := d.reopen()
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(dup.fd), dup.path), nil
}

// FromFile is the child's side of File: it returns a Dir for the directory
// descriptor f, as handed over by a parent process. It takes a new
// descriptor of its own; f stays the caller's.
func FromFile(f *os.File) (*Dir, error) {
	var fd int
	err := ignoringEINTR(func() (err error) {
		fd, err = unix.Openat(int(f.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0) // #nosec G115 -- a live descriptor fits in int
		return err
	})
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: f.Name(), Err: err}
	}
	return &Dir{fd: fd, path: f.Name()}, nil
}

// reopen returns a new descriptor for d itself.
func (d *Dir) reopen() (*Dir, error) {
	var fd int
	err := ignoringEINTR(func() (err error) {
		if d.lookup {
			// Duplicating avoids a fresh search of a directory whose owner
			// may have removed its search permission.
			fd, err = unix.FcntlInt(uintptr(d.fd), unix.F_DUPFD_CLOEXEC, 0)
			return err
		}
		fd, err = unix.Openat(d.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: d.path, Err: err}
	}
	return &Dir{fd: fd, path: d.path, lookup: d.lookup}, nil
}

// ReplaceOptions controls ReplaceFile.
type ReplaceOptions struct {
	// TempPrefix starts the name of the temporary file created beside the
	// target. It must be usable as the start of a single entry name.
	TempPrefix string
	// Perm is applied through the temporary file's descriptor, so it is
	// exact regardless of the umask.
	Perm os.FileMode
	// Chown, when not nil, sets ownership through the temporary file's
	// descriptor before the file appears at its name.
	Chown func(*os.File) error
	// Sync flushes the content before the rename, for files another process
	// reads on its own schedule.
	Sync bool
	// ModTime, when not zero, becomes the file's access and modification
	// time through the temporary file's descriptor before it appears.
	ModTime time.Time
	// Exclusive stages the file in an agent-private directory and adds it
	// only if nothing exists at the name: it is hard-linked into place
	// instead of renamed, and any existing entry,
	// a link or FIFO included, is left as it is and fails the call with an
	// error satisfying errors.Is(err, fs.ErrExist).
	Exclusive bool
}

// ReplaceFile writes a new file through write and renames it over the entry
// name below d. The temporary file is created O_EXCL|O_NOFOLLOW, so it is
// always a file this call made, and gets its mode, owner and times through
// its own descriptor before the rename. The rename replaces whatever entry
// sits at name, a link, a hard link, a FIFO or a stale file, without opening
// or following it, and a reader holding the old file keeps the old contents.
// With opts.Exclusive the file is linked in only when name is free.
func (d *Dir) ReplaceFile(name string, opts ReplaceOptions, write func(io.Writer) error) (err error) {
	path, err := d.entry(name)
	if err != nil {
		return err
	}
	staging := d
	if opts.Exclusive {
		var stagingName string
		staging, stagingName, err = d.createPrivateTempDir(opts.TempPrefix)
		if err != nil {
			return fmt.Errorf("create staging directory for %s: %w", path, err)
		}
		defer func() {
			err = errors.Join(err, staging.Close(), d.RemoveEmptyDir(stagingName))
		}()
	}
	tmp, tmpName, err := staging.CreateTemp(opts.TempPrefix, 0o600)
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	installed := false
	closed := false
	defer func() {
		// Callbacks may panic. Release the descriptor before removing its
		// name even when normal error returns and the explicit close are
		// skipped, so recovery cannot leak an unlinked temporary file.
		if !closed {
			err = errors.Join(err, tmp.Close())
		}
		if installed {
			return
		}
		if rmErr := staging.Remove(tmpName); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("remove temp file for %s: %w", path, rmErr))
		}
	}()
	if err := write(tmp); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Chmod(opts.Perm.Perm()); err != nil {
		return fmt.Errorf("chmod temp file for %s: %w", path, err)
	}
	if opts.Chown != nil {
		if err := opts.Chown(tmp); err != nil {
			return err
		}
	}
	if !opts.ModTime.IsZero() {
		if err := setFileTimes(tmp, opts.ModTime); err != nil {
			return errors.Join(fmt.Errorf("set times of temp file for %s: %w", path, err), tmp.Close())
		}
	}
	if opts.Sync {
		if err := tmp.Sync(); err != nil {
			return fmt.Errorf("sync temp file for %s: %w", path, err)
		}
	}
	closed = true
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file for %s: %w", path, err)
	}
	if opts.Exclusive {
		// The tenant cannot replace the source entry inside staging, even
		// after Chown, or redirect its held descriptor by renaming it.
		return staging.LinkTo(tmpName, d, name)
	}
	if err := d.Rename(tmpName, name); err != nil {
		return fmt.Errorf("install %s: %w", path, err)
	}
	installed = true
	return nil
}

// createPrivateTempDir keeps an exclusive publication's source unreachable
// by the tenant. Check the opened directory, since its parent can be changed
// between mkdirat and openat. No contents of a substituted directory are
// accessed unless it is already private to this process's effective user.
func (d *Dir) createPrivateTempDir(prefix string) (*Dir, string, error) {
	for range createTempAttempts {
		name := prefix + rand.Text()
		path, err := d.entry(name)
		if err != nil {
			return nil, "", err
		}
		err = ignoringEINTR(func() error { return unix.Mkdirat(d.fd, name, 0o700) })
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", &os.PathError{Op: "mkdirat", Path: path, Err: err}
		}
		dir, err := d.OpenDir(name)
		if err == nil {
			var info Info
			info, err = dir.Stat()
			if err == nil && (info.UID != os.Geteuid() || info.Mode.Perm() != 0o700) {
				err = fmt.Errorf("staging directory %s is not private to the agent", path)
			}
		}
		if err != nil {
			return nil, "", errors.Join(err, dir.Close(), d.RemoveEmptyDir(name))
		}
		return dir, name, nil
	}
	return nil, "", fmt.Errorf("create staging directory in %s: no unused name after %d attempts", d.path, createTempAttempts)
}

// Use the kernel's descriptor namespace, never the file's tenant-controlled
// name. Futimes rounds to microseconds (even into the next second); construct
// timespecs directly to preserve nanoseconds and avoid UnixNano overflow.
func setFileTimes(f *os.File, stamp time.Time) error {
	base := "/dev/fd/"
	if runtime.GOOS == "linux" {
		base = "/proc/self/fd/"
	}
	ts := unix.Timespec{Sec: stamp.Unix(), Nsec: int64(stamp.Nanosecond())}
	return ignoringEINTR(func() error {
		return unix.UtimesNano(base+strconv.FormatUint(uint64(f.Fd()), 10), []unix.Timespec{ts, ts})
	})
}
