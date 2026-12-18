// Package tenantfs performs privileged filesystem operations inside a
// directory tree that a tenant controls, without resolving symbolic links.
//
// A tenant owns everything below its home directory and can replace any file
// or directory there with a symlink at any moment. A root process that
// resolves a path through that tree can be steered at /etc or at another
// tenant's data, and checking the path first does not help because the link
// can be swapped in after the check. A Dir is a directory file descriptor
// reached one entry at a time with O_NOFOLLOW|O_DIRECTORY, and every
// operation on it names a single entry relative to that descriptor. A link
// met at any step is refused, or acted on as a link, and is never followed.
//
// os.Root is not used here because it follows symlinks that stay inside the
// root, and its directory open can block forever on a FIFO swapped in for a
// directory.
package tenantfs

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ErrSymlink reports a symbolic link where a tenant tree operation needed a
// real file or directory.
var ErrSymlink = errors.New("unsafe symlink path")

// ErrNotRegular reports an entry that OpenFile refused because it is not a
// regular file.
var ErrNotRegular = errors.New("not a regular file")

// createTempAttempts bounds CreateTemp's search for an unused name. Names
// carry 130 random bits, so a collision means something is filling the
// directory on purpose.
const createTempAttempts = 16

// Dir is an open directory inside a tenant tree. It must be closed.
type Dir struct {
	fd     int
	path   string
	lookup bool
}

// Info describes a directory entry without following it. Snapshots can be
// compared with ==; equality includes the device and inode identity.
type Info struct {
	Mode    os.FileMode
	UID     int
	GID     int
	Nlink   uint64
	Size    int64
	ModTime time.Time
	device  uint64
	inode   uint64
}

// IsDir reports whether the entry is a directory.
func (i Info) IsDir() bool { return i.Mode.IsDir() }

// IsRegular reports whether the entry is a regular file.
func (i Info) IsRegular() bool { return i.Mode.IsRegular() }

// IsSymlink reports whether the entry is a symbolic link.
func (i Info) IsSymlink() bool { return i.Mode&os.ModeSymlink != 0 }

// SameFile reports whether two snapshots describe the same inode, whatever
// else changed between them. It tells a caller whether an entry still names
// the directory or file it holds open.
func SameFile(a, b Info) bool { return a.device == b.device && a.inode == b.inode }

// OpenRoot opens the directory that anchors a tenant tree, normally the
// tenant home. The anchor path is resolved normally: callers pass a path the
// tenant cannot change, such as a home whose parent is root-owned. Everything
// below it is reached through OpenDir and EnsureDir.
func OpenRoot(path string) (*Dir, error) {
	return openRoot(path, false)
}

// Lookup-only handles let unprivileged callers traverse directories without
// read permission. Reading their entries still requires read permission.
func OpenRootForLookup(path string) (*Dir, error) {
	return openRoot(path, true)
}

func openRoot(path string, lookup bool) (*Dir, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("tenant tree root %q must be an absolute path", path)
	}
	path = filepath.Clean(path)
	var fd int
	err := ignoringEINTR(func() (err error) {
		fd, err = unix.Open(path, directoryAccessMode(lookup)|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return &Dir{fd: fd, path: path, lookup: lookup}, nil
}

// Path returns the path the directory was reached through, for messages.
func (d *Dir) Path() string { return d.path }

// Close releases the directory descriptor. Closing twice is a no-op.
func (d *Dir) Close() error {
	if d == nil || d.fd < 0 {
		return nil
	}
	err := unix.Close(d.fd)
	d.fd = -1
	if err != nil {
		return &os.PathError{Op: "close", Path: d.path, Err: err}
	}
	return nil
}

// OpenDir opens the directory entry name below d. A symlink is refused with
// ErrSymlink and anything else that is not a directory with ENOTDIR; a
// missing entry satisfies errors.Is(err, fs.ErrNotExist).
func (d *Dir) OpenDir(name string) (*Dir, error) {
	path, err := d.entry(name)
	if err != nil {
		return nil, err
	}
	var fd int
	err = ignoringEINTR(func() (err error) {
		fd, err = unix.Openat(d.fd, name, directoryAccessMode(d.lookup)|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		return nil, d.openError("openat", name, path, err)
	}
	return &Dir{fd: fd, path: path, lookup: d.lookup}, nil
}

// EnsureDir opens the directory entry name below d, creating it with perm
// (subject to the umask) when it does not exist. mkdirat never follows a
// link, and the open that follows refuses one.
func (d *Dir) EnsureDir(name string, perm os.FileMode) (*Dir, error) {
	path, err := d.entry(name)
	if err != nil {
		return nil, err
	}
	mode := uint32(perm.Perm())
	if perm&os.ModeSticky != 0 {
		mode |= unix.S_ISVTX
	}
	err = ignoringEINTR(func() error { return unix.Mkdirat(d.fd, name, mode) })
	if err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, &os.PathError{Op: "mkdirat", Path: path, Err: err}
	}
	return d.OpenDir(name)
}

// Stat describes the open directory itself.
func (d *Dir) Stat() (Info, error) {
	var st unix.Stat_t
	if err := ignoringEINTR(func() error { return unix.Fstat(d.fd, &st) }); err != nil {
		return Info{}, &os.PathError{Op: "fstat", Path: d.path, Err: err}
	}
	return infoFromStat(&st), nil
}

// Lstat describes the entry name below d without following it.
func (d *Dir) Lstat(name string) (Info, error) {
	path, err := d.entry(name)
	if err != nil {
		return Info{}, err
	}
	var st unix.Stat_t
	err = ignoringEINTR(func() error { return unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) })
	if err != nil {
		return Info{}, &os.PathError{Op: "fstatat", Path: path, Err: err}
	}
	return infoFromStat(&st), nil
}

// maxLinkTarget bounds the buffer Readlink grows to. Link targets are at most
// PATH_MAX bytes on every supported system.
const maxLinkTarget = 1 << 16

// Readlink returns the target of the symbolic link entry name below d, as
// text. The target is not resolved; a caller that follows it does so one
// entry at a time itself.
func (d *Dir) Readlink(name string) (string, error) {
	path, err := d.entry(name)
	if err != nil {
		return "", err
	}
	for size := 256; size <= maxLinkTarget; size *= 2 {
		buf := make([]byte, size)
		var n int
		err := ignoringEINTR(func() (err error) {
			n, err = unix.Readlinkat(d.fd, name, buf)
			return err
		})
		if err != nil {
			return "", &os.PathError{Op: "readlinkat", Path: path, Err: err}
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
	return "", fmt.Errorf("read link %s: target longer than %d bytes", path, maxLinkTarget)
}

// Chown changes the owner of the open directory through its descriptor.
func (d *Dir) Chown(uid, gid int) error {
	if err := ignoringEINTR(func() error { return unix.Fchown(d.fd, uid, gid) }); err != nil {
		return &os.PathError{Op: "fchown", Path: d.path, Err: err}
	}
	return nil
}

// Chmod sets the permission bits of the open directory through its
// descriptor. Only the 0777 bits are applied; setuid, setgid, and sticky are
// always cleared.
func (d *Dir) Chmod(perm os.FileMode) error {
	if err := ignoringEINTR(func() error { return unix.Fchmod(d.fd, uint32(perm.Perm())) }); err != nil {
		return &os.PathError{Op: "fchmod", Path: d.path, Err: err}
	}
	return nil
}

// EnsureOwner hands the open directory to uid:gid through its descriptor
// when it is not already theirs. A directory cannot be hard-linked, so the
// descriptor names only this entry.
func (d *Dir) EnsureOwner(uid, gid int) error {
	info, err := d.Stat()
	if err != nil {
		return err
	}
	if info.UID == uid && info.GID == gid {
		return nil
	}
	return d.Chown(uid, gid)
}

// OpenFile opens the regular file entry name below d for reading. A symlink
// is refused with ErrSymlink and any other non-regular file with
// ErrNotRegular. The open does not block on a FIFO, and the returned Info
// comes from the opened descriptor, so it describes exactly the file read.
func (d *Dir) OpenFile(name string) (*os.File, Info, error) {
	path, err := d.entry(name)
	if err != nil {
		return nil, Info{}, err
	}
	var fd int
	err = ignoringEINTR(func() (err error) {
		fd, err = unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		return nil, Info{}, d.openError("openat", name, path, err)
	}
	return regularFile(fd, path)
}

// OpenOrCreate opens the regular file entry name below d for reading, and
// creates it empty with perm (subject to the umask) when it is missing.
// created reports whether this call created the file: only then is the
// descriptor known to refer to an inode nobody else can have linked, so only
// then may a caller hand the file to another user through it. A symlink is
// refused with ErrSymlink and any other non-regular file with ErrNotRegular,
// and the call never blocks on a FIFO. A read-only descriptor is enough to
// flock the file.
func (d *Dir) OpenOrCreate(name string, perm os.FileMode) (_ *os.File, _ Info, created bool, _ error) {
	path, err := d.entry(name)
	if err != nil {
		return nil, Info{}, false, err
	}
	for range createTempAttempts {
		var fd int
		err := ignoringEINTR(func() (err error) {
			// O_EXCL never follows a link and fails on any existing entry,
			// FIFOs included, without opening it.
			fd, err = unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
			return err
		})
		if err == nil {
			f, info, err := regularFile(fd, path)
			return f, info, true, err
		}
		if !errors.Is(err, unix.EEXIST) {
			return nil, Info{}, false, &os.PathError{Op: "openat", Path: path, Err: err}
		}
		f, info, err := d.OpenFile(name)
		if errors.Is(err, os.ErrNotExist) {
			// Removed between the two opens; try to create it again.
			continue
		}
		return f, info, false, err
	}
	return nil, Info{}, false, fmt.Errorf("open or create %s: entry kept disappearing after %d attempts", path, createTempAttempts)
}

// OpenAppend opens the existing regular file entry name below d for
// appending. A symlink is refused with ErrSymlink and any other non-regular
// file is an error; the open does not block on a FIFO. The returned Info
// comes from the opened descriptor, so a caller can check whose file it
// is about to write.
func (d *Dir) OpenAppend(name string) (*os.File, Info, error) {
	path, err := d.entry(name)
	if err != nil {
		return nil, Info{}, err
	}
	var fd int
	err = ignoringEINTR(func() (err error) {
		fd, err = unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		return nil, Info{}, d.openError("openat", name, path, err)
	}
	return regularFile(fd, path)
}

// regularFile wraps fd, opened from path, after checking through the
// descriptor that it is a regular file. The descriptor is closed on error.
func regularFile(fd int, path string) (*os.File, Info, error) {
	var st unix.Stat_t
	if err := ignoringEINTR(func() error { return unix.Fstat(fd, &st) }); err != nil {
		return nil, Info{}, errors.Join(&os.PathError{Op: "fstat", Path: path, Err: err}, closeFD(fd, path))
	}
	info := infoFromStat(&st)
	if !info.IsRegular() {
		return nil, Info{}, errors.Join(fmt.Errorf("%s: %w", path, ErrNotRegular), closeFD(fd, path))
	}
	// O_NONBLOCK only guarded the open against a FIFO; reads of a regular
	// file go through the normal blocking path.
	if err := unix.SetNonblock(fd, false); err != nil {
		return nil, Info{}, errors.Join(&os.PathError{Op: "fcntl", Path: path, Err: err}, closeFD(fd, path))
	}
	return os.NewFile(uintptr(fd), path), info, nil
}

// CreateTemp creates a new regular file below d with a random name that
// starts with prefix, and opens it for writing. O_CREAT|O_EXCL|O_NOFOLLOW
// guarantee the descriptor refers to a file this call created, whatever the
// tenant has placed in the directory. The file mode is perm subject to the
// umask; callers that need an exact mode set it through the descriptor.
func (d *Dir) CreateTemp(prefix string, perm os.FileMode) (*os.File, string, error) {
	for range createTempAttempts {
		name := prefix + rand.Text()
		path, err := d.entry(name)
		if err != nil {
			return nil, "", err
		}
		var fd int
		err = ignoringEINTR(func() (err error) {
			fd, err = unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
			return err
		})
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return nil, "", &os.PathError{Op: "openat", Path: path, Err: err}
		}
		return os.NewFile(uintptr(fd), path), name, nil
	}
	return nil, "", fmt.Errorf("create temp file in %s: no unused name after %d attempts", d.path, createTempAttempts)
}

// Rename replaces the entry newName below d with oldName. rename(2) acts on
// directory entries, so a link at either name is moved or replaced, never
// followed.
func (d *Dir) Rename(oldName, newName string) error {
	oldPath, err := d.entry(oldName)
	if err != nil {
		return err
	}
	newPath, err := d.entry(newName)
	if err != nil {
		return err
	}
	if err := ignoringEINTR(func() error { return unix.Renameat(d.fd, oldName, d.fd, newName) }); err != nil {
		return &os.LinkError{Op: "renameat", Old: oldPath, New: newPath, Err: err}
	}
	return nil
}

// RenameTo moves the entry oldName below d to newName below to, replacing
// what is there. Both names are resolved relative to their open directories,
// so the entry reaches the directory to was opened on even if the tenant
// renamed it since, and a link at either name is moved or replaced, never
// followed.
func (d *Dir) RenameTo(oldName string, to *Dir, newName string) error {
	oldPath, err := d.entry(oldName)
	if err != nil {
		return err
	}
	newPath, err := to.entry(newName)
	if err != nil {
		return err
	}
	if err := ignoringEINTR(func() error { return unix.Renameat(d.fd, oldName, to.fd, newName) }); err != nil {
		return &os.LinkError{Op: "renameat", Old: oldPath, New: newPath, Err: err}
	}
	return nil
}

// LinkTo publishes oldName under to only if newName is absent, keeping the
// source entry. Both directories must be on the same filesystem. Callers
// must keep the source directory private until publication; an existing
// destination, including a symlink, is never replaced or followed.
func (d *Dir) LinkTo(oldName string, to *Dir, newName string) error {
	oldPath, err := d.entry(oldName)
	if err != nil {
		return err
	}
	newPath, err := to.entry(newName)
	if err != nil {
		return err
	}
	if err := ignoringEINTR(func() error { return unix.Linkat(d.fd, oldName, to.fd, newName, 0) }); err != nil {
		return &os.LinkError{Op: "linkat", Old: oldPath, New: newPath, Err: err}
	}
	return nil
}

// Remove unlinks the non-directory entry name below d. A symlink is removed
// itself.
func (d *Dir) Remove(name string) error {
	path, err := d.entry(name)
	if err != nil {
		return err
	}
	if err := ignoringEINTR(func() error { return unix.Unlinkat(d.fd, name, 0) }); err != nil {
		return &os.PathError{Op: "unlinkat", Path: path, Err: err}
	}
	return nil
}

// RemoveEmptyDir removes the empty directory entry name below d. rmdir
// never follows a link, and a directory that still holds entries is left in
// place with an error.
func (d *Dir) RemoveEmptyDir(name string) error {
	path, err := d.entry(name)
	if err != nil {
		return err
	}
	if err := ignoringEINTR(func() error { return unix.Unlinkat(d.fd, name, unix.AT_REMOVEDIR) }); err != nil {
		return &os.PathError{Op: "unlinkat", Path: path, Err: err}
	}
	return nil
}

// RemoveAll removes the entry name below d and, when it is a directory,
// everything under it. Directories are entered only through OpenDir, so a
// symlink anywhere in the tree is unlinked rather than followed. A missing
// entry is not an error.
func (d *Dir) RemoveAll(name string) error {
	path, err := d.entry(name)
	if err != nil {
		return err
	}
	info, err := d.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		if err := d.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	// Removing an empty directory needs no permission to read its contents.
	if err := d.RemoveEmptyDir(name); err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	} else if !errors.Is(err, unix.ENOTEMPTY) && !errors.Is(err, unix.EEXIST) {
		return err
	}
	child, err := d.OpenDir(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := errors.Join(child.removeContents(), child.Close()); err != nil {
		return err
	}
	err = ignoringEINTR(func() error { return unix.Unlinkat(d.fd, name, unix.AT_REMOVEDIR) })
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "unlinkat", Path: path, Err: err}
	}
	return nil
}

func (d *Dir) removeContents() error {
	names, err := d.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := d.RemoveAll(name); err != nil {
			return err
		}
	}
	return nil
}

// EmptySubdir reports whether a direct child is verifiably an empty
// directory. Read at most one name and never follow a tenant-controlled link.
func (d *Dir) EmptySubdir(name string) bool {
	path, err := d.entry(name)
	if err != nil {
		return false
	}
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	child := os.NewFile(uintptr(fd), path)
	names, readErr := child.Readdirnames(1)
	return child.Close() == nil && len(names) == 0 && errors.Is(readErr, io.EOF)
}

// ReadDirNames lists the entries of d in lexical order. The listing uses a
// separate descriptor, so d can be listed again.
func (d *Dir) ReadDirNames() ([]string, error) {
	var fd int
	err := ignoringEINTR(func() (err error) {
		fd, err = unix.Openat(d.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		return err
	})
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: d.path, Err: err}
	}
	listing := os.NewFile(uintptr(fd), d.path)
	names, readErr := listing.Readdirnames(-1)
	closeErr := listing.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, fmt.Errorf("read directory %s: %w", d.path, err)
	}
	sort.Strings(names)
	return names, nil
}

// entry validates that name is a single directory entry and returns its
// display path. Callers never pass paths, so no lookup can cross a directory
// boundary this package has not opened itself.
func (d *Dir) entry(name string) (string, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return "", fmt.Errorf("invalid entry name %q below %s", name, d.path)
	}
	return filepath.Join(d.path, name), nil
}

// openError reports a planted link as ErrSymlink. A no-follow open of a
// symlink fails with ELOOP, or with ENOTDIR on Linux when O_DIRECTORY is also
// set, so the entry is inspected to tell a link from other failures.
func (d *Dir) openError(op, name, path string, err error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EMLINK) {
		if info, statErr := d.Lstat(name); statErr == nil && info.IsSymlink() {
			return fmt.Errorf("%w %q", ErrSymlink, path)
		}
	}
	return &os.PathError{Op: op, Path: path, Err: err}
}

func closeFD(fd int, path string) error {
	if err := unix.Close(fd); err != nil {
		return &os.PathError{Op: "close", Path: path, Err: err}
	}
	return nil
}

// ignoringEINTR retries a system call interrupted by a signal, which the Go
// runtime's preemption signals can cause for opens on some filesystems.
func ignoringEINTR(call func() error) error {
	for {
		err := call()
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func infoFromStat(st *unix.Stat_t) Info {
	return Info{
		Mode:    fileMode(uint32(st.Mode)),
		UID:     int(st.Uid),
		GID:     int(st.Gid),
		Nlink:   uint64(st.Nlink),
		Size:    st.Size,
		ModTime: time.Unix(st.Mtim.Unix()),
		device:  uint64(st.Dev), // #nosec G115 -- preserve the kernel device identifier bits for equality on Linux and Darwin
		inode:   uint64(st.Ino),
	}
}

func fileMode(raw uint32) os.FileMode {
	mode := os.FileMode(raw & 0o777)
	switch raw & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= os.ModeDir
	case unix.S_IFLNK:
		mode |= os.ModeSymlink
	case unix.S_IFREG:
	case unix.S_IFIFO:
		mode |= os.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= os.ModeSocket
	case unix.S_IFCHR:
		mode |= os.ModeDevice | os.ModeCharDevice
	case unix.S_IFBLK:
		mode |= os.ModeDevice
	default:
		mode |= os.ModeIrregular
	}
	if raw&unix.S_ISUID != 0 {
		mode |= os.ModeSetuid
	}
	if raw&unix.S_ISGID != 0 {
		mode |= os.ModeSetgid
	}
	if raw&unix.S_ISVTX != 0 {
		mode |= os.ModeSticky
	}
	return mode
}
