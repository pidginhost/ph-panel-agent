package files

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// maxRestorePadding bounds what may follow the tar end marker. A tar writer
// pads to its record size; the stream is read to its end so the agent's
// writer never blocks on a worker that has already exited.
const maxRestorePadding = 1 << 20

// RestoreHome replaces a whole-tenant restore's home directory contents from
// the tar stream the agent builds out of its root-only restore tree (see
// WriteTreeArchive). The backup runner calls it through the file worker,
// which already runs as the tenant, so nothing it removes or creates carries
// more than the tenant's own rights and every restored entry belongs to the
// tenant. The home directory itself is kept as it is, because the
// provisioner owns its mode and owner.
func RestoreHome(baseDir string, archive io.Reader) error {
	home, err := os.OpenRoot(baseDir)
	if err != nil {
		return fmt.Errorf("open tenant home: %w", err)
	}
	defer home.Close() //nolint:errcheck // every write reports its own error

	if err := emptyHome(home); err != nil {
		return err
	}
	return placeArchive(home, ".", archive)
}

// checkRestoreHome runs as the tenant before any database is dropped. Check
// the live directory too: its existence and permissions were immaterial when
// root recreated it, but the unprivileged worker must keep it in place.
func checkRestoreHome(baseDir string) error {
	home, err := os.OpenRoot(baseDir)
	if err != nil {
		return fmt.Errorf("open tenant home: %w", err)
	}
	defer home.Close() //nolint:errcheck // read-only preflight
	if err := unix.Access(baseDir, unix.R_OK|unix.W_OK|unix.X_OK); err != nil {
		return fmt.Errorf("tenant home is not readable, writable and searchable: %w", err)
	}
	return nil
}

// RestorePaths places a granular restore's tree under dest, a directory
// relative to the tenant home: the home itself for an overwrite restore, a
// staging directory for a staged one. It merges with what is there: an entry
// at a restored name is replaced, everything else is left alone. Like
// RestoreHome it runs in the file worker as the tenant.
func RestorePaths(baseDir, dest string, archive io.Reader) error {
	if dest != "." {
		clean, err := restoreEntryName(dest)
		if err != nil {
			return fmt.Errorf("restore destination: %w", err)
		}
		dest = clean
	}
	home, err := os.OpenRoot(baseDir)
	if err != nil {
		return fmt.Errorf("open tenant home: %w", err)
	}
	defer home.Close() //nolint:errcheck // every write reports its own error

	if err := home.MkdirAll(dest, 0o700); err != nil {
		return fmt.Errorf("create restore destination %s: %w", dest, err)
	}
	return placeArchive(home, dest, archive)
}

// placeArchive writes every entry of archive under dest through the home
// handle. Every write resolves through an os.Root on the home: a symlink the
// tenant swaps in mid-restore can redirect a write within the home but never
// out of it. Entries keep their permission bits, modification times,
// symlinks and hard links; setuid and setgid bits and special files (FIFOs,
// sockets, devices) are not restored.
func placeArchive(home *os.Root, dest string, archive io.Reader) error {
	// Directory modes and times are applied last, deepest first, so a
	// read-only directory still receives its own contents.
	type restoredDir struct {
		name    string
		mode    os.FileMode
		modTime time.Time
	}
	var dirs []restoredDir
	tr := tar.NewReader(archive)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read restore archive: %w", err)
		}
		rel, err := restoreEntryName(hdr.Name)
		if err != nil {
			return err
		}
		name := path.Join(dest, rel)
		mode := os.FileMode(hdr.Mode & 0o777) // #nosec G115 -- masked to the permission bits before the conversion
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := placeDir(home, name); err != nil {
				return err
			}
			dirs = append(dirs, restoredDir{name: name, mode: mode, modTime: hdr.ModTime})
		case tar.TypeReg:
			if err := clearEntry(home, name); err != nil {
				return err
			}
			if err := restoreFile(home, name, tr, hdr.Size, mode, hdr.ModTime); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := clearEntry(home, name); err != nil {
				return err
			}
			if err := home.Symlink(hdr.Linkname, name); err != nil {
				return fmt.Errorf("restore symlink %s: %w", name, err)
			}
			if err := restoreSymlinkTime(home, name, hdr.ModTime); err != nil {
				return err
			}
		case tar.TypeLink:
			targetRel, err := restoreEntryName(hdr.Linkname)
			if err != nil {
				return err
			}
			if err := clearEntry(home, name); err != nil {
				return err
			}
			if err := home.Link(path.Join(dest, targetRel), name); err != nil {
				return fmt.Errorf("restore hard link %s: %w", name, err)
			}
		default:
			// FIFOs, sockets and devices are runtime state, not content a
			// restore has to bring back.
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		if err := home.Chmod(d.name, d.mode); err != nil {
			return fmt.Errorf("set mode of %s: %w", d.name, err)
		}
		if !d.modTime.IsZero() {
			if err := home.Chtimes(d.name, d.modTime, d.modTime); err != nil {
				return fmt.Errorf("set times of %s: %w", d.name, err)
			}
		}
	}
	if n, err := io.Copy(io.Discard, io.LimitReader(archive, maxRestorePadding+1)); err != nil {
		return fmt.Errorf("finish restore archive: %w", err)
	} else if n > maxRestorePadding {
		return errors.New("restore archive padding exceeds 1 MiB")
	}
	return nil
}

// restoreSymlinkTime changes the link itself, never the target (which may
// legitimately point outside the home). Resolve its parent through os.Root
// and keep that directory's descriptor for the no-follow timestamp update.
func restoreSymlinkTime(home *os.Root, name string, modTime time.Time) error {
	if modTime.IsZero() {
		return nil
	}
	dir, err := home.OpenFile(path.Dir(name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("open parent of symlink %s: %w", name, err)
	}
	defer dir.Close() //nolint:errcheck // read-only directory handle
	ts, err := unix.TimeToTimespec(modTime)
	if err != nil {
		return fmt.Errorf("convert timestamp of symlink %s: %w", name, err)
	}
	if err := unix.UtimesNanoAt(int(dir.Fd()), path.Base(name), []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("set times of symlink %s: %w", name, err)
	}
	return nil
}

// placeDir makes name a writable directory, keeping its existing contents
// and replacing anything else, a link included. A previous restore may have
// made it read-only; placeArchive reapplies the snapshot mode after writing.
func placeDir(home *os.Root, name string) error {
	info, err := home.Lstat(name)
	switch {
	case err == nil && info.IsDir():
		if info.Mode().Perm()&0o700 != 0o700 {
			if err := home.Chmod(name, info.Mode().Perm()|0o700); err != nil {
				return fmt.Errorf("make restore directory %s writable: %w", name, err)
			}
		}
		return nil
	case err == nil:
		if err := home.RemoveAll(name); err != nil {
			return fmt.Errorf("replace %s with a directory: %w", name, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("restore directory %s: %w", name, err)
	}
	if err := home.MkdirAll(name, 0o700); err != nil {
		return fmt.Errorf("restore directory %s: %w", name, err)
	}
	return nil
}

// clearEntry makes room for a restored entry at name: its parent exists, and
// whatever sat at name is gone. os.Root.RemoveAll unlinks a link rather than
// following it.
func clearEntry(home *os.Root, name string) error {
	if err := home.MkdirAll(path.Dir(name), 0o700); err != nil {
		return fmt.Errorf("restore parent of %s: %w", name, err)
	}
	if err := removeHomeEntry(home, name); err != nil {
		return fmt.Errorf("replace %s: %w", name, err)
	}
	return nil
}

// emptyHome removes every entry in the home.
func emptyHome(home *os.Root) error {
	dir, err := home.Open(".")
	if err != nil {
		return fmt.Errorf("open tenant home: %w", err)
	}
	names, readErr := dir.Readdirnames(-1)
	closeErr := dir.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return fmt.Errorf("list tenant home: %w", err)
	}
	for _, name := range names {
		if err := removeHomeEntry(home, name); err != nil {
			return fmt.Errorf("clear %s from tenant home: %w", name, err)
		}
	}
	return nil
}

// removeHomeEntry makes directories traversable and writable before removing
// their contents. A previous restore may have set even mode 000 on them; the
// tenant still owns them and can chmod them. All operations stay confined to
// the home, and symlinks are unlinked without visiting their targets.
func removeHomeEntry(home *os.Root, name string) error {
	// Keep ordinary unlink semantics when permissions already allow removal,
	// including empty or writable directories owned by another account.
	removeErr := home.RemoveAll(name)
	if !errors.Is(removeErr, fs.ErrPermission) {
		return removeErr
	}
	info, err := home.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return removeErr
	}
	if info.Mode().Perm()&0o700 != 0o700 {
		if err := home.Chmod(name, info.Mode().Perm()|0o700); err != nil {
			return err
		}
	}
	dir, err := home.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	names, readErr := dir.Readdirnames(-1)
	if err := errors.Join(readErr, dir.Close()); err != nil {
		return err
	}
	for _, child := range names {
		if err := removeHomeEntry(home, path.Join(name, child)); err != nil {
			return err
		}
	}
	return home.Remove(name)
}

// restoreEntryName accepts only a clean path relative to the home.
func restoreEntryName(name string) (string, error) {
	trimmed := strings.TrimSuffix(name, "/")
	clean := path.Clean(trimmed)
	if trimmed == "" || clean == "." || clean != trimmed || path.IsAbs(clean) ||
		clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsRune(clean, 0) {
		return "", fmt.Errorf("restore entry %q is not a path inside the home", name)
	}
	return clean, nil
}

func restoreFile(home *os.Root, name string, r io.Reader, size int64, mode os.FileMode, modTime time.Time) (retErr error) {
	f, err := home.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("restore file %s: %w", name, err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close %s: %w", name, err))
		}
	}()
	if _, err := io.CopyN(f, r, size); err != nil {
		return fmt.Errorf("restore file %s: %w", name, err)
	}
	if err := f.Chmod(mode); err != nil {
		return fmt.Errorf("set mode of %s: %w", name, err)
	}
	if !modTime.IsZero() {
		if err := home.Chtimes(name, modTime, modTime); err != nil {
			return fmt.Errorf("set times of %s: %w", name, err)
		}
	}
	return nil
}

// RestoreHome replaces the tenant home's contents with the tar stream on
// archive, running the worker as the tenant. The agent builds the stream from
// its root-only restore tree, which the dropped worker could not open itself.
func (w *WorkerClient) RestoreHome(ctx context.Context, tenant *TenantInfo, archive io.Reader) error {
	_, err := w.run(ctx, tenant, archive, "restore-home")
	return err
}

// RestorePaths places the tar stream on archive under dest in the tenant
// home, running the worker as the tenant.
func (w *WorkerClient) RestorePaths(ctx context.Context, tenant *TenantInfo, dest string, archive io.Reader) error {
	_, err := w.run(ctx, tenant, archive, "restore-paths", "--file-destination", dest)
	return err
}

// CheckRestoreHome verifies the live home's accessibility as the tenant without
// changing it. The backup runner calls this before any destructive restore step.
func (w *WorkerClient) CheckRestoreHome(ctx context.Context, tenant *TenantInfo) error {
	_, err := w.run(ctx, tenant, nil, "check-restore-home")
	return err
}
