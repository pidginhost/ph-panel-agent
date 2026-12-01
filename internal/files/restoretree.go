package files

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// errRestoreStopped unblocks the archive writer once the tenant's worker has
// returned, whether it finished or failed.
var errRestoreStopped = errors.New("restore worker stopped")

// StreamTree archives the agent-owned tree at src (see WriteTreeArchive) and
// hands the stream to consume, which passes it to the tenant's file worker.
// Root only ever reads its own restore tree; the worker writes the home. A
// worker that returns before reading the whole stream fails the restore.
func StreamTree(ctx context.Context, src string, consume func(io.Reader) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pr, pw := io.Pipe()
	written := make(chan error, 1)
	go func() {
		err := WriteTreeArchive(pw, src)
		// A nil error closes the stream cleanly; anything else reaches the
		// worker as a read error.
		pw.CloseWithError(err)
		written <- err
	}()
	consumeErr := consume(pr)
	pr.CloseWithError(errRestoreStopped)
	archiveErr := <-written
	switch {
	case consumeErr != nil && archiveErr != nil && !errors.Is(archiveErr, errRestoreStopped):
		return errors.Join(consumeErr, archiveErr)
	case consumeErr != nil:
		return consumeErr
	case archiveErr != nil:
		return fmt.Errorf("read restored tree: %w", archiveErr)
	}
	return nil
}

// fileKey identifies an inode, so hard links travel as links.
type fileKey struct {
	dev uint64
	ino uint64
}

// WriteTreeArchive streams the tree at src as tar: directories, regular
// files, symlinks and hard links, with permission bits and modification
// times. src is an agent-owned, root-only restore tree, so reading it as root
// reads nothing a tenant can change, and its symlinks are archived as links,
// never followed. PAX headers preserve subsecond modification times. Special
// files are left out.
func WriteTreeArchive(w io.Writer, src string) error {
	tw := tar.NewWriter(w)
	links := make(map[fileKey]string)
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == src {
			return nil
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			return tw.WriteHeader(&tar.Header{
				Format:   tar.FormatPAX,
				Typeflag: tar.TypeDir,
				Name:     name + "/",
				Mode:     int64(info.Mode().Perm()),
				ModTime:  info.ModTime(),
			})
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return tw.WriteHeader(&tar.Header{Format: tar.FormatPAX, Typeflag: tar.TypeSymlink, Name: name, Linkname: target, ModTime: info.ModTime()})
		case info.Mode().IsRegular():
			if key, ok := hardLinkKey(info); ok {
				if first, seen := links[key]; seen {
					return tw.WriteHeader(&tar.Header{Format: tar.FormatPAX, Typeflag: tar.TypeLink, Name: name, Linkname: first, ModTime: info.ModTime()})
				}
				links[key] = name
			}
			return writeTreeFile(tw, p, name)
		default:
			return nil
		}
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// writeTreeFile archives one regular file, sized from the descriptor it
// reads so the header and body always agree.
func writeTreeFile(tw *tar.Writer, p, name string) error {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- p is inside the agent's own root-only restore tree
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("restored entry %s is not a regular file", name)
	}
	if err := tw.WriteHeader(&tar.Header{
		Format:   tar.FormatPAX,
		Typeflag: tar.TypeReg,
		Name:     name,
		Mode:     int64(info.Mode().Perm()),
		Size:     info.Size(),
		ModTime:  info.ModTime(),
	}); err != nil {
		return err
	}
	if _, err := io.CopyN(tw, f, info.Size()); err != nil {
		return fmt.Errorf("archive %s: %w", name, err)
	}
	return nil
}

func hardLinkKey(info fs.FileInfo) (fileKey, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink < 2 {
		return fileKey{}, false
	}
	return fileKey{
		dev: uint64(st.Dev), // #nosec G115 -- the device id is only compared for equality, so a sign change cannot alias two devices
		ino: st.Ino,
	}, true
}
