package backend

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/emersion/go-webdav"

	"github.com/pidginhost/ph-panel-agent/internal/dav/store"
	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// Collections live in the tenant home, and the tenant can replace any entry
// below it with a symbolic link or a FIFO at any moment, also between a
// check and the operation that follows it. The backend runs as root, so an
// operation reaches its directory once, from the tenant home one entry at a
// time without following links (internal/tenantfs), and reads, creates,
// chowns, renames and removes entries only relative to that directory
// handle. A link swapped in after the handle was opened changes nothing the
// operation touches.

const (
	resourceMode = 0o600
	// maxResourceBytes bounds tenant-controlled files even when they were
	// written outside DAV. It accommodates the largest supported import.
	maxResourceBytes = 4 << 20
	// resourceTempPrefix starts the name of the temporary file a resource
	// write renames into place. It never ends in .ics or .vcf, so listings
	// never show it.
	resourceTempPrefix = ".dav-tmp-"
)

// errCollectionMissing is the cause of the DAV 404 openCollection returns
// for a collection that does not exist.
var errCollectionMissing = errors.New("collection missing")

var errResourceTooLarge = fmt.Errorf("resource exceeds %d bytes", maxResourceBytes)

// resourceBuffer bounds encoding as well as the eventual file, so a PUT
// cannot create a resource that subsequent reads would refuse.
type resourceBuffer struct {
	body bytes.Buffer
}

func (b *resourceBuffer) Write(p []byte) (int, error) {
	if len(p) > maxResourceBytes-b.body.Len() {
		return 0, errResourceTooLarge
	}
	return b.body.Write(p)
}

func encodeResource(encode func(io.Writer) error) ([]byte, error) {
	var buf resourceBuffer
	if err := encode(&buf); err != nil {
		if errors.Is(err, errResourceTooLarge) {
			return nil, webdav.NewHTTPError(http.StatusRequestEntityTooLarge, errResourceTooLarge)
		}
		return nil, fmt.Errorf("dav/backend: encode resource: %w", err)
	}
	return buf.body.Bytes(), nil
}

// withClose adds a close failure to err. Without one, err is returned as is:
// go-webdav recognises its HTTP status errors only unwrapped.
func withClose(err, closeErr error) error {
	if closeErr == nil {
		return err
	}
	return errors.Join(err, closeErr)
}

// openCollection opens the existing collection slug in .dav/<subdir>. A
// collection that is missing or not a directory is a DAV 404 wrapping
// errCollectionMissing; a link in its place is an error.
func openCollection(paths store.Paths, subdir, slug, kind string) (*tenantfs.Dir, error) {
	parent, err := store.OpenCollections(paths, subdir)
	if err != nil {
		return nil, err
	}
	coll, err := parent.OpenDir(slug)
	if closeErr := parent.Close(); closeErr != nil {
		return nil, errors.Join(err, closeErr, coll.Close())
	}
	switch {
	case err == nil:
		return coll, nil
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return nil, webdav.NewHTTPError(http.StatusNotFound, fmt.Errorf("dav/backend: %s %w", kind, errCollectionMissing))
	default:
		return nil, fmt.Errorf("dav/backend: open %s collection %s: %w", kind, slug, err)
	}
}

// ensureCollection creates collection slug in .dav/<subdir> when it is
// missing and reconciles it to the tenant, all through handles.
func (b *Backend) ensureCollection(paths store.Paths, subdir, slug string, id state.TenantIdentity) (err error) {
	parent, err := store.OpenCollections(paths, subdir)
	if err != nil {
		return err
	}
	defer func() { err = withClose(err, parent.Close()) }()
	b.runBeforeUse()
	if err := store.SeedCollection(parent, slug, id); err != nil {
		return fmt.Errorf("dav/backend: create collection %s: %w", slug, err)
	}
	return nil
}

// requireCollection reports a collection that is missing or not a
// directory as a DAV 404 for kind.
func requireCollection(paths store.Paths, subdir, slug, kind string) error {
	coll, err := openCollection(paths, subdir, slug, kind)
	if errors.Is(err, errCollectionMissing) {
		return davNotFound(kind)
	}
	if err != nil {
		return err
	}
	return coll.Close()
}

// Read a bounded batch into the request's scratch space, then account for
// retained names before extending the sorted list. Even entries that are
// later skipped occupy space while the directory is being read.
func listingNames(ctx context.Context, dir *tenantfs.Dir) (names []string, err error) {
	req := requestFrom(ctx)
	if err := req.reserveRead(); err != nil {
		return nil, err
	}
	f, err := dir.File()
	if err != nil {
		return nil, err
	}
	defer func() { err = withClose(err, f.Close()) }()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := f.Readdirnames(256)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("read directory %s: %w", dir.Path(), err)
		}
		// Allow for string headers and slice growth as well as name bytes.
		cost := int64(len(batch)) * 64
		for _, name := range batch {
			cost += int64(len(name))
		}
		if err := req.charge(cost); err != nil {
			return nil, err
		}
		names = append(names, batch...)
		if errors.Is(err, io.EOF) {
			break
		}
	}
	slices.Sort(names)
	return names, nil
}

// collectionSlugs lists the collections in .dav/<subdir>: the directories
// whose names are valid slugs, inspected without following links.
func collectionSlugs(ctx context.Context, paths store.Paths, subdir string) (_ []string, err error) {
	dir, err := store.OpenCollections(paths, subdir)
	if err != nil {
		return nil, err
	}
	defer func() { err = withClose(err, dir.Close()) }()
	names, err := listingNames(ctx, dir)
	if err != nil {
		return nil, fmt.Errorf("dav/backend: read %s dir: %w", subdir, err)
	}
	slugs := make([]string, 0, len(names))
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !isValidSlug(name) {
			continue
		}
		info, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("dav/backend: inspect %s/%s: %w", subdir, name, err)
		}
		if info.IsDir() {
			if err := requestFrom(ctx).chargeObject(); err != nil {
				return nil, err
			}
			slugs = append(slugs, name)
		}
	}
	return slugs, nil
}

// readObject reads resource from the collection slug in .dav/<subdir>. A
// missing collection or resource is a DAV 404; a link, a FIFO or another
// non-regular file is an error, found without blocking.
func (b *Backend) readObject(ctx context.Context, paths store.Paths, subdir, slug, kind, resource string) (_ []byte, err error) {
	// A multiget calls this for each of thousands of names.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := requestFrom(ctx).chargeObject(); err != nil {
		return nil, err
	}
	coll, err := openCollection(paths, subdir, slug, kind)
	if err != nil {
		return nil, err
	}
	defer func() { err = withClose(err, coll.Close()) }()
	b.runBeforeUse()
	body, err := readCollectionResource(coll, resource)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, davNotFound("resource missing")
		}
		return nil, fmt.Errorf("dav/backend: read resource: %w", err)
	}
	return body, nil
}

// eachObject calls fn with the name and body of every object in the
// collection slug in .dav/<subdir>, in name order. PUT accepts arbitrary
// valid resource names, so recognize its encoded objects without a suffix.
// Directories are skipped; a link, a FIFO or another non-regular
// file among the objects is an error, found without blocking. An object over
// the size or content limits is left out and logged, so that one file cannot
// make the collection unreadable; reading it by name reports the error.
func (b *Backend) eachObject(ctx context.Context, paths store.Paths, subdir, slug, kind, suffix string, fn func(name string, body []byte) error) (err error) {
	coll, err := openCollection(paths, subdir, slug, kind)
	if err != nil {
		return err
	}
	defer func() { err = withClose(err, coll.Close()) }()
	b.runBeforeUse()
	names, err := listingNames(ctx, coll)
	if err != nil {
		return fmt.Errorf("dav/backend: list %s objects: %w", kind, err)
	}
	refused, firstRefused := 0, ""
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		standardName := strings.HasSuffix(name, suffix)
		if !standardName && store.ValidateUID(name) != nil {
			continue
		}
		info, err := coll.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("dav/backend: inspect %s object %s: %w", kind, name, err)
		}
		if info.IsDir() || (!standardName && !info.IsRegular()) {
			continue
		}
		if err := requestFrom(ctx).chargeObject(); err != nil {
			return err
		}
		body, err := readCollectionResource(coll, name)
		if err != nil {
			err = fmt.Errorf("dav/backend: read %s object %s: %w", kind, name, err)
		} else if standardName || (suffix == ".ics" && bytes.HasPrefix(body, []byte("BEGIN:VCALENDAR\r\n"))) ||
			(suffix == ".vcf" && bytes.HasPrefix(body, []byte("BEGIN:VCARD\r\n"))) {
			err = fn(name, body)
		}
		if errors.Is(err, errResourceTooLarge) || errors.Is(err, errResourceContent) {
			if refused++; refused == 1 {
				firstRefused = name
			}
			continue
		}
		if err != nil {
			return err
		}
	}
	if refused > 0 {
		slog.Warn("DAV listing left out objects over the supported limits",
			"collection", coll.Path(), "count", refused, "first", firstRefused)
	}
	return nil
}

// readCollectionResource reads resource in coll. It never follows a link or
// blocks on a FIFO, refuses anything but a regular file, and a missing
// resource satisfies errors.Is(err, fs.ErrNotExist). Both the descriptor's
// size and the read are bounded, since the tenant can grow an open file.
func readCollectionResource(coll *tenantfs.Dir, resource string) ([]byte, error) {
	f, info, err := coll.OpenFile(resource)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info.Size > maxResourceBytes {
		return nil, errResourceTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(f, maxResourceBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", f.Name(), err)
	}
	if len(body) > maxResourceBytes {
		return nil, errResourceTooLarge
	}
	return body, nil
}

// writeResource replaces resource in coll with body: a new temporary file
// gets the private mode and the tenant's ownership through its descriptor,
// is synced, and is renamed over resource, whatever entry sits there.
func writeResource(coll *tenantfs.Dir, resource string, body []byte, id state.TenantIdentity) error {
	err := coll.ReplaceFile(resource, tenantfs.ReplaceOptions{
		TempPrefix: resourceTempPrefix,
		Perm:       resourceMode,
		Chown: func(f *os.File) error {
			if err := f.Chown(id.UID, id.GID); err != nil {
				return fmt.Errorf("chown temp file: %w", err)
			}
			return nil
		},
		Sync: true,
	}, func(w io.Writer) error {
		_, err := w.Write(body)
		return err
	})
	if err != nil {
		return fmt.Errorf("dav/backend: write resource: %w", err)
	}
	return nil
}

// requireResource checks that resource in coll is a regular file, reporting
// a missing one as a DAV 404 for kind.
func requireResource(coll *tenantfs.Dir, resource, kind string) error {
	info, err := coll.Lstat(resource)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return davNotFound(kind)
	case err != nil:
		return fmt.Errorf("dav/backend: inspect %s: %w", kind, err)
	case !info.IsRegular():
		return fmt.Errorf("dav/backend: %s %s is not a regular file", kind, resource)
	}
	return nil
}

// removeResource unlinks resource in coll; a link there is removed itself.
func removeResource(coll *tenantfs.Dir, resource, kind string) error {
	if err := coll.Remove(resource); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return davNotFound(kind)
		}
		return fmt.Errorf("dav/backend: delete %s: %w", kind, err)
	}
	return nil
}
