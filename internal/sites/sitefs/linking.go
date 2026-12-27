package sitefs

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"syscall"
	"time"
)

// build says how an extraction makes files. The zero value is what Extract
// does: every file is written and shares nothing.
type build struct {
	link bool   // link unchanged files to the live version, keep a manifest
	base string // live release id, "" without one
	// sync puts the whole version on disk before it gets its name. Settling
	// does it later, but only for what the version before did not have: what
	// two versions share it takes for flushed with the first of them.
	sync bool
	// history makes room on a full quota, nil when nothing may go for it.
	history *room
}

// extractLinked is extract that saves disk: a file whose content the live
// version has at the same path becomes a hard link to it, with its time. An
// edit in place then shows in both versions, so the caller must end the
// sharing right after the switch. The list of files is kept as
// releases/<releaseID>.manifest. history is as in build.
func extractLinked(home *os.Root, archive *os.File, domain, releaseID string, lim Limits, spare *uint64, history *room, now time.Time) (*Extracted, error) {
	s, err := openSiteOf(home, domain, true)
	if err != nil {
		return nil, err
	}
	how := build{link: true, base: s.links().Current, history: history}
	how.sync, err = s.unsynced()
	s.close()
	if err != nil {
		return nil, err
	}
	return extractFrom(home, home, archive, domain, releaseID, lim, spare, how, now)
}

// unsynced reports whether files of the live version may not be on disk: its
// settling failed, or it was made without the setting, and then it has no list
// of its files. Without a live version nothing will be settled after the switch.
func (s *site) unsynced() (bool, error) {
	if !s.current.exists || s.pending() != "" {
		return true, nil
	}
	list, err := lstatFile(s.releases, s.current.id+manifestSuffix)
	return list == nil, err
}

// linkName is where a link waits before it replaces a written file. No
// version has such a name: leftOut drops names that start with a dot.
const linkName = tmpPrefix + "link"

// linking is what one extraction shares with the live version.
type linking struct {
	site    *os.Root // sites/<domain>
	version *os.Root // the version being made
	live    *os.Root // the live version, nil without one
	// from and to are the folders of live and version in site.
	from, to string
	// keys are the keys of the files made so far, by path.
	keys map[string]string
}

// roomFor is what a copy of rel may still take of the disk, nil for no bound
// or when diskBytes counted the file already.
func (p *plan) roomFor(rel string) *uint64 {
	if !p.uncounted[rel] {
		return nil
	}
	return p.room
}

// openLinking opens what the version in releases/tmp is linked from.
func (p *plan) openLinking(home *os.Root, releasesDir, tmp string) (*linking, error) {
	siteDir, releases := path.Split(releasesDir)
	site, err := home.OpenRoot(path.Clean(siteDir))
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", siteDir, err)
	}
	l := &linking{site: site, to: releases + "/" + tmp, keys: map[string]string{}}
	if p.how.base != "" {
		l.from = releases + "/" + p.how.base
		if l.live, err = openFolder(site, l.from, siteDir+l.from); err != nil {
			l.close()
			return nil, err
		}
	}
	return l, nil
}

func (l *linking) close() {
	for _, r := range []*os.Root{l.version, l.live, l.site} {
		if r != nil {
			_ = r.Close() // every write through them is checked
		}
	}
}

// reference makes rel from the live file an incremental upload names. room is
// as in linkOrCopy.
func (l *linking) reference(ref *referenceReader, rel string, room *uint64, now time.Time) error {
	before, err := ref.file.Stat()
	if err != nil {
		return fmt.Errorf("inspect live %s: %w", rel, err)
	}
	if _, err := io.Copy(io.Discard, ref); err != nil {
		return fmt.Errorf("read live %s: %w", rel, err)
	}
	if !ref.verified() {
		return baseChanged()
	}
	linked, err := linkOrCopy(l.site, l.from+"/"+rel, l.to+"/"+rel, ref.file, ref.size, 1, room, now)
	if err != nil {
		return err
	}
	key := hex.EncodeToString(ref.sum)
	if linked {
		same, err := unchanged(ref.file, before)
		if err != nil {
			return err
		}
		if !same {
			return baseChanged()
		}
	} else {
		// The copy read the file once more, so the check of the first
		// reading says nothing about it.
		info, err := l.version.Lstat(rel)
		if err != nil {
			return fmt.Errorf("inspect %s: %w", rel, err)
		}
		copied, err := fileKey(l.version, rel, info)
		if err != nil {
			return err
		}
		if copied != key {
			return baseChanged()
		}
	}
	l.keys[rel] = key
	return nil
}

// share replaces the written file rel by a link when the live file at that
// path holds the same, and reports whether it did. The written file is right
// whatever the tenant does to the live one meanwhile, so in doubt it stays.
func (l *linking) share(rel string, size int64, key string) (bool, error) {
	l.keys[rel] = key
	if l.live == nil {
		return false, nil
	}
	f, err := referenceFile(l.live, rel, size)
	if err != nil {
		return false, nil //nolint:nilerr // no such live file: the version keeps its own
	}
	defer f.Close() //nolint:errcheck // read-only
	before, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect live %s: %w", rel, err)
	}
	if !linkable(before) {
		return false, nil
	}
	h := fileHash(rel)
	n, err := io.Copy(h, io.LimitReader(f, size+1))
	if err != nil || n != size || hex.EncodeToString(h.Sum(nil)) != key {
		return false, nil //nolint:nilerr // publishing again also repairs a live file that cannot be read
	}
	tmp := l.to + "/" + linkName
	linked, err := tryLink(l.site, l.from+"/"+rel, tmp, f, 1)
	var changed *Error
	if errors.As(err, &changed) {
		return false, nil
	}
	if err != nil || !linked {
		return false, err
	}
	same, err := unchanged(f, before)
	if err != nil || !same {
		return false, errors.Join(err, l.site.Remove(tmp))
	}
	if err := rename(l.site, tmp, l.to+"/"+rel); err != nil {
		return false, fmt.Errorf("replace %s by a link: %w", rel, err)
	}
	return true, nil
}

// takeBack removes what is there of file rel, so it can be made again.
func (l *linking) takeBack(rel string) error {
	return errors.Join(removeFile(l.version, rel), removeFile(l.version, linkName))
}

// keepManifest stores the list of files of the version as
// releases/<id>.manifest.
func (p *plan) keepManifest(releases *os.Root, l *linking, id string, now time.Time) error {
	m, err := scanManifest(l.version, l.keys)
	if err != nil {
		return err
	}
	m.ID, m.Created, m.Config = id, now.UTC(), p.settings
	return p.how.history.retry(func() error { return writeManifest(releases, id+manifestSuffix, m) })
}

// linkable reports whether a file may get a second name: a plain file of the
// tenant, readable by nginx, that has no other name. The customer may write
// to another name of it at any time.
func linkable(info fs.FileInfo) bool { return linkableAs(info, 1) }

// linkableAs is linkable of a file that may have that many names already,
// all of them ours.
func linkableAs(info fs.FileInfo, names uint64) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode() == 0o644 && uint64(st.Nlink) <= names && int64(st.Uid) == int64(os.Geteuid())
}

// unchanged reports whether f still is as before says. The time shows an
// edit that kept the size.
func unchanged(f *os.File, before fs.FileInfo) (bool, error) {
	now, err := f.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", f.Name(), err)
	}
	return now.Size() == before.Size() && now.ModTime().Equal(before.ModTime()), nil
}

// hardLink makes one hard link. Tests replace it to change files meanwhile.
var hardLink = (*os.Root).Link

// linkOrCopy makes to from the verified file at from, which src has open and
// which had size bytes when it was verified. Both are paths in site, the
// folder of the site. to is another name of the file, unless that one may not
// get one or has more than names already: then to is a copy with mode 0644 and
// time now. A copy takes its blocks from room, nil for no bound, and is
// refused as on a full disk when they do not fit. It reads src again: the
// caller checks its content. After an error to is not there.
func linkOrCopy(site *os.Root, from, to string, src *os.File, size int64, names uint64, room *uint64, now time.Time) (linked bool, err error) {
	linked, err = tryLink(site, from, to, src, names)
	if err != nil || linked {
		return linked, err
	}
	info, err := src.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", from, err)
	}
	// Room was found for the file as it was verified.
	if info.Size() != size {
		return false, baseChanged()
	}
	need := diskBlocks(uint64(size)) * diskBlock // #nosec G115 -- a file size is never negative
	if room != nil {
		if need > *room {
			return false, fmt.Errorf("a copy of %s needs %d bytes of disk and %d are to spare: %w", from, need, *room, syscall.ENOSPC)
		}
		*room -= need
	}
	f, err := createFile(site, to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if room != nil {
			*room += need
		}
		return false, fmt.Errorf("create %s: %w", to, err)
	}
	n := size
	if !cloneRange(f, src, n) {
		n, err = copyBody(f, io.NewSectionReader(src, 0, n+1))
	}
	if err == nil {
		// Whatever the umask of the worker.
		err = f.Chmod(0o644)
	}
	if err = errors.Join(err, closeFile(f)); err == nil {
		err = site.Chtimes(to, now, now)
	}
	switch {
	case err != nil:
		err = fmt.Errorf("copy %s to %s: %w", from, to, err)
	case n != size:
		err = baseChanged()
	default:
		return false, nil
	}
	if room != nil {
		*room += need
	}
	return false, removeMade(site, to, err)
}

// tryLink makes to another name of the file at from, which src has open. It
// reports false when that file may not have one, as with more than names.
func tryLink(site *os.Root, from, to string, src *os.File, names uint64) (bool, error) {
	info, err := src.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", from, err)
	}
	if !linkableAs(info, names) {
		return false, nil
	}
	err = hardLink(site, from, to)
	switch {
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EMLINK), errors.Is(err, syscall.EXDEV):
		return false, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, baseChanged()
	case err != nil:
		return false, fmt.Errorf("link %s to %s: %w", to, from, err)
	}
	// The name may lead to another file by now: only the open one was
	// checked.
	made, err := site.Lstat(to)
	switch {
	case err != nil:
		err = fmt.Errorf("inspect %s: %w", to, err)
	case !os.SameFile(info, made) || made.Size() != info.Size() || made.Mode() != info.Mode():
		err = baseChanged()
	default:
		return true, nil
	}
	return false, removeMade(site, to, err)
}

// removeMade removes the file a failed step made and returns why it failed.
// When that fails too, it is a failure and not the customer's mistake.
func removeMade(site *os.Root, name string, cause error) error {
	if err := site.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s after %v: %w", name, cause, err)
	}
	return cause
}
