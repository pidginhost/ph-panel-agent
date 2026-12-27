package sitefs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// KeepOthers reserves one rollback slot for the version that was live
// immediately before the current one, even after a manual rollback.
const KeepOthers = 1

const (
	linkCurrent  = "current"
	linkPrevious = "previous"
	// tmpPrefix starts every name a run writes before renaming it into
	// place: a version, its settings file, a link.
	tmpPrefix = ".tmp-"
	// leftoverAge is when a temporary name is surely not the one an
	// extraction is writing right now.
	leftoverAge = time.Hour
	// maxListed bounds a list of versions. The tenant can fill the folder,
	// and each listed version is counted.
	maxListed = 50
)

// maxScanned bounds how many names of the folder of versions one call
// reads. Tests lower it.
var maxScanned = MaxEntries

// removeRounds bounds the scans of one removal. One and a last look are
// enough unless the folder holds more names than a scan reads, or the tenant
// keeps adding versions.
const removeRounds = 5

// site is the folder of one site in a home, opened folder by folder. A
// link or file in place of a folder is the tenant's doing and refused, so
// nothing outside the site is ever reached. Folders that do not exist are
// nil.
type site struct {
	top      *os.Root // sites
	dir      *os.Root // sites/<domain>
	releases *os.Root // sites/<domain>/releases
	// revisions and objects hold the earlier versions. openRevisions opens
	// them, not openSite.
	revisions *os.Root // sites/<domain>/revisions
	objects   *os.Root // sites/<domain>/revisions/objects
	path      string   // sites/<domain>, as messages show it
	current   link
	previous  link
	// keptAssets is where previous leads once the version before is settled.
	// It is no version, so previous is then empty.
	keptAssets link
	// keeps says that the account has revisions, badAssets why the assets
	// previous leads to cannot be used then. Without revisions the site is
	// not opened at all.
	keeps     bool
	badAssets error
	// unfinished is the version on the release volume whose adoption was
	// stopped. Only the managed worker looks for it.
	unfinished string
}

// link is what current or previous names.
type link struct {
	managed bool
	assets  bool   // leads to assets/<id>, not to a version
	id      string // the release id in the link, "" when there is no link
	present bool
	exists  bool // whether that version is there
	// ready is a version replaced that is not settled yet, as any previous
	// names, but the link leads to its finished assets already.
	ready bool
}

func openSite(home *os.Root, domain string) (*site, error) {
	return openSiteOf(home, domain, false)
}

// openSiteOf is openSite for an account with revisions if keeps is set. The
// assets kept for open pages must not stop its publishes, so there the caller
// decides about badAssets.
func openSiteOf(home *os.Root, domain string, keeps bool) (*site, error) {
	if !ValidDomain(domain) {
		return nil, fmt.Errorf("site %q is not a domain name", domain)
	}
	s := &site{path: "sites/" + domain, keeps: keeps}
	if err := s.open(home, domain); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *site) open(home *os.Root, domain string) error {
	var err error
	if s.top, err = openFolder(home, "sites", "sites"); err != nil {
		return err
	}
	if s.dir, err = openFolder(s.top, domain, s.path); err != nil {
		return err
	}
	if s.releases, err = openFolder(s.dir, "releases", s.path+"/releases"); err != nil {
		return err
	}
	if s.current, err = s.readLink(linkCurrent); err != nil {
		return err
	}
	previous, err := s.readLink(linkPrevious)
	if err != nil {
		return err
	}
	if previous.assets {
		s.keptAssets = previous
	} else {
		s.previous = previous
	}
	return nil
}

func (s *site) close() {
	for _, r := range []*os.Root{s.objects, s.revisions, s.releases, s.dir, s.top} {
		if r != nil {
			_ = r.Close() // read-only handles; every write through them is checked
		}
	}
}

// openFolder opens parent/name, nil when it does not exist. Anything but a
// folder there, or a folder swapped while it was opened, is a conflict.
func openFolder(parent *os.Root, name, shown string) (*os.Root, error) {
	if parent == nil {
		return nil, nil
	}
	info, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", shown, err)
	}
	if !info.IsDir() {
		return nil, pathConflict(shown)
	}
	r, err := parent.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", shown, err)
	}
	opened, err := r.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		_ = r.Close() // nothing was written through it
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", shown, err)
		}
		return nil, pathConflict(shown)
	}
	return r, nil
}

// readLink reads current or previous. A link must be relative and name a
// version, "releases/<id>": nginx follows it only when the link and its
// target have one owner, and anything else may lead out of the site. Only
// previous may also name the assets of a settled version, "assets/<id>", or
// of one that is being settled, readyAssets+"<id>".
func (s *site) readLink(name string) (link, error) {
	if s.dir == nil {
		return link{}, nil
	}
	shown := s.path + "/" + name
	info, err := s.dir.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return link{}, nil
	}
	if err != nil {
		return link{}, fmt.Errorf("inspect %s: %w", shown, err)
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return link{}, notALink(shown)
	}
	target, err := s.dir.Readlink(name)
	if err != nil {
		return link{}, fmt.Errorf("read %s: %w", shown, err)
	}
	// Managed links are never followed through the home. Only the
	// managed worker can resolve them against its separate, trusted root.
	if id, ok := strings.CutPrefix(target, "managed/"); ok && ValidReleaseID(id) {
		return link{id: id, present: true, managed: true}, nil
	}
	if id, ok := strings.CutPrefix(target, assetsFolder+"/"); ok && name == linkPrevious && ValidReleaseID(id) {
		exists, err := s.hasAssets(id)
		if err != nil {
			if !s.keeps {
				return link{}, err
			}
			s.badAssets = err
		}
		return link{id: id, present: true, assets: true, exists: exists}, nil
	}
	id, ok := strings.CutPrefix(target, "releases/")
	ready := false
	if !ok && (name == linkPrevious || name == managedPrior) {
		id, ok = strings.CutPrefix(target, readyAssets)
		ready = ok
	}
	if !ok || !ValidReleaseID(id) {
		return link{}, refuse(CodePathConflict, "%s points to %s, which is not a version of this site; remove the link and try again.", quote(shown), quote(target))
	}
	exists, err := s.version(id)
	if err != nil {
		return link{}, err
	}
	return link{id: id, present: true, exists: exists, ready: ready}, nil
}

func notALink(name string) error {
	return refuse(CodePathConflict, "%s in the home is not a link; move it away and try again.", quote(name))
}

func notAFile(name string) error {
	return refuse(CodePathConflict, "%s in the home is not a file; move it away and try again.", quote(name))
}

// settingsConflict refuses a folder in place of the settings file of
// version id: it holds what the tenant put there, which is not ours to
// remove.
func (s *site) settingsConflict(id string) error {
	shown := s.path + "/releases/" + id + ".toml"
	info, err := s.releases.Lstat(id + ".toml")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect %s: %w", shown, err)
	}
	if info.IsDir() {
		return notAFile(shown)
	}
	return nil
}

// removeSettings removes the settings file of version id.
func (s *site) removeSettings(id string) error {
	if err := s.settingsConflict(id); err != nil {
		return err
	}
	if err := s.releases.Remove(id + ".toml"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove settings file of %s: %w", id, err)
	}
	return nil
}

func releaseLive(id string) error {
	return refuse(CodeReleaseLive, "The version %s is live; make another version live before deleting it.", quote(id))
}

func releaseMissing(id string) error {
	return refuse(CodeReleaseMissing, "The version %s is not kept on the server.", quote(id))
}

// version reports whether releases/<id> is a version.
func (s *site) version(id string) (bool, error) {
	if s.releases == nil {
		return false, nil
	}
	shown := s.path + "/releases/" + id
	info, err := s.releases.Lstat(id)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", shown, err)
	}
	if !info.IsDir() {
		return false, pathConflict(shown)
	}
	return true, nil
}

// links names the versions the links lead to; a link to a version that is
// gone counts as no link.
func (s *site) links() Links {
	var l Links
	if s.current.exists {
		l.Current = s.current.id
	}
	if s.previous.exists {
		l.Previous = s.previous.id
	} else if s.previous.ready {
		// Set aside by a settling that was stopped. Only its assets are left.
		l.PreviousAssets = s.previous.id
	}
	if s.keptAssets.exists || s.badAssets != nil {
		// Also when they cannot be used, so that an undo puts the link back.
		l.PreviousAssets = s.keptAssets.id
	}
	return l
}

// tempLinks are the names a link is made under before it is renamed over
// current or previous.
var tempLinks = []string{tmpPrefix + linkCurrent, tmpPrefix + linkPrevious}

// clearTempLinks removes the temporary links a killed run left. Anything
// else under their names is not ours to remove.
func (s *site) clearTempLinks() (removed int, err error) {
	for _, name := range tempLinks {
		info, err := s.dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return removed, fmt.Errorf("inspect %s/%s: %w", s.path, name, err)
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			return removed, notALink(s.path + "/" + name)
		}
		if err := s.dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return removed, fmt.Errorf("remove %s/%s: %w", s.path, name, err)
		}
		removed++
	}
	return removed, nil
}

// makeLink makes one link. Tests replace it to run out of space.
var makeLink = (*os.Root).Symlink

// point makes name lead to version id. The link is made under a temporary
// name and renamed over the old one, so a reader always finds one of the
// two.
func (s *site) point(name, id string) error {
	return s.pointTo(name, "releases/"+id)
}

func (s *site) pointTo(name, target string) error {
	tmp := tmpPrefix + name
	if err := makeLink(s.dir, target, tmp); err != nil {
		if quotaFull(err) {
			// A link takes a file of the quota too.
			return refuse(CodeQuotaExceeded, "The account has no disk space or number of files left to switch versions; delete something and try again.")
		}
		return fmt.Errorf("create link %s: %w", tmp, err)
	}
	if err := rename(s.dir, tmp, name); err != nil {
		return fmt.Errorf("replace %s: %w", name, err)
	}
	return nil
}

// Activate makes a version live: previous is pointed at the version being
// replaced, then current is replaced by a rename, so the site is never
// without current. It returns the links as they were, for SetLinks to put
// back. The live version again changes nothing. A run killed between the
// two steps leaves previous and current both on the old version, still
// served, and loses the links it would have returned. A retry completes
// the switch and returns the old version as both links, so undoing that
// retry keeps the site on the old version but cannot bring back the
// previous of before the first run. SetLinks with links the caller kept
// puts them back exactly.
func Activate(home *os.Root, domain, releaseID string) (before Links, err error) {
	if err := CheckSite(domain, releaseID); err != nil {
		return Links{}, err
	}
	s, err := openSite(home, domain)
	if err != nil {
		return Links{}, err
	}
	defer s.close()
	return s.activate(releaseID)
}

func (s *site) activate(releaseID string) (before Links, err error) {
	before = s.links()
	exists, err := s.version(releaseID)
	if err != nil {
		return Links{}, err
	}
	if !exists {
		return Links{}, releaseMissing(releaseID)
	}
	if before.Current == releaseID {
		return before, nil
	}
	if _, err := s.clearTempLinks(); err != nil {
		return Links{}, err
	}
	if before.Current != "" && (s.previous.id != before.Current || s.previous.managed) {
		if err := s.point(linkPrevious, before.Current); err != nil {
			return Links{}, err
		}
	}
	if err := s.point(linkCurrent, releaseID); err != nil {
		return Links{}, err
	}
	return before, nil
}

// SetLinks puts the links as l names them; an empty id removes that link.
// It undoes an activation. Every version it names must exist, or nothing
// changes.
func SetLinks(home *os.Root, domain string, l Links) error {
	if err := l.check(); err != nil {
		return err
	}
	s, err := openSite(home, domain)
	if err != nil {
		return err
	}
	defer s.close()
	return s.setLinks(l)
}

func (l Links) check() error {
	leads := 0
	for i, id := range []string{l.Current, l.Previous, l.PreviousAssets, l.PreviousManaged} {
		if id != "" && !ValidReleaseID(id) {
			return fmt.Errorf("release id %q is not a lower-case UUID", id)
		}
		if id != "" && i > 0 {
			leads++
		}
	}
	if leads > 1 {
		return errors.New("previous cannot lead to more than one place")
	}
	return nil
}

func (s *site) setLinks(l Links) error {
	for _, id := range []string{l.Current, l.Previous} {
		if id == "" {
			continue
		}
		exists, err := s.version(id)
		if err != nil {
			return err
		}
		if !exists {
			return releaseMissing(id)
		}
	}
	if s.dir == nil {
		// No site and nothing to link.
		return nil
	}
	if _, err := s.clearTempLinks(); err != nil {
		return err
	}
	// current first: an undo puts the served version back soonest.
	if err := s.setLink(linkCurrent, l.Current, s.current); err != nil {
		return err
	}
	if l.PreviousAssets != "" {
		exists, err := s.hasAssets(l.PreviousAssets)
		if err != nil && !s.keeps {
			return err
		}
		s.badAssets = err
		if exists || err != nil {
			// Assets that cannot be used may be mended, so their link
			// comes back too.
			return s.pointTo(linkPrevious, assetsFolder+"/"+l.PreviousAssets)
		}
		// Assets that are gone must not keep the served version from
		// coming back.
	}
	if l.PreviousManaged != "" {
		if s.previous.managed && s.previous.id == l.PreviousManaged {
			return nil
		}
		return s.pointTo(linkPrevious, managedLink+"/"+l.PreviousManaged)
	}
	was := s.previous
	if was.managed && l.Previous == "" {
		// No switch leaves it there, so none has to be undone.
		return nil
	}
	if s.keptAssets.present || was.managed {
		was = link{present: true}
	}
	return s.setLink(linkPrevious, l.Previous, was)
}

func (s *site) setLink(name, id string, was link) error {
	switch {
	case id == "" && was.present:
		if err := s.dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", name, err)
		}
		return nil
	case id == "", was.present && was.id == id:
		return nil
	}
	return s.point(name, id)
}

// Inspect describes a version with its settings file and its count of HTML
// files; releaseID "" means the live one, and nil, nil that there is none.
func Inspect(home *os.Root, domain, releaseID string) (*Release, error) {
	if releaseID != "" && !ValidReleaseID(releaseID) {
		return nil, fmt.Errorf("release id %q is not a lower-case UUID", releaseID)
	}
	s, err := openSite(home, domain)
	if err != nil {
		return nil, err
	}
	defer s.close()
	id := releaseID
	if id == "" {
		if !s.current.exists {
			return nil, nil
		}
		id = s.current.id
	} else {
		exists, err := s.version(id)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, releaseMissing(id)
		}
	}
	return s.release(id, true)
}

// release describes version id; full adds the settings file and the count
// of HTML files.
func (s *site) release(id string, full bool) (*Release, error) {
	return s.releaseNoting(id, full, nil)
}

// releaseNoting is release that, with note, leaves out what the customer lets
// nobody read and notes the first such failure.
func (s *site) releaseNoting(id string, full bool, note func(error)) (*Release, error) {
	shown := s.path + "/releases/" + id
	info, err := s.releases.Lstat(id)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", shown, err)
	}
	var t tally
	v, err := openFolder(s.releases, id, shown)
	switch {
	case err != nil && note != nil && errors.Is(err, fs.ErrPermission):
		note(err)
	case err != nil:
		return nil, err
	case v == nil:
		return nil, fmt.Errorf("%s was removed meanwhile", shown)
	default:
		defer v.Close() //nolint:errcheck // read-only
		t.lenient = note != nil
		if err := t.walk(v, ""); err != nil {
			return nil, fmt.Errorf("count %s: %w", shown, err)
		}
		if t.unread != nil {
			note(fmt.Errorf("count %s: %w", shown, t.unread))
		}
	}
	r := &Release{
		ID:        id,
		CreatedAt: info.ModTime().UTC(),
		Files:     t.files,
		Bytes:     t.bytes,
		Live:      s.current.exists && s.current.id == id,
		Previous:  s.previous.exists && s.previous.id == id,
	}
	if full {
		r.HTMLFiles = t.html
		if r.Config, err = s.settings(id); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// settings reads the kept settings file of version id, nil when it has
// none. One byte past the limit is read, so the parser tells the customer
// the file is too large.
func (s *site) settings(id string) ([]byte, error) {
	name := id + ".toml"
	shown := s.path + "/releases/" + name
	info, err := s.releases.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", shown, err)
	}
	if !info.Mode().IsRegular() {
		return nil, notAFile(shown)
	}
	// Without blocking: a pipe swapped in meanwhile must not hang the
	// worker.
	f, err := s.releases.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", shown, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", shown, err)
		}
		return nil, notAFile(shown)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSettingsBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", shown, err)
	}
	return raw, nil
}

// tally counts what a version holds, up to MaxEntries entries: the tenant
// can fill a version by hand, and no archive could hold more.
type tally struct {
	inventory            *Inventory
	entries, files, html int
	bytes                uint64
	// lenient goes on past what cannot be read. unread is the first such
	// failure: one says enough, and there may be one for every file.
	lenient bool
	unread  error
}

// failed returns err, or keeps it when the count goes on.
func (t *tally) failed(err error) error {
	if !t.lenient {
		return err
	}
	if t.unread == nil {
		t.unread = err
	}
	return nil
}

func countTree(v *os.Root) (tally, error) {
	var t tally
	// Not "return t, t.walk(...)": Go leaves open whether t is read
	// before or after the call.
	err := t.walk(v, "")
	return t, err
}

func (t *tally) full() bool { return t.entries >= MaxEntries }

// walk counts folder dir of v, "" for the top. Each folder is read in
// batches and closed before its subfolders are counted, so neither a wide
// nor a deep tree holds much memory or many descriptors; a path longer
// than an extraction writes is not followed.
func (t *tally) walk(v *os.Root, dir string) error {
	name := dir
	if name == "" {
		name = "."
	}
	f, err := openDir(v, name)
	if errors.Is(err, fs.ErrNotExist) {
		// Removed meanwhile.
		if t.inventory != nil {
			t.inventory.Complete = false
		}
		return nil
	}
	if err != nil {
		return t.failed(fmt.Errorf("open %s: %w", name, err))
	}
	var subdirs []string
	for !t.full() {
		list, err := f.ReadDir(256)
		for _, e := range list {
			if t.full() {
				break
			}
			t.entries++
			switch {
			case e.Type().IsRegular():
				info, err := e.Info()
				if err != nil {
					if err := t.failed(fmt.Errorf("inspect %s: %w", join(dir, e.Name()), err)); err != nil {
						_ = f.Close() // read-only
						return err
					}
					continue
				}
				if t.inventory != nil {
					if !fitsBytes(info.Size(), MaxExtractedBytes-t.bytes) {
						_ = f.Close() // read-only
						return tooLarge(Limits{ExtractedBytes: MaxExtractedBytes})
					}
					if hashErr := t.inventory.add(v, join(dir, e.Name()), info.Size()); hashErr != nil {
						_ = f.Close() // read-only
						return hashErr
					}
				}
				t.files++
				t.bytes += uint64(info.Size()) // #nosec G115 -- a file size is never negative
				if t.html < 2 && isHTML(e.Name()) {
					t.html++
				}
			case e.IsDir():
				if p := join(dir, e.Name()); len(p) <= maxPathBytes {
					subdirs = append(subdirs, p)
				} else if t.inventory != nil {
					t.inventory.Complete = false
				}
			default:
				if t.inventory != nil {
					t.inventory.Complete = false
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if err := t.failed(fmt.Errorf("read %s: %w", name, err)); err != nil {
				_ = f.Close() // read-only
				return err
			}
			break
		}
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", name, err)
	}
	for _, d := range subdirs {
		if t.full() {
			break
		}
		if err := t.walk(v, d); err != nil {
			return err
		}
	}
	return nil
}

func isHTML(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	return ext == ".html" || ext == ".htm"
}

// contents is what the folder of versions holds that is ours by name.
type contents struct {
	versions []kept
	// settings are the <id>.toml files, with or without their version.
	settings []kept
	// leftovers are the .tmp-<id> and .tmp-<id>.toml names.
	leftovers []kept
}

// kept is one name with its time.
type kept struct {
	name string
	made time.Time
}

func settingsID(name string) (string, bool) {
	id, ok := strings.CutSuffix(name, ".toml")
	return id, ok && ValidReleaseID(id)
}

func isLeftover(name string) bool {
	rest, ok := strings.CutPrefix(name, tmpPrefix)
	if !ok {
		return false
	}
	_, settings := settingsID(rest)
	return ValidReleaseID(rest) || settings
}

// scan reads up to maxScanned names of the folder of versions. Names that
// are not release ids, or a release id that is not a folder, are left
// alone. The versions come newest first; the same time sorts by id.
func (s *site) scan() (*contents, error) {
	c := &contents{}
	if s.releases == nil {
		return c, nil
	}
	f, err := openDir(s.releases, ".")
	if err != nil {
		return nil, fmt.Errorf("open %s/releases: %w", s.path, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	for seen := 0; seen < maxScanned; {
		list, err := f.ReadDir(256)
		for _, e := range list {
			if seen == maxScanned {
				break
			}
			seen++
			name := e.Name()
			_, settings := settingsID(name)
			leftover := isLeftover(name)
			version := ValidReleaseID(name) && e.IsDir()
			if !version && !settings && !leftover {
				continue
			}
			info, err := e.Info()
			if err != nil {
				return nil, fmt.Errorf("inspect %s/releases/%s: %w", s.path, name, err)
			}
			k := kept{name: name, made: info.ModTime()}
			switch {
			case settings:
				c.settings = append(c.settings, k)
			case leftover:
				c.leftovers = append(c.leftovers, k)
			default:
				c.versions = append(c.versions, k)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read %s/releases: %w", s.path, err)
		}
	}
	slices.SortFunc(c.versions, func(a, b kept) int {
		if n := b.made.Compare(a.made); n != 0 {
			return n
		}
		return strings.Compare(b.name, a.name)
	})
	return c, nil
}

// List describes the kept versions, newest first, without their settings
// files and counts of HTML files. The live version and previous are always
// listed; the others up to a bound, as the tenant can fill the folder.
func List(home *os.Root, domain string) ([]Release, error) {
	s, err := openSite(home, domain)
	if err != nil {
		return nil, err
	}
	defer s.close()
	c, err := s.scan()
	if err != nil {
		return nil, err
	}
	marked := func(id string) bool {
		return s.current.exists && s.current.id == id || s.previous.exists && s.previous.id == id
	}
	room := maxListed
	for _, v := range c.versions {
		if marked(v.name) {
			room--
		}
	}
	var list []Release
	for _, v := range c.versions {
		if !marked(v.name) {
			if room == 0 {
				continue
			}
			room--
		}
		r, err := s.release(v.name, false)
		if err != nil {
			return nil, err
		}
		list = append(list, *r)
	}
	return list, nil
}

// Prune keeps the live version and keepOthers others, previous always
// among them and then the newest, and removes the rest, oldest first, each
// with its settings file. It also removes leftovers of killed runs older
// than an hour: temporary versions and settings files, and settings files
// whose version is gone, never those of the live version or previous. It
// goes on past a failed removal and returns the ids it removed, also with
// the error that says what it could not remove.
func Prune(home *os.Root, domain string, keepOthers int) ([]string, error) {
	if keepOthers < 0 {
		return nil, fmt.Errorf("cannot keep %d versions", keepOthers)
	}
	s, err := openSite(home, domain)
	if err != nil {
		return nil, err
	}
	defer s.close()
	c, err := s.scan()
	if err != nil {
		return nil, err
	}
	l := s.links()
	others := 0
	if l.Previous != "" && l.Previous != l.Current {
		others++
	}
	var doomed []string
	for _, v := range c.versions {
		switch {
		case v.name == l.Current, v.name == l.Previous:
		case others < keepOthers:
			others++
		default:
			doomed = append(doomed, v.name)
		}
	}
	var removed []string
	var errs []error
	for _, id := range slices.Backward(doomed) {
		if err := s.removeVersion(id); err != nil {
			errs = append(errs, err)
			continue
		}
		removed = append(removed, id)
	}

	errs = append(errs, s.sweep(c, time.Now().Add(-leftoverAge))...)
	if len(errs) > 0 {
		return removed, &pruneStopped{errs: errs}
	}
	return removed, nil
}

// pruneStopped holds what a prune could not remove once it had started
// removing; what it removed stays removed.
type pruneStopped struct{ errs []error }

func (p *pruneStopped) Error() string   { return errors.Join(p.errs...).Error() }
func (p *pruneStopped) Unwrap() []error { return p.errs }

// sweep removes leftovers of killed runs made before cutoff.
func (s *site) sweep(c *contents, cutoff time.Time) []error {
	var errs []error
	for _, k := range c.leftovers {
		if k.made.Before(cutoff) {
			if err := s.releases.RemoveAll(k.name); err != nil {
				errs = append(errs, fmt.Errorf("remove leftover %s: %w", k.name, err))
			}
		}
	}
	for _, k := range c.settings {
		id, _ := settingsID(k.name)
		if !k.made.Before(cutoff) || s.current.present && id == s.current.id || s.previous.present && id == s.previous.id {
			continue
		}
		// The scan is bounded: it may have seen this file and not its
		// version, so the folder itself decides.
		_, err := s.releases.Lstat(id)
		if err == nil {
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("inspect %s: %w", id, err))
			continue
		}
		if err := s.removeSettings(id); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// removeVersion removes version id and its settings file. The version is
// first renamed to its temporary name, so a removal that stops halfway
// leaves a leftover the next prune removes, never a version with files
// missing.
func (s *site) removeVersion(id string) error {
	if err := s.settingsConflict(id); err != nil {
		return err
	}
	tmp := tmpPrefix + id
	if err := s.removeFolder(tmp); err != nil {
		return fmt.Errorf("remove leftover %s: %w", tmp, err)
	}
	if err := s.releases.Rename(id, tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("set version %s aside: %w", id, err)
	}
	if err := s.removeSettings(id); err != nil {
		return err
	}
	if err := s.removeFolder(tmp); err != nil {
		return fmt.Errorf("remove version %s: %w", id, err)
	}
	return nil
}

// removeFolder removes a temporary folder of the versions. Without revisions
// one that cannot be emptied stays, as ever.
func (s *site) removeFolder(name string) error {
	if s.keeps {
		return removeTree(s.releases, name)
	}
	return s.releases.RemoveAll(name)
}

// removable lists the versions an extraction short of space may remove,
// oldest first: all but the live one and previous.
func removable(home *os.Root, domain string) ([]string, error) {
	s, err := openSite(home, domain)
	if err != nil {
		return nil, err
	}
	defer s.close()
	c, err := s.scan()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, v := range slices.Backward(c.versions) {
		if v.name != s.current.id && v.name != s.previous.id {
			ids = append(ids, v.name)
		}
	}
	return ids, nil
}

// removeKept removes version id, which removable listed.
func removeKept(home *os.Root, domain, id string) error {
	s, err := openSite(home, domain)
	if err != nil {
		return err
	}
	defer s.close()
	if s.releases == nil {
		return nil
	}
	return s.removeVersion(id)
}

// DeleteRelease removes a kept version and its settings file. The live one
// is refused with release_live; for previous, the link goes first. A
// version that is gone is deleted already.
func DeleteRelease(home *os.Root, domain, releaseID string) error {
	if err := CheckSite(domain, releaseID); err != nil {
		return err
	}
	s, err := openSite(home, domain)
	if err != nil {
		return err
	}
	defer s.close()
	return s.deleteRelease(releaseID)
}

func (s *site) deleteRelease(releaseID string) error {
	if s.current.exists && s.current.id == releaseID {
		return releaseLive(releaseID)
	}
	exists, err := s.version(releaseID)
	if err != nil {
		return err
	}
	if s.releases != nil {
		if err := s.settingsConflict(releaseID); err != nil {
			return err
		}
	}
	if s.previous.present && s.previous.id == releaseID {
		if err := s.dir.Remove(linkPrevious); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s/previous: %w", s.path, err)
		}
	}
	switch {
	case exists:
		return s.removeVersion(releaseID)
	case s.releases != nil:
		return s.removeSettings(releaseID)
	}
	return nil
}

// Remove removes the site: its versions, settings files and leftovers,
// then its links, then its folders if that left them empty. What the
// customer put there is theirs and stays, with the folders that hold it.
// It serves turning the feature off with the versions deleted; deleting a
// domain with its files goes through the directory wipe the panel already
// has. The first batch of names is checked before anything is removed.
func Remove(home *os.Root, domain string) error {
	s, err := openSite(home, domain)
	if err != nil {
		return err
	}
	defer s.close()
	return s.remove()
}

func (s *site) remove() error {
	if s.dir == nil {
		return nil
	}
	if s.releases != nil {
		if err := s.emptyReleases(); err != nil {
			return err
		}
		if err := removeIfEmpty(s.dir, "releases"); err != nil {
			return fmt.Errorf("remove %s/releases: %w", s.path, err)
		}
	}
	for _, name := range []string{linkCurrent, linkPrevious} {
		if err := s.dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s/%s: %w", s.path, name, err)
		}
	}
	for _, name := range tempLinks {
		if info, err := s.dir.Lstat(name); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			if err := s.dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("remove %s/%s: %w", s.path, name, err)
			}
		}
	}
	if err := removeIfEmpty(s.top, strings.TrimPrefix(s.path, "sites/")); err != nil {
		return fmt.Errorf("remove %s: %w", s.path, err)
	}
	return nil
}

// emptyReleases removes every name of the folder of versions that is ours,
// a batch of names at a time, until a scan finds none. It gives up after a
// few rounds; the next removal goes on.
func (s *site) emptyReleases() error {
	for range removeRounds {
		c, err := s.scan()
		if err != nil {
			return err
		}
		if len(c.versions)+len(c.settings)+len(c.leftovers) == 0 {
			return nil
		}
		for _, k := range c.settings {
			id, _ := settingsID(k.name)
			if err := s.settingsConflict(id); err != nil {
				return err
			}
		}
		for _, v := range c.versions {
			if err := s.removeVersion(v.name); err != nil {
				return err
			}
		}
		for _, k := range c.settings {
			id, _ := settingsID(k.name)
			if err := s.removeSettings(id); err != nil {
				return err
			}
		}
		for _, k := range c.leftovers {
			if err := s.removeFolder(k.name); err != nil {
				return fmt.Errorf("remove %s: %w", k.name, err)
			}
		}
	}
	return fmt.Errorf("%s/releases still holds versions after %d rounds", s.path, removeRounds)
}

// removeIfEmpty removes folder name of parent unless something is in it.
func removeIfEmpty(parent *os.Root, name string) error {
	err := parent.Remove(name)
	if err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
		return nil
	}
	return err
}
