package sitefs

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pidginhost/ph-panel-agent/internal/sites/siteconfig"
)

// Upper bounds of one deploy. A request may ask for less.
const (
	MaxEntries               = 50_000
	MaxExtractedBytes uint64 = 2 << 30
)

// Operations of the file worker on a site.
const (
	// OpExtract extracts the archive into a new version.
	OpExtract = "extract"
	// OpInventory reads the current release for incremental deployments.
	OpInventory = "inventory"
	// OpInspect describes a version, the live one without a release id.
	OpInspect = "inspect"
	// OpActivate makes a version live and answers the links before.
	OpActivate = "activate"
	// OpSetLinks puts the links back as Request.Links names them.
	OpSetLinks = "set-links"
	// OpList lists the kept versions.
	OpList = "list"
	// OpPrune keeps KeepOthers versions besides the live one and removes
	// leftovers of killed runs.
	OpPrune = "prune"
	// OpDeleteRelease removes a version that is not live.
	OpDeleteRelease = "delete-release"
	// OpRemove removes the site.
	OpRemove = "remove"
)

// Request is one operation the file worker runs for a site. It reads the
// request as JSON on stdin and, when the operation needs one, the archive
// as descriptor 3, and answers with a Response as JSON on stdout.
type Request struct {
	ManagedRoot string `json:"managed_root,omitempty"`
	LiveLimit   uint64 `json:"live_limit,omitempty"`
	Op          string `json:"op"`
	Domain      string `json:"domain"`
	ReleaseID   string `json:"release_id,omitempty"`
	Limits      Limits `json:"limits"`
	Links       *Links `json:"links,omitempty"`
	// Spare is how many bytes an extraction may add to the disk of the
	// homes before the node counts as full, nil for no bound. The agent
	// sets it: what the disk reports below a home may be the account's
	// share.
	Spare *uint64 `json:"spare,omitempty"`
	// Keep is how many revisions the account keeps of each site, 0 to
	// MaxRevisions. Without it the site has no revisions and the fields below
	// mean nothing.
	Keep *int `json:"keep,omitempty"`
	// NoVolume says that the account has nothing on a release volume. Then a
	// link to it that was left in the home tells of no unfinished move.
	NoVolume bool `json:"no_volume,omitempty"`
	// NoReleaseRoot says that the node has no release volume at all, which
	// goes further than NoVolume: a previous that leads there counts as none.
	// It came with an old backup of the home, or the configuration lost the
	// volume too early, so the link stays.
	NoReleaseRoot bool `json:"no_release_root,omitempty"`
	// Accept lets OpRestore bring back a version whose content is partly gone.
	Accept bool `json:"accept,omitempty"`
	// QuotaFree is how many bytes the account may still write, nil when that
	// is not known.
	QuotaFree *uint64 `json:"quota_free,omitempty"`
}

// Response is the worker's answer. A customer mistake is in Error; a
// failure is the worker's exit status. Done says the operation finished,
// so an empty result, such as no live version or no versions, is told
// apart from an answer that lost its result.
type Response struct {
	Inventory *Inventory `json:"inventory,omitempty"`
	Error     *Error     `json:"error,omitempty"`
	// NodeFull stands alone: the disk of the node is full, not the account.
	// The operation may be repeated.
	NodeFull  bool       `json:"node_full,omitempty"`
	Done      bool       `json:"done,omitempty"`
	Extracted *Extracted `json:"extracted,omitempty"`
	Release   *Release   `json:"release,omitempty"`
	Releases  []Release  `json:"releases,omitempty"`
	Links     *Links     `json:"links,omitempty"`
	// Removed are the versions a prune removed. With Request.Keep they are the
	// revisions that a settling removed or that made room on a full quota,
	// also when the operation was refused; one of another site of the account
	// is "<domain>/<id>".
	Removed []string `json:"removed,omitempty"`
	// Unfinished says what a prune could not remove, at most
	// MaxUnfinishedBytes long; what it removed is in Removed all the same. With
	// Request.Keep it says what an operation went on without, or beside Error
	// what caused that. It is for the log, never for the customer.
	Unfinished string `json:"unfinished,omitempty"`
	// Retired answers an inspect: the version was live before and is gone, or
	// with Request.ManagedRoot is only a revision in the home.
	Retired bool `json:"retired,omitempty"`
	// Pending answers a settling that left the version replaced as it is,
	// because the site has no live version.
	Pending bool `json:"pending,omitempty"`
	// Managed says that the site is on the release volume. It answers an adopt
	// that could not move it, with the reason in Unfinished, and any operation
	// with Request.Keep that was asked for without the volume and did nothing.
	Managed bool `json:"managed,omitempty"`
	// Unreachable is the version previous leads to on a release volume, with
	// Request.NoReleaseRoot. It is for the log.
	Unreachable string `json:"unreachable,omitempty"`
	Usage       *Usage `json:"usage,omitempty"`
}

// MaxUnfinishedBytes bounds Response.Unfinished.
const MaxUnfinishedBytes = 4096

// Links names the versions behind the current and previous links.
type Links struct {
	Current  string `json:"current,omitempty"` // release ids, "" when absent
	Previous string `json:"previous,omitempty"`
	// PreviousAssets is set instead of Previous when that version is settled
	// and previous leads to the assets kept of it.
	PreviousAssets string `json:"previous_assets,omitempty"`
	// PreviousManaged is set instead of both when previous leads to a release
	// volume that the node does not have. Then it counts as no version, but an
	// undo puts it back.
	PreviousManaged string `json:"previous_managed,omitempty"`
}

// Release describes one kept version.
type Release struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	Files     int       `json:"files"`
	Bytes     uint64    `json:"bytes"`
	// Config is the kept settings file, nil when there is none. An empty
	// file is not nil, so the tag has no omitempty.
	Config    []byte `json:"config"`
	HTMLFiles int    `json:"html_files,omitempty"`
	Live      bool   `json:"live,omitempty"`
	Previous  bool   `json:"previous,omitempty"`
	// Revision says that the version was live before and is kept as a revision.
	Revision bool `json:"revision,omitempty"`
	// Stored is how many bytes a revision alone holds.
	Stored uint64 `json:"stored,omitempty"`
	// Incomplete says that a revision may not come back exactly.
	Incomplete bool `json:"incomplete,omitempty"`
}

// Limits of one extraction. Zero, or more than the upper bound, means the
// upper bound.
type Limits struct {
	ExtractedBytes uint64 `json:"extracted_bytes,omitempty"`
	Entries        int    `json:"entries,omitempty"`
}

func (l Limits) bounded() Limits {
	if l.ExtractedBytes == 0 || l.ExtractedBytes > MaxExtractedBytes {
		l.ExtractedBytes = MaxExtractedBytes
	}
	if l.Entries <= 0 || l.Entries > MaxEntries {
		l.Entries = MaxEntries
	}
	return l
}

// Extracted is what an extraction wrote. Files and Bytes count regular
// files; Skipped counts files and links of the published folder left out.
type Extracted struct {
	Files   int      `json:"files"`
	Bytes   uint64   `json:"bytes"`
	Skipped int      `json:"skipped,omitempty"`
	Notices []string `json:"notices,omitempty"`
	// HTMLFiles counts the HTML files of a restored version, up to 2.
	HTMLFiles int `json:"html_files,omitempty"`
}

// copyBody writes one file. Tests replace it to run out of space.
var copyBody = io.Copy

// makeDir makes one folder of a version. Tests replace it to run out of space.
var makeDir = (*os.Root).Mkdir

// The other calls a full quota can fail. Tests replace them likewise.
var (
	createFile = (*os.Root).OpenFile
	closeFile  = (*os.File).Close
	flush      = (*os.File).Sync
	rename     = (*os.Root).Rename
)

// Extract unpacks archive, a .zip or .tar.gz, into
// sites/<domain>/releases/<releaseID> of home, and keeps the archive's
// pidgin.toml byte for byte as releases/<releaseID>.toml. It makes nothing
// live. The archive is read twice: first to check every entry and the
// settings, with nothing written, then to write into releases/.tmp-<id>,
// which is renamed into place when complete. Every write goes through an
// os.Root of that folder, so neither the archive nor a change the tenant
// makes meanwhile can place a file outside it. A refused or failed
// extraction leaves nothing behind; a leftover of one that was killed is
// removed by the next. If the version exists, Extract returns its counts and
// writes nothing.
//
// Customer mistakes are *Error; anything else is a failure worth a retry.
// The archive is rewound here, so the same descriptor can be tried again.
func Extract(home *os.Root, archive *os.File, domain, releaseID string, lim Limits, now time.Time) (*Extracted, error) {
	return extract(home, archive, domain, releaseID, lim, nil, now)
}

// extract is Extract that writes nothing when the version needs more than
// spare bytes, and fails as on a full disk.
func extract(home *os.Root, archive *os.File, domain, releaseID string, lim Limits, spare *uint64, now time.Time) (*Extracted, error) {
	return extractFrom(home, home, archive, domain, releaseID, lim, spare, build{}, now)
}

func extractFrom(home, base *os.Root, archive *os.File, domain, releaseID string, lim Limits, spare *uint64, how build, now time.Time) (*Extracted, error) {
	if home == nil || archive == nil {
		return nil, errors.New("extract needs a home and an archive")
	}
	if err := CheckSite(domain, releaseID); err != nil {
		return nil, err
	}
	lim = lim.bounded()
	releasesDir := path.Join("sites", domain, "releases")
	exists, err := versionExists(home, releasesDir, releaseID)
	if err != nil {
		return nil, err
	}
	if exists {
		return countVersion(home, path.Join(releasesDir, releaseID))
	}
	var src source
	var members []member
	if isIncremental(archive) {
		delta, openErr := openIncremental(base, domain, archive, lim, how.link)
		if openErr != nil {
			return nil, openErr
		}
		defer delta.root.Close() //nolint:errcheck // read-only
		src, members = delta, delta.members
	} else {
		src, members, err = open(archive, lim)
		if err != nil {
			return nil, err
		}
	}
	p, err := newPlan(src, members, lim)
	if err != nil {
		return nil, err
	}
	p.how = how
	need := p.diskBytes()
	if spare != nil {
		if need > *spare {
			return nil, fmt.Errorf("the version needs %d bytes of disk and %d are to spare: %w", need, *spare, syscall.ENOSPC)
		}
		room := *spare - need
		p.room = &room
	}
	if err := p.makeRoom(need); err != nil {
		return nil, err
	}
	return p.write(home, releasesDir, releaseID, now)
}

// Run carries out one operation of the file worker. A customer mistake is
// in Response.Error and a full disk of the node in Response.NodeFull, with a
// nil error; an error is a failure worth a retry. archive is used by OpExtract only.
func Run(home *os.Root, req Request, archive *os.File, now time.Time) (*Response, error) {
	// A managed home may be in the middle of recovery. The legacy worker
	// cannot infer its rollback state from just one of the two volumes.
	if ValidDomain(req.Domain) && home != nil {
		for _, link := range []string{linkCurrent, linkPrevious} {
			target, err := home.Readlink("sites/" + req.Domain + "/" + link)
			if err == nil && strings.HasPrefix(target, "managed/") {
				if req.Keep != nil && req.NoReleaseRoot {
					if link == linkPrevious || req.Op == OpRemove {
						continue
					}
					return &Response{Error: refuse(CodePathConflict, "The live version of this site is on separate storage that the server is not set up to use now. Ask the administrator of the server to check that first. Only if the version is gone for good, as after a restore of an old backup, remove the link %s and publish the site again.", quote("sites/"+req.Domain+"/"+link))}, nil
				}
				if req.Keep != nil {
					// Such an account moves off the volume site by site.
					return &Response{Done: true, Managed: true}, nil
				}
				return nil, errors.New("managed release storage is required for this site")
			}
		}
	}
	if req.Keep != nil {
		return RunRevisions(home, req, archive, now)
	}
	resp := &Response{}
	var err error
	switch req.Op {
	case OpInventory:
		resp.Inventory, err = inventory(home, req.Domain)
	case OpExtract:
		resp.Extracted, err = extractMakingRoom(home, archive, req, now)
	case OpInspect:
		resp.Release, err = Inspect(home, req.Domain, req.ReleaseID)
	case OpActivate:
		var before Links
		before, err = Activate(home, req.Domain, req.ReleaseID)
		resp.Links = &before
	case OpSetLinks:
		if req.Links == nil {
			return nil, errors.New("set-links needs the links")
		}
		err = SetLinks(home, req.Domain, *req.Links)
	case OpList:
		resp.Releases, err = List(home, req.Domain)
	case OpPrune:
		resp.Removed, err = Prune(home, req.Domain, KeepOthers)
		// Versions it removed are gone whatever stopped the rest; the
		// panel must learn of them.
		var stopped *pruneStopped
		if errors.As(err, &stopped) {
			resp.Unfinished = cut(err.Error(), MaxUnfinishedBytes)
			err = nil
		}
	case OpDeleteRelease:
		err = DeleteRelease(home, req.Domain, req.ReleaseID)
	case OpRemove:
		err = Remove(home, req.Domain)
	default:
		return nil, fmt.Errorf("unknown site operation %q", req.Op)
	}
	return finishOperation(resp, err)
}

func finishOperation(resp *Response, err error) (*Response, error) {
	var mistake *Error
	if errors.As(err, &mistake) {
		return &Response{Error: mistake}, nil
	}
	if errors.Is(err, syscall.ENOSPC) {
		return &Response{NodeFull: true}, nil
	}
	if err != nil {
		return nil, err
	}
	resp.Done = true
	return resp, nil
}

// maxRoomRemovals bounds how many versions one extraction removes to make
// room: the others a site keeps, and one more. A tenant can fill the folder
// with versions, and each removal costs a whole extraction.
const maxRoomRemovals = KeepOthers + 1

// extractMakingRoom extracts, and while the account's quota is full removes
// the oldest kept version that is neither live nor previous and tries again
// on the same archive, up to maxRoomRemovals times. Any other outcome is
// returned as it is.
func extractMakingRoom(home *os.Root, archive *os.File, req Request, now time.Time) (*Extracted, error) {
	var room []string
	listed := false
	for {
		x, err := extract(home, archive, req.Domain, req.ReleaseID, req.Limits, req.Spare, now)
		var mistake *Error
		if !errors.As(err, &mistake) || mistake.Code != CodeQuotaExceeded {
			return x, err
		}
		// Do not discard rollback history to retry a delta whose references
		// may still fail verification. Leave the live site and history intact.
		if isIncremental(archive) {
			return nil, err
		}
		if !listed {
			listed = true
			var listErr error
			if room, listErr = removable(home, req.Domain); listErr != nil {
				return nil, listErr
			}
			room = room[:min(len(room), maxRoomRemovals)]
		}
		if len(room) == 0 {
			return nil, err
		}
		if err := removeKept(home, req.Domain, room[0]); err != nil {
			return nil, err
		}
		room = room[1:]
	}
}

// CheckSite refuses names that are not a domain and a release id. They come
// from the panel, not from the customer, so a bad one is a failure.
func CheckSite(domain, releaseID string) error {
	if !ValidDomain(domain) {
		return fmt.Errorf("site %q is not a domain name", domain)
	}
	if !ValidReleaseID(releaseID) {
		return fmt.Errorf("release id %q is not a lower-case UUID", releaseID)
	}
	return nil
}

// ValidDomain reports whether name is a domain name of ASCII letters,
// digits and hyphens, in lower or upper case.
func ValidDomain(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !isASCIILetter(c) && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// ValidReleaseID reports whether id is a lower-case UUID, the form of a
// release id.
func ValidReleaseID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// siteFolders are the folders above the versions, from the top of the home.
func siteFolders(releasesDir string) []string {
	site := path.Dir(releasesDir)
	return []string{path.Dir(site), site, releasesDir}
}

func pathConflict(name string) error {
	return refuse(CodePathConflict, "%s in the home is a file or a link, not a folder; move it away and try again.", quote(name))
}

// versionExists checks the folders on the way to the version and reports
// whether it is there. Anything but a folder on the way is a conflict the
// tenant made; a link is refused even when it leads to a folder.
func versionExists(home *os.Root, releasesDir, id string) (bool, error) {
	for _, p := range append(siteFolders(releasesDir), path.Join(releasesDir, id)) {
		info, err := home.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("inspect %s: %w", p, err)
		}
		if !info.IsDir() {
			return false, pathConflict(p)
		}
	}
	return true, nil
}

// countVersion counts a version already in place, up to the entry limit.
func countVersion(home *os.Root, dir string) (*Extracted, error) {
	t, err := countFolder(home, dir)
	if err != nil {
		return nil, err
	}
	return &Extracted{Files: t.files, Bytes: t.bytes}, nil
}

func countFolder(home *os.Root, dir string) (tally, error) {
	v, err := home.OpenRoot(dir)
	if err != nil {
		return tally{}, fmt.Errorf("open %s: %w", dir, err)
	}
	defer v.Close() //nolint:errcheck // read-only
	t, err := countTree(v)
	if err != nil {
		return tally{}, fmt.Errorf("count %s: %w", dir, err)
	}
	return t, nil
}

// implicitDir marks a folder the archive holds only as part of other paths.
const implicitDir kind = 255

func isDir(k kind) bool { return k == kindDir || k == implicitDir }

// plan is what the second pass writes, decided before anything is written.
type plan struct {
	src     source
	members []member
	lim     Limits
	// rel is the path inside the version of each member written, "" for
	// the others.
	rel []string
	// dirs are the folders to create, parents first.
	dirs     []string
	links    []int
	settings []byte
	skipped  int
	notices  []string
	how      build
	// uncounted are the files diskBytes left out, by path. One that has to
	// be copied after all takes its disk from room, nil for no bound.
	uncounted map[string]bool
	room      *uint64
	// unsized says that only the writing shows what the version needs.
	unsized bool
}

// diskBlock is the unit most file systems store files in.
const diskBlock = 4 << 10

func diskBlocks(size uint64) uint64 { return (size + diskBlock - 1) / diskBlock }

// diskBytes is about what the version takes on disk: whole blocks for each
// file, folder and link. newPlan bounds the sizes, so the sum does not wrap.
// Files that should become links to the live version take nothing and are
// noted in uncounted. In a full archive they are known only once written, so
// there each file takes its disk from room for as long as it is one of its own.
func (p *plan) diskBytes() uint64 {
	delta, _ := p.src.(*incrementalSource)
	p.uncounted = map[string]bool{}
	p.unsized = p.how.link && p.how.base != "" && delta == nil
	blocks := uint64(len(p.dirs) + len(p.links))
	for i, m := range p.members {
		if p.rel[i] != "" && m.kind == kindFile {
			if p.unsized || p.how.link && delta != nil && delta.links(i, p.rel[i]) {
				p.uncounted[p.rel[i]] = true
				continue
			}
			blocks += diskBlocks(m.size)
		}
	}
	return (blocks + diskBlocks(uint64(len(p.settings)))) * diskBlock
}

// manifestRoom is what the list of files of a version may take.
const manifestRoom = 1 << 20

// makeRoom removes history until the version, which needs that many bytes
// beside its manifest, fits in what the account may still write. One that would
// not fit without any history is refused and nothing removed. What is known
// only while writing is left to the kernel, also when the numbers are old or
// the sites cannot be listed.
func (p *plan) makeRoom(need uint64) error {
	h := p.how.history
	if h == nil || h.quotaFree == nil || p.unsized {
		return nil
	}
	need += manifestRoom
	if need <= *h.quotaFree {
		return nil
	}
	return h.cover(need - *h.quotaFree)
}

func newPlan(src source, members []member, lim Limits) (*plan, error) {
	seen, err := index(members, lim)
	if err != nil {
		return nil, err
	}
	top := topFolder(members, seen)

	var cfg *siteconfig.Config
	settings := join(top, "pidgin.toml")
	var raw []byte
	if k, ok := seen[settings]; ok {
		if k != kindFile {
			return nil, refuse(CodeConfigInvalid, "pidgin.toml must be a file, not a folder or a link.")
		}
		i := slices.IndexFunc(members, func(m member) bool { return m.path == settings })
		if raw, err = src.settings(i); err != nil {
			return nil, err
		}
		if cfg, err = siteconfig.Parse(raw); err != nil {
			var ce *siteconfig.Error
			if errors.As(err, &ce) {
				return nil, &Error{Code: CodeConfigInvalid, Message: ce.Message, Line: ce.Line}
			}
			return nil, fmt.Errorf("parse pidgin.toml: %w", err)
		}
	}

	root := top
	if cfg != nil && cfg.Publish != "" {
		root = join(top, cfg.Publish)
		if !isDir(seen[root]) {
			return nil, &Error{Code: CodeConfigInvalid, Line: cfg.LineOf("publish"), Message: fmt.Sprintf("publish names %s, which is not a folder of the archive.", quote(cfg.Publish))}
		}
		if _, ok := seen[join(root, "pidgin.toml")]; ok {
			return nil, &Error{Code: CodeConfigInvalid, Line: cfg.LineOf("publish"), Message: fmt.Sprintf("The published folder %s has its own pidgin.toml; keep only the one next to the folder.", quote(cfg.Publish))}
		}
	}

	p := &plan{src: src, members: members, lim: lim, rel: make([]string, len(members)), settings: raw}
	dirs := map[string]bool{}
	var hasIndex, indexLeftOut, hasNotFound bool
	var declared uint64
	for i, m := range members {
		if m.kind == kindOther {
			continue
		}
		rel, ok := within(m.path, root)
		if !ok || rel == "" || raw != nil && m.path == settings {
			continue
		}
		if leftOut(rel) || cfg.Excludes(rel) {
			if m.kind != kindDir {
				p.skipped++
			}
			indexLeftOut = indexLeftOut || rel == "index.html"
			continue
		}
		if m.kind != kindDir && (rel == "_redirects" || rel == "_headers") {
			p.skipped++
			table := "redirects"
			if rel == "_headers" {
				table = "headers"
			}
			p.notices = append(p.notices, fmt.Sprintf("%s was not published and its rules were not applied; write them as [[%s]] in pidgin.toml.", rel, table))
			continue
		}
		p.rel[i] = rel
		switch m.kind {
		case kindDir:
			dirs[rel] = true
		case kindLink:
			p.links = append(p.links, i)
		case kindFile:
			// Sizes come from the archive: saturate rather than wrap.
			if m.size > math.MaxUint64-declared {
				declared = math.MaxUint64
			} else {
				declared += m.size
			}
		}
		// A folder already there has its parents there too.
		for d := path.Dir(rel); d != "." && !dirs[d]; d = path.Dir(d) {
			dirs[d] = true
		}
		hasIndex = hasIndex || rel == "index.html" && m.kind != kindDir
		hasNotFound = hasNotFound || cfg != nil && rel == cfg.NotFound && m.kind == kindFile
	}

	if cfg != nil && cfg.NotFound != "" && !hasNotFound {
		return nil, &Error{Code: CodeConfigInvalid, Line: cfg.LineOf("not_found"), Message: fmt.Sprintf("not_found names %s, which is not a file of the published folder.", quote(cfg.NotFound))}
	}
	if !hasIndex {
		return nil, missingIndex(cfg, indexLeftOut)
	}
	if declared > lim.ExtractedBytes {
		return nil, tooLarge(lim)
	}
	for _, i := range p.links {
		if err := checkTarget(members[i].path, p.rel[i], members[i].target); err != nil {
			return nil, err
		}
	}
	for d := range dirs {
		p.dirs = append(p.dirs, d)
	}
	// A parent sorts before what it holds.
	slices.Sort(p.dirs)
	return p, nil
}

// index maps every path of the archive to its kind, folders that are only
// part of other paths included, and refuses a path the archive holds twice
// or as two kinds. Names that differ only by "./" or doubled slashes are
// the same path by now. Folders count against the limit of entries, each
// once: a path that costs the archive a few bytes can imply hundreds, and
// each is kept here, planned and created.
func index(members []member, lim Limits) (map[string]kind, error) {
	seen := make(map[string]kind, len(members))
	for _, m := range members {
		if m.kind == kindOther || m.path == "" {
			continue
		}
		if k, ok := seen[m.path]; ok {
			switch {
			case k == implicitDir && m.kind == kindDir:
				seen[m.path] = kindDir
				continue
			case k == m.kind:
				return nil, refuse(CodeBadArchive, "%s is in the archive twice.", quote(m.path))
			default:
				return nil, bothKinds(m.path)
			}
		}
		if len(seen) == lim.Entries {
			return nil, tooManyEntries(lim)
		}
		seen[m.path] = m.kind
		for d := path.Dir(m.path); d != "."; d = path.Dir(d) {
			k, ok := seen[d]
			if !ok {
				if len(seen) == lim.Entries {
					return nil, tooManyEntries(lim)
				}
				seen[d] = implicitDir
				continue
			}
			if !isDir(k) {
				return nil, bothKinds(d)
			}
			// A folder already seen has its parents seen too.
			break
		}
	}
	return seen, nil
}

func bothKinds(p string) error {
	return refuse(CodeBadArchive, "%s is in the archive both as a folder and as a file or link.", quote(p))
}

// topFolder returns the single folder at the top of the archive when it
// holds index.html or pidgin.toml, so it can be removed from the paths.
// What a deploy skips anyway, such as __MACOSX or .DS_Store beside it, does
// not count as a second entry at the top.
func topFolder(members []member, seen map[string]kind) string {
	top := ""
	for _, m := range members {
		if m.kind == kindOther || m.path == "" {
			continue
		}
		first, _, _ := strings.Cut(m.path, "/")
		if leftOutName(first) {
			continue
		}
		if top != "" && top != first {
			return ""
		}
		top = first
	}
	if top == "" || !isDir(seen[top]) {
		return ""
	}
	for _, name := range []string{"index.html", "pidgin.toml"} {
		if k, ok := seen[top+"/"+name]; ok && !isDir(k) {
			return top
		}
	}
	return ""
}

// leftOut reports whether a path of the published folder is never
// published: one of its names starts with a dot, other than .well-known, or
// is __MACOSX.
func leftOut(rel string) bool {
	for name := range strings.SplitSeq(rel, "/") {
		if leftOutName(name) {
			return true
		}
	}
	return false
}

func leftOutName(name string) bool {
	return name == "__MACOSX" || strings.HasPrefix(name, ".") && name != ".well-known"
}

func join(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// within returns p relative to folder, "" for the folder itself.
func within(p, folder string) (string, bool) {
	if folder == "" {
		return p, true
	}
	if p == folder {
		return "", true
	}
	return strings.CutPrefix(p, folder+"/")
}

func missingIndex(cfg *siteconfig.Config, leftOut bool) error {
	switch {
	case leftOut:
		return refuse(CodeMissingIndex, "index.html is left out by exclude in pidgin.toml, but the site needs it.")
	case cfg != nil && cfg.Publish != "":
		return refuse(CodeMissingIndex, "The published folder %s has no index.html at its top.", quote(cfg.Publish))
	}
	return refuse(CodeMissingIndex, "The archive has no index.html at its top, or in a single folder that holds everything.")
}

func tooLarge(lim Limits) error {
	return refuse(CodeLimitExceeded, "The site takes more than %s once extracted.", formatBytes(lim.ExtractedBytes))
}

// checkTarget refuses a link the archive makes point outside the version
// by its text alone. Links through other links are resolved after they are
// all written.
func checkTarget(name, rel, target string) error {
	switch {
	case target == "":
		return refuse(CodeBadArchive, "The link %s has no target.", quote(name))
	case !utf8.ValidString(target) || strings.IndexFunc(target, unicode.IsControl) >= 0:
		return refuse(CodeBadArchive, "The link %s has a target that is not plain UTF-8 text.", quote(name))
	case strings.HasPrefix(target, "/"):
		return refuse(CodeBadArchive, "The link %s points to the absolute path %s; links must point inside the site.", quote(name), quote(target))
	}
	if j := path.Join(path.Dir(rel), target); j == ".." || strings.HasPrefix(j, "../") {
		return escapingLink(name)
	}
	return nil
}

func escapingLink(name string) error {
	return refuse(CodeBadArchive, "The link %s points outside the site.", quote(name))
}

// write carries out the plan in a temporary folder beside the versions and
// renames it into place.
func (p *plan) write(home *os.Root, releasesDir, id string, now time.Time) (*Extracted, error) {
	// A manifest under this name without the version is a leftover.
	kept := keptFiles{manifest: p.how.link}
	history := p.how.history
	created, err := ensureFolders(home, releasesDir, history)
	if err != nil {
		return nil, discard(home, nil, created, id, kept, err)
	}
	releases, err := home.OpenRoot(releasesDir)
	if err != nil {
		return nil, discard(home, nil, created, id, kept, fmt.Errorf("open %s: %w", releasesDir, err))
	}
	defer releases.Close() //nolint:errcheck // nothing written through it is pending
	tmp := ".tmp-" + id
	// What an extraction that was killed left behind.
	if err := removeTemporary(releases, id); err != nil {
		return nil, discard(home, releases, created, id, kept, err)
	}
	var links *linking
	if p.how.link {
		if links, err = p.openLinking(home, releasesDir, tmp); err != nil {
			return nil, discard(home, releases, created, id, kept, err)
		}
		defer links.close()
	}
	x, err := p.fill(releases, tmp, links, now)
	if err != nil {
		return nil, discard(home, releases, created, id, kept, err)
	}
	err = history.retry(func() error {
		var err error
		kept.settings, err = p.keepSettings(releases, id, now)
		if quotaFull(err) {
			err = errors.Join(err, removeFile(releases, tmp+".toml"))
		}
		return err
	})
	if err != nil {
		return nil, discard(home, releases, created, id, kept, err)
	}
	if links != nil {
		if err := p.keepManifest(releases, links, id, now); err != nil {
			return nil, discard(home, releases, created, id, kept, err)
		}
	}
	if p.how.sync {
		files, dirs, err := regularFiles(links.version)
		if err == nil {
			err = history.retry(func() error { return syncVersion(links.version, slices.Collect(maps.Keys(files)), dirs) })
		}
		if err != nil {
			return nil, discard(home, releases, created, id, kept, err)
		}
	}
	if err := history.retry(func() error { return rename(releases, tmp, id) }); err != nil {
		return nil, discard(home, releases, created, id, kept, fmt.Errorf("move version into place: %w", err))
	}
	return x, nil
}

// ensureFolders creates the folders above the versions that are missing,
// with modes set exactly, and returns the ones it created. history is as in
// build.
func ensureFolders(home *os.Root, releasesDir string, history *room) ([]string, error) {
	var created []string
	for _, p := range siteFolders(releasesDir) {
		info, err := home.Lstat(p)
		switch {
		case err == nil && info.IsDir():
			continue
		case err == nil:
			return created, pathConflict(p)
		case !errors.Is(err, fs.ErrNotExist):
			return created, fmt.Errorf("inspect %s: %w", p, err)
		}
		err = history.retry(func() error { return makeDir(home, p, 0o755) })
		if errors.Is(err, fs.ErrExist) {
			// A deploy of another domain of the account made it meanwhile.
			if info, err := home.Lstat(p); err == nil && info.IsDir() {
				continue
			}
		}
		if err != nil {
			return created, fmt.Errorf("create %s: %w", p, err)
		}
		created = append(created, p)
		// nginx reads the site through the tenant's group, whatever the
		// umask of the worker.
		if err := home.Chmod(p, 0o755); err != nil {
			return created, fmt.Errorf("set mode of %s: %w", p, err)
		}
	}
	return created, nil
}

func removeTemporary(releases *os.Root, id string) error {
	if err := releases.RemoveAll(".tmp-" + id); err != nil {
		return fmt.Errorf("remove temporary version: %w", err)
	}
	if err := releases.Remove(".tmp-" + id + ".toml"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove temporary settings file: %w", err)
	}
	return nil
}

// fill writes the version into releases/tmp: folders, then files in archive
// order, then links, then the times of the folders. With links, unchanged
// files are shared with the live version.
func (p *plan) fill(releases *os.Root, tmp string, links *linking, now time.Time) (*Extracted, error) {
	history := p.how.history
	mkdir := func(dir *os.Root, name string) error {
		return history.retry(func() error { return makeDir(dir, name, 0o755) })
	}
	if err := mkdir(releases, tmp); err != nil {
		return nil, fmt.Errorf("create temporary version: %w", err)
	}
	if err := releases.Chmod(tmp, 0o755); err != nil {
		return nil, fmt.Errorf("set mode of temporary version: %w", err)
	}
	v, err := releases.OpenRoot(tmp)
	if err != nil {
		return nil, fmt.Errorf("open temporary version: %w", err)
	}
	if links != nil {
		links.version = v // closed with links, as the manifest is made from it
	} else {
		defer v.Close() //nolint:errcheck // every file written through it is closed and checked
	}
	for _, d := range p.dirs {
		if err := mkdir(v, d); err != nil {
			return nil, fmt.Errorf("create %s: %w", d, err)
		}
		if err := v.Chmod(d, 0o755); err != nil {
			return nil, fmt.Errorf("set mode of %s: %w", d, err)
		}
	}
	x := &Extracted{Skipped: p.skipped, Notices: p.notices}
	done := make([]bool, len(p.members))
	wanted := func(i int) bool { return p.rel[i] != "" && p.members[i].kind == kindFile && !done[i] }
	// After a step of freeing the archive is read again for the files that
	// are still missing, the one that failed from its start.
	err = history.retry(func() error {
		return p.src.each(wanted, func(i int, body io.Reader) error {
			n, err := p.writeFile(v, i, body, p.lim.ExtractedBytes-x.Bytes, links, now)
			if err != nil {
				if history != nil && quotaFull(err) {
					err = errors.Join(err, links.takeBack(p.rel[i]))
				}
				return err
			}
			done[i] = true
			x.Bytes += n
			x.Files++
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	for _, i := range p.links {
		if err := history.retry(func() error { return makeLink(v, p.members[i].target, p.rel[i]) }); err != nil {
			return nil, fmt.Errorf("create link %s: %w", p.rel[i], err)
		}
	}
	// Resolve each link only when all exist: one may lead through another.
	for _, i := range p.links {
		if _, err := v.Stat(p.rel[i]); err != nil {
			return nil, linkError(p.members[i].path, p.members[i].target, err)
		}
	}
	for _, d := range append(p.dirs, ".") {
		if err := v.Chtimes(d, now, now); err != nil {
			return nil, fmt.Errorf("set time of %s: %w", d, err)
		}
	}
	return x, nil
}

// sourceReader keeps the error of reading the archive apart from errors of
// writing the file.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(b []byte) (int, error) {
	n, err := s.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// writeFile writes member i with at most left bytes and returns how many it
// wrote. The bytes are counted as written, whatever the header claims.
func (p *plan) writeFile(v *os.Root, i int, body io.Reader, left uint64, links *linking, now time.Time) (uint64, error) {
	rel := p.rel[i]
	flags := os.O_WRONLY
	ref, reuse := body.(*referenceReader)
	if links != nil && reuse && rel == p.members[i].path {
		size := uint64(ref.size) // #nosec G115 -- the size of a member is never negative
		if size > left {
			return 0, tooLarge(p.lim)
		}
		return size, links.reference(ref, rel, p.roomFor(rel), now)
	}
	if reuse {
		flags = os.O_RDWR
	}
	own := false // whether the file stays one of its own
	if room := p.roomFor(rel); room != nil {
		need := diskBlocks(p.members[i].size) * diskBlock
		if need > *room {
			return 0, fmt.Errorf("%s needs %d bytes of disk and %d are to spare: %w", rel, need, *room, syscall.ENOSPC)
		}
		*room -= need
		defer func() {
			if !own {
				*room += need
			}
		}()
	}
	f, err := createFile(v, rel, flags|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return 0, fmt.Errorf("create %s: %w", rel, err)
	}
	src := &sourceReader{r: io.LimitReader(body, int64(left)+1)} // #nosec G115 -- left is at most MaxExtractedBytes
	h := fileHash(rel)
	if links != nil {
		src.r = io.TeeReader(src.r, h)
	}
	var n int64
	if reuse && ref.size <= int64(left) && ref.clone(f) { // #nosec G115 -- left is bounded by MaxExtractedBytes
		n, err = io.Copy(io.Discard, src)
	} else {
		n, err = copyBody(f, src)
	}
	written := uint64(n) // #nosec G115 -- a byte count is never negative
	if err == nil {
		// nginx reads the site through the tenant's group, whatever the
		// archive or the umask say.
		err = f.Chmod(0o644)
	}
	if closeErr := closeFile(f); err == nil && closeErr != nil {
		err = closeErr
	}
	switch {
	case src.err != nil:
		return written, damagedAt(p.members[i].path)
	case err != nil:
		return written, fmt.Errorf("write %s: %w", rel, err)
	case written > left:
		return written, tooLarge(p.lim)
	}
	// nginx makes the ETag from time and size, and builds often write a
	// constant time: the deploy time tells browsers the file changed.
	if err := v.Chtimes(rel, now, now); err != nil {
		return written, fmt.Errorf("set time of %s: %w", rel, err)
	}
	if links != nil {
		shared, err := links.share(rel, n, hex.EncodeToString(h.Sum(nil)))
		own = err == nil && !shared
		return written, err
	}
	return written, nil
}

func linkError(name, target string, err error) error {
	var pe *fs.PathError
	switch {
	case errors.Is(err, syscall.ELOOP):
		return refuse(CodeBadArchive, "The link %s is part of a loop of links.", quote(name))
	case errors.Is(err, syscall.ENAMETOOLONG):
		return refuse(CodeBadArchive, "The link %s leads through too many folders; shorten its target.", quote(name))
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return refuse(CodeBadArchive, "The link %s points to %s, which is not part of the site.", quote(name), quote(target))
	case errors.As(err, &pe) && pe.Err.Error() == "path escapes from parent":
		// os.Root has no exported error for this.
		return escapingLink(name)
	}
	return fmt.Errorf("resolve link %s: %w", name, err)
}

// keepSettings stores the archive's pidgin.toml beside the version, byte
// for byte: later steps parse it again for its line numbers. Without one, a
// file of that name left by an earlier attempt is removed. It reports
// whether releases/<id>.toml is now in place.
func (p *plan) keepSettings(releases *os.Root, id string, now time.Time) (bool, error) {
	final := id + ".toml"
	if p.settings == nil {
		if err := releases.Remove(final); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("remove stale settings file: %w", err)
		}
		return false, nil
	}
	tmp := ".tmp-" + final
	f, err := createFile(releases, tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return false, fmt.Errorf("create settings file: %w", err)
	}
	_, err = writeBody(f, p.settings)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if closeErr := closeFile(f); err == nil && closeErr != nil {
		err = closeErr
	}
	if err == nil {
		err = releases.Chtimes(tmp, now, now)
	}
	if err != nil {
		return false, fmt.Errorf("write settings file: %w", err)
	}
	if err := rename(releases, tmp, final); err != nil {
		return false, fmt.Errorf("move settings file into place: %w", err)
	}
	return true, nil
}

// keptFiles says which files beside a version discard removes.
type keptFiles struct{ settings, manifest bool }

// discard removes what this extraction wrote and returns why it stopped.
// A full quota is the customer's quota_exceeded. If the removal
// fails too, the result is a failure, so a retry cleans up.
func discard(home, releases *os.Root, created []string, id string, kept keptFiles, cause error) error {
	var errs []error
	if releases != nil {
		errs = append(errs, removeTemporary(releases, id))
		if kept.settings {
			if err := releases.Remove(id + ".toml"); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove settings file: %w", err))
			}
		}
		if kept.manifest {
			if err := releases.Remove(id + manifestSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove manifest: %w", err))
			}
		}
	}
	for _, d := range slices.Backward(created) {
		// Something the tenant added meanwhile keeps the folder.
		if err := home.Remove(d); err != nil && !errors.Is(err, syscall.ENOTEMPTY) && !errors.Is(err, syscall.EEXIST) && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove %s: %w", d, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("making the version stopped (%v) and what it wrote could not be removed: %w", cause, err)
	}
	if quotaFull(cause) {
		return refuse(CodeQuotaExceeded, "The account has no disk space or number of files left for this version.")
	}
	return cause
}

// quotaFull tells a full account from a full node, which is ENOSPC. The
// quotas the agent sets, per user on ext4 and XFS and refquota on ZFS, all
// answer EDQUOT, for space and for the number of files. A project quota an
// operator put on XFS answers ENOSPC and counts as a full node.
func quotaFull(err error) bool { return errors.Is(err, syscall.EDQUOT) }
