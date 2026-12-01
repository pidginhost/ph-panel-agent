// Package store owns the filesystem layout the agent DAV daemon
// uses. Every path is rooted under a tenant home directory resolved
// through the agent's TenantIdentity state, so no caller has to
// hand-build paths.
package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// Subdir names. Kept as constants so a future rename touches one
// file. Each subtree lives under the tenant home and is owned by the
// tenant uid/gid; mode is 0700 because every subtree carries private
// tenant data (mail, calendars, contacts, draft blobs).
const (
	DAVDir               = ".dav"
	CalendarsSubdir      = "calendars"
	AddressbooksSubdir   = "addressbooks"
	MetaSubdir           = ".meta"
	DraftBlobsDir        = ".draft-blobs"
	RecipientHistoryFile = "recipient-history.ndjson"
	// DraftBlobRefsFile is the per-tenant index of which draft owns
	// which attachment hashes. Lives under .dav/.meta/ so it sits next
	// to seq.json and inherits the same atomic-replace + flock idiom.
	// The draftimap wrapper is the only writer; draftblobs.RefIndex
	// reads it to keep referenced blobs alive through a sweep.
	DraftBlobRefsFile = "draft-blob-refs.json"
)

// Paths bundles the resolved filesystem locations for one tenant.
// Construct with PathsFor and read fields; never mutate.
type Paths struct {
	TenantHome           string
	DAVRoot              string
	CalendarsDir         string
	AddressbooksDir      string
	MetaDir              string
	DraftBlobsDir        string
	RecipientHistoryFile string
	// DraftBlobRefsFile is the absolute path of the per-tenant draft
	// blob reference index (.dav/.meta/draft-blob-refs.json).
	DraftBlobRefsFile string
}

// PathsFor resolves the layout under a tenant home. tenantHome MUST
// be the absolute, cleaned home directory from the state-store
// TenantIdentity row (e.g. `/home/alice`). The function returns an
// error if tenantHome is empty, relative, or attempts a parent
// traversal; downstream code can trust the returned Paths fields
// without further validation.
func PathsFor(tenantHome string) (Paths, error) {
	if strings.TrimSpace(tenantHome) == "" {
		return Paths{}, errors.New("dav/store: tenant home is empty")
	}
	if strings.Contains(tenantHome, "\x00") {
		return Paths{}, fmt.Errorf("dav/store: tenant home %q contains NUL", tenantHome)
	}
	if !filepath.IsAbs(tenantHome) {
		return Paths{}, fmt.Errorf("dav/store: tenant home %q must be absolute", tenantHome)
	}
	// Reject parent traversal before filepath.Clean swallows it.
	// `/home/../etc` would otherwise normalise to `/etc` and pass.
	if hasParentSegment(tenantHome) {
		return Paths{}, fmt.Errorf("dav/store: tenant home %q must not traverse parents", tenantHome)
	}
	cleaned := filepath.Clean(tenantHome)
	if cleaned == "/" {
		return Paths{}, fmt.Errorf("dav/store: tenant home %q must not be the filesystem root", tenantHome)
	}
	davRoot := filepath.Join(cleaned, DAVDir)
	return Paths{
		TenantHome:           cleaned,
		DAVRoot:              davRoot,
		CalendarsDir:         filepath.Join(davRoot, CalendarsSubdir),
		AddressbooksDir:      filepath.Join(davRoot, AddressbooksSubdir),
		MetaDir:              filepath.Join(davRoot, MetaSubdir),
		DraftBlobsDir:        filepath.Join(cleaned, DraftBlobsDir),
		RecipientHistoryFile: filepath.Join(davRoot, RecipientHistoryFile),
		DraftBlobRefsFile:    filepath.Join(davRoot, MetaSubdir, DraftBlobRefsFile),
	}, nil
}

// slugShape and uidShape enforce the safe-charset rules for DAV
// resource identifiers. Slugs (collection names like "contacts" or
// "default") allow lowercase letters, digits, dashes, underscores.
// UIDs (resource identifiers like a vCard or iCal UID) allow a small
// URL/file/shell-safe ASCII set because they become resource filenames:
// letters, digits, dot, underscore, at, plus, colon, and dash.
// blobHashShape is the strict SHA-256 hex shape (exactly 64 lowercase
// hex characters) the draft-blob handler uses for content addressing.
var (
	slugShape     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	uidShape      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+:-]{0,254}$`)
	blobHashShape = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidateSlug returns nil when slug matches the safe-charset rule
// for a DAV collection name; otherwise it returns a descriptive
// error suitable for surfacing to the panel via a redacted RPC
// response.
func ValidateSlug(slug string) error {
	if !slugShape.MatchString(slug) {
		return fmt.Errorf("dav/store: invalid slug %q (must match %s)", slug, slugShape.String())
	}
	return nil
}

// ValidateUID enforces the safe-charset rule for DAV resource
// identifiers. UIDs come from the resource body (vCard UID,
// iCal UID) so the rule is more permissive than slugs but still
// rejects the patterns that could escape the resource directory or
// poison the filesystem walker.
func ValidateUID(uid string) error {
	if uid == "" {
		return errors.New("dav/store: uid is empty")
	}
	if len(uid) > 255 {
		return fmt.Errorf("dav/store: uid %q exceeds 255 chars", uid)
	}
	if strings.ContainsAny(uid, "/\x00\\") {
		return fmt.Errorf("dav/store: uid %q contains path separator or NUL", uid)
	}
	if strings.Contains(uid, "..") {
		return fmt.Errorf("dav/store: uid %q must not contain '..'", uid)
	}
	if strings.HasPrefix(uid, ".") {
		return fmt.Errorf("dav/store: uid %q must not start with '.'", uid)
	}
	if strings.HasSuffix(uid, ".") {
		return fmt.Errorf("dav/store: uid %q must not end with '.'", uid)
	}
	if strings.TrimSpace(uid) == "" {
		return errors.New("dav/store: uid is whitespace only")
	}
	if !uidShape.MatchString(uid) {
		return fmt.Errorf("dav/store: invalid uid %q (must match %s)", uid, uidShape.String())
	}
	return nil
}

// ValidateBlobHash enforces the SHA-256 hex shape used by the
// draft-blob handler. The hash flows from the request URL into the
// filesystem, so the rule is deliberately strict (exactly 64 lowercase
// hex characters) to forbid even valid-looking variants like uppercase
// or padded values from ever reaching the path layer. Errors are
// descriptive but never include the rejected hash itself, so a 4xx
// response body cannot echo whatever the caller sent.
func ValidateBlobHash(hash string) error {
	if hash == "" {
		return errors.New("dav/store: blob hash is empty")
	}
	if len(hash) != 64 {
		return fmt.Errorf("dav/store: blob hash must be exactly 64 hex characters (got %d)", len(hash))
	}
	if !blobHashShape.MatchString(hash) {
		return errors.New("dav/store: blob hash must be 64 lowercase hex characters")
	}
	return nil
}

func hasParentSegment(path string) bool {
	if !strings.Contains(path, "..") {
		return false
	}
	for _, segment := range strings.FieldsFunc(path, isPathSeparator) {
		if segment == ".." {
			return true
		}
	}
	return false
}

func isPathSeparator(r rune) bool {
	return r == '/' || r == '\\'
}
