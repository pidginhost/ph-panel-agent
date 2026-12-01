package apps

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/pidginhost/phpanel-server-agent/internal/tenantcmd"
	"github.com/pidginhost/phpanel-server-agent/internal/tenantfs"
)

// owner is the tenant identity that entries the agent creates in a docroot
// are handed to. A uid or gid <= 0 means it could not be resolved, and
// entries then keep the owner they were created with rather than being
// handed to root by accident.
//
// Ownership is only ever set on something the agent holds open: a new file
// through its own descriptor before it is renamed into place, and a
// directory through the descriptor the walk opened. Existing files are never
// chowned in place, because a tenant can give any inode another name after
// an ownership check; directories cannot be hard-linked.
type owner struct{ uid, gid int }

func (o owner) resolved() bool { return o.uid > 0 && o.gid > 0 }

// dirs returns the EnsurePath visitor that hands each directory on a walk to
// the tenant, or nil when the tenant is unresolved.
func (o owner) dirs() func(*tenantfs.Dir) error {
	if !o.resolved() {
		return nil
	}
	return func(d *tenantfs.Dir) error { return d.EnsureOwner(o.uid, o.gid) }
}

// files returns the ReplaceFile chown hook, or nil when the tenant is
// unresolved.
func (o owner) files() func(*os.File) error {
	if !o.resolved() {
		return nil
	}
	return func(f *os.File) error { return f.Chown(o.uid, o.gid) }
}

// docrootEntries returns docroot as entries below home, refusing a docroot
// that is not home itself or below it. The check is lexical; the entries are
// then opened one at a time without following links.
func docrootEntries(home, docroot string) ([]string, error) {
	rel, err := filepath.Rel(filepath.Clean(home), filepath.Clean(docroot))
	if err != nil {
		return nil, fmt.Errorf("resolve docroot %q under %q: %w", docroot, home, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("docroot %q is outside the tenant home %q", docroot, home)
	}
	return tenantfs.SplitPath(rel)
}

// markerPresent reports whether marker exists below the docroot. Any entry
// counts, a link included: a present marker means the install writes
// nothing.
func markerPresent(home *tenantfs.Dir, docroot []string, marker string) (bool, error) {
	names, err := tenantfs.SplitPath(marker)
	if err != nil {
		return false, fmt.Errorf("installed_marker: %w", err)
	}
	names = append(append([]string(nil), docroot...), names...)
	if len(names) == 0 {
		return false, fmt.Errorf("installed_marker %q names no entry", marker)
	}
	dir, err := home.OpenPath(names[:len(names)-1]...)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open installed_marker directory: %w", err)
	}
	_, statErr := dir.Lstat(names[len(names)-1])
	closeErr := dir.Close()
	switch {
	case errors.Is(statErr, fs.ErrNotExist):
		return false, closeErr
	case statErr != nil:
		return false, errors.Join(statErr, closeErr)
	}
	return true, closeErr
}

// Launcher runs the setup script as the tenant user via sudo (unprivileged,
// same security posture as the wp-cli path), in a cgroup below the tenant's
// when the agent manages tenant cgroups. The tenant shell has no namespace or
// seccomp wrapping; real nsjail/namespace wrapping of the one-shot setup
// script is a future hardening (Plan 3).
// Production wires appLauncher (cmd/agent/applauncher.go); tests inject a fake.
type Launcher interface {
	RunScript(ctx context.Context, tenant tenantcmd.Tenant, cwd, script string, env []string) (stdout string, err error)
}

// InstallSpec bundles the app manifest with the resolved context for one install.
type InstallSpec struct {
	Manifest Manifest
	Context  Context

	// Tenant is the account the setup script runs as.
	Tenant tenantcmd.Tenant

	// UID and GID are the tenant's Linux uid/gid. When both are >0 every
	// directory on the way to what the agent writes, and every file it
	// writes, is handed to the tenant so the tenant's sandboxed setup script
	// can write into the docroot. A value <=0 means the uid/gid could not be
	// resolved; ownership is left as created rather than set to root.
	UID int
	GID int

	// ConfineDir is the tenant's home directory. Every root-phase write
	// during Install is made relative to it through internal/tenantfs, one
	// entry at a time without following links. Must be set by callers;
	// Install fails closed if empty.
	ConfineDir string
}

// InstallResult reports the outcome of an Install call.
type InstallResult struct {
	AlreadyInstalled bool
	URL              string
}

// Engine holds the shared resources used across Install calls.
type Engine struct {
	HTTP       *http.Client
	CacheDir   string
	Launcher   Launcher
	Redis      RedisConfig
	RedisProbe RedisProbe
	// RedisACL, when non-nil, provisions a per-tenant ACL user before each
	// install. When nil, the engine falls back to the previous behaviour (no
	// per-tenant ACL user; REDIS_USER and REDIS_PASSWORD are not set).
	RedisACL *RedisACLManager
	// RedisQuota, when non-nil, returns the tenant's persisted Redis memory
	// ceiling in bytes. Redis is offered to an install only when the probe
	// succeeds AND this returns > 0. When nil, the quota gate is skipped
	// (probe-only) — production wiring (cmd/agent/main.go) always sets it.
	RedisQuota func(username string) (uint64, bool, error)
}

// sha256FileRe matches a lowercase hex SHA-256 digest (exactly 64 characters).
// Used as a defensive check before using the sha as a cache filename.
var sha256FileRe = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Install orchestrates a full app installation: idempotency check → fetch →
// extract → write config files → run setup script → return success URL.
// On error the docroot is NOT deleted so that a re-run can resume from the
// partial state (idempotent re-run).
func (e *Engine) Install(ctx context.Context, s InstallSpec) (result InstallResult, retErr error) {
	m := s.Manifest
	c := s.Context
	o := owner{uid: s.UID, gid: s.GID}

	// Fail closed if ConfineDir is not set — a missing ConfineDir means the
	// caller forgot to set the confinement boundary, which is a programming error.
	if s.ConfineDir == "" {
		return InstallResult{}, fmt.Errorf("install: ConfineDir must be set")
	}

	// The tenant home is the trust anchor: its parent is root-owned, so it
	// is opened by path. Everything below it is tenant-controlled and is
	// reached one entry at a time through tenantfs, which refuses links.
	docrootNames, err := docrootEntries(s.ConfineDir, c.Docroot)
	if err != nil {
		return InstallResult{}, err
	}
	home, err := tenantfs.OpenRoot(s.ConfineDir)
	if err != nil {
		return InstallResult{}, fmt.Errorf("open confine root: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, home.Close()) }()

	// Step 1: idempotency — if the installed marker already exists, skip everything.
	if m.Success.InstalledMarker != "" {
		present, err := markerPresent(home, docrootNames, m.Success.InstalledMarker)
		if err != nil {
			return InstallResult{}, err
		}
		if present {
			url, err := Render(m.Success.URLTemplate, c)
			if err != nil {
				return InstallResult{}, fmt.Errorf("render url_template: %w", err)
			}
			return InstallResult{AlreadyInstalled: true, URL: url}, nil
		}
	}

	// Step 1b: ensure the docroot exists before Extract writes into it.
	// 0755: nginx serves it and the tenant's php-fpm executes from it.
	docroot, err := home.EnsurePath(0o755, o.dirs(), docrootNames...)
	if err != nil {
		return InstallResult{}, fmt.Errorf("open docroot: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, docroot.Close()) }()

	// Step 2: fetch the archive.
	archivePath, err := FetchArchive(ctx, m.Fetch, e.HTTP, e.CacheDir)
	if err != nil {
		return InstallResult{}, fmt.Errorf("fetch archive: %w", err)
	}

	// Step 3: extract into the docroot.
	if err := Extract(ctx, docroot, archivePath, m.Fetch.StripComponents, s.UID, s.GID); err != nil {
		return InstallResult{}, fmt.Errorf("extract archive: %w", err)
	}

	// Step 4: build redis context and inject into the local copy of Context BEFORE
	// rendering file templates so that {{ redis.* }} is available in both files and
	// the setup env.  The probe is called once per install; a nil probe falls back
	// to DefaultRedisProbe.  A disabled/unreachable Redis yields available=false and
	// never fails the install.
	probe := e.RedisProbe
	if probe == nil {
		probe = DefaultRedisProbe
	}
	redisAllowed := probe(e.Redis)
	if redisAllowed && e.RedisQuota != nil {
		q, _, err := e.RedisQuota(c.Tenant["username"])
		if err != nil {
			slog.Warn("apps: redis quota lookup failed; installing without Redis",
				"tenant", c.Tenant["username"], "error", err)
			redisAllowed = false
		} else if q == 0 {
			redisAllowed = false
		}
	}
	if redisAllowed {
		redisOK := true
		user, pass := "", ""
		if e.RedisACL != nil {
			creds, aclErr := e.RedisACL.Ensure(ctx, c.Tenant["username"])
			if aclErr != nil {
				slog.Warn("apps: redis ACL provisioning failed; installing without Redis",
					"tenant", c.Tenant["username"], "error", aclErr)
				redisOK = false
			} else {
				user, pass = creds.User, creds.Password
			}
		}
		if redisOK {
			c.Redis = map[string]string{
				"available": "true",
				"host":      e.Redis.Host,
				"port":      strconv.Itoa(e.Redis.Port),
				"socket":    e.Redis.Socket,
				"prefix":    RedisKeyPrefix(c.Tenant["username"], c.Docroot),
				"user":      user,
				"password":  pass,
			}
		} else {
			c.Redis = map[string]string{"available": "false"}
		}
	} else {
		c.Redis = map[string]string{
			"available": "false",
		}
	}

	// Step 4b: render and write each Files entry below the docroot. Each is
	// private (0600) and already the tenant's when it appears.
	for _, ft := range m.Files {
		rendered, err := Render(ft.Template, c)
		if err != nil {
			return InstallResult{}, fmt.Errorf("render file %s: %w", ft.Path, err)
		}
		if err := writeDocrootFile(docroot, ft.Path, []byte(rendered), 0o600, o); err != nil {
			return InstallResult{}, fmt.Errorf("write file %s: %w", ft.Path, err)
		}
	}

	// Step 5: build env and run setup script.
	env, err := c.EnvVars(m.Env)
	if err != nil {
		return InstallResult{}, fmt.Errorf("build env: %w", err)
	}
	if _, err := e.Launcher.RunScript(ctx, s.Tenant, c.Docroot, m.Setup, env); err != nil {
		return InstallResult{}, fmt.Errorf("run setup: %w", err)
	}

	// Step 6: render and return success URL.
	url, err := Render(m.Success.URLTemplate, c)
	if err != nil {
		return InstallResult{}, fmt.Errorf("render url_template: %w", err)
	}
	return InstallResult{URL: url}, nil
}

// FetchArchive downloads the archive at f.URL via httpc, verifies its SHA-256
// digest against f.SHA256, and caches the result under cacheDir keyed by the
// expected digest. If a cached file already exists and its digest matches it is
// returned immediately without a network round-trip.
//
// On a digest mismatch the temporary download file is deleted and an error
// containing "sha256" is returned.
func FetchArchive(ctx context.Context, f Fetch, httpc *http.Client, cacheDir string) (string, error) {
	if err := os.MkdirAll(cacheDir, 0755); err != nil { // #nosec G301 -- cache dir for public artifacts
		return "", fmt.Errorf("mkdir cache dir: %w", err)
	}

	// Defensive: require sha256 to be a valid 64-char lowercase hex digest before
	// using it as a cache filename — prevents path traversal via a malicious sha value.
	if !sha256FileRe.MatchString(f.SHA256) {
		return "", fmt.Errorf("fetch: sha256 %q is not a valid 64-char lowercase hex digest", f.SHA256)
	}

	cached := filepath.Join(cacheDir, f.SHA256+".tgz")

	// Reuse cached file if it is present and its digest still matches.
	if _, err := os.Stat(cached); err == nil {
		if ok, verr := verifySHA256(cached, f.SHA256); verr == nil && ok {
			return cached, nil
		}
		// Stale / corrupted cache entry — remove and re-download.
		_ = os.Remove(cached)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return "", fmt.Errorf("get archive: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("get archive: status %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp(cacheDir, "fetch-dl-*")
	if err != nil {
		return "", fmt.Errorf("temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		return "", fmt.Errorf("write archive: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close archive: %w", err)
	}

	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, f.SHA256) {
		return "", fmt.Errorf("sha256 mismatch: got %s, want %s", got, f.SHA256)
	}

	if err := os.Rename(tmpName, cached); err != nil {
		return "", fmt.Errorf("cache archive: %w", err)
	}
	cleanup = false
	return cached, nil
}

// verifySHA256 reads path and returns true when its hex digest matches want.
func verifySHA256(path, want string) (bool, error) {
	f, err := os.Open(path) // #nosec G304 -- caller-controlled cache path
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	got := hex.EncodeToString(h.Sum(nil))
	return strings.EqualFold(got, want), nil
}

// detectArchive returns "zip", "gzip", or "" by inspecting the leading magic
// bytes of the file at path. It is used by Extract to choose the correct
// decompressor without relying on the file extension.
func detectArchive(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- path is the agent-controlled cache file
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return "", err
	}
	switch {
	case magic[0] == 0x1f && magic[1] == 0x8b:
		return "gzip", nil
	case magic[0] == 'P' && magic[1] == 'K' && magic[2] == 0x03 && magic[3] == 0x04:
		return "zip", nil
	}
	return "", fmt.Errorf("unrecognized archive format (magic %#x %#x %#x %#x)", magic[0], magic[1], magic[2], magic[3])
}

// safeRelPath checks that the entry path (all parts) does not contain ".."
// segments, and returns the stripped+joined relative path along with true when
// it is safe. It returns ("", false) when:
//   - Any component in the full (pre-strip) path is ".." — reject regardless
//     of strip_components to prevent an adversary from hiding traversal behind
//     stripped prefixes (e.g. a zip entry "../evil.txt" with stripComponents=1
//     would otherwise produce "evil.txt" after stripping).
//   - The first element is an absolute path component.
//   - After stripping there are no components left.
//   - The joined result is empty or ".".
//
// Both the tar and zip extraction paths call this helper so the rejection logic
// is shared and cannot diverge.
func safeRelPath(parts []string, stripComponents int) (string, bool) {
	// Reject any entry that contains ".." in ANY component (pre- or post-strip).
	for _, seg := range parts {
		if seg == ".." {
			return "", false
		}
	}
	// Reject absolute paths (first component is "/" or has a drive letter on Windows).
	if len(parts) > 0 && filepath.IsAbs(parts[0]) {
		return "", false
	}
	if len(parts) <= stripComponents {
		return "", false
	}
	rel := filepath.Join(parts[stripComponents:]...)
	if rel == "" || rel == "." {
		return "", false
	}
	return rel, true
}

// Extract decompresses the archive at archivePath into dest. The archive
// format is auto-detected by magic bytes: gzip'd tar (magic 1f 8b) and zip
// (magic PK\x03\x04) are supported. The first stripComponents path segments
// of every entry are discarded before writing.
//
// dest is inside a tree the tenant controls, so every write is relative to a
// directory descriptor: directories are reached with tenantfs one entry at a
// time and a link on the way is refused, and each file is written to a new
// temporary file and renamed into place, so nothing the tenant planted at an
// entry's name is opened, followed or truncated. When uid and gid are both
// positive, every directory on the way and every file written is handed to
// that owner through its descriptor.
// Directories are created with mode 0755; files are written with mode 0644.
// Cancellation is checked between entries and during content reads. A failed
// or cancelled extraction leaves completed entries for an idempotent retry;
// the file being written is not published. Gzip streams are validated through
// EOF, including the checksum and trailer, before reporting success.
func Extract(ctx context.Context, dest *tenantfs.Dir, archivePath string, stripComponents, uid, gid int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if stripComponents < 0 {
		stripComponents = 0
	}
	o := owner{uid: uid, gid: gid}

	kind, err := detectArchive(archivePath)
	if err != nil {
		return fmt.Errorf("detect archive format: %w", err)
	}

	if kind == "zip" {
		return extractZip(ctx, dest, archivePath, stripComponents, o)
	}

	f, err := os.Open(archivePath) // #nosec G304 -- caller-controlled archive path
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer func() { _ = f.Close() }()

	gr, err := gzip.NewReader(archiveContextReader{ctx: ctx, reader: f})
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer func() { _ = gr.Close() }()

	r := archiveContextReader{ctx: ctx, reader: gr}
	tr := tar.NewReader(r)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar next: %w", err)
		}

		// Strip leading path components and reject unsafe paths.
		parts := strings.Split(filepath.ToSlash(hdr.Name), "/")
		rel, ok := safeRelPath(parts, stripComponents)
		if !ok {
			// Purely stripped-out paths (len(parts) <= stripComponents or
			// rel == ".") are skipped cleanly. A tar entry with ".." or an
			// absolute path fails the extraction, as it always has.
			if len(parts) <= stripComponents {
				continue
			}
			rest := filepath.Join(parts[stripComponents:]...)
			if rest == "" || rest == "." {
				continue
			}
			return fmt.Errorf("archive entry %q escapes the destination", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := ensureArchiveDir(dest, rel, o); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := writeArchiveFile(dest, rel, tr, o); err != nil {
				return err
			}
		default:
			// Symlinks, hard links, devices etc. are silently skipped for security.
		}
	}
	// A tar end marker does not consume the gzip trailer. Close does not
	// validate it either; read through gzip EOF before accepting the archive.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return fmt.Errorf("finish archive gzip: %w", err)
	}
	return ctx.Err()
}

// archiveContextReader checks cancellation even when decompressed data is
// already buffered. Keeping only Read also prevents io.Copy fast paths from
// bypassing the context checks while a large entry is copied.
type archiveContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r archiveContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// extractZip extracts the zip archive at archivePath into dest. It mirrors
// the safety model of the tar path:
//   - strip_components leading path segments are discarded.
//   - Entries whose stripped path contains ".." or is absolute are silently
//     skipped (never written) — this prevents directory-traversal attacks.
//   - Symlink entries are silently skipped.
//   - Directories are created with mode 0755; files with mode 0644.
func extractZip(ctx context.Context, dest *tenantfs.Dir, archivePath string, stripComponents int, o owner) error {
	zr, err := zip.OpenReader(archivePath) // #nosec G304 -- caller-controlled cache file
	if err != nil {
		return fmt.Errorf("zip open: %w", err)
	}
	defer func() { _ = zr.Close() }()

	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Strip leading path components and validate the resulting path.
		parts := strings.Split(filepath.ToSlash(zf.Name), "/")
		// Remove trailing empty element produced by a trailing slash (directory entry).
		if len(parts) > 0 && parts[len(parts)-1] == "" {
			parts = parts[:len(parts)-1]
		}

		rel, ok := safeRelPath(parts, stripComponents)
		if !ok {
			// Silently skip: entry had too few components, is empty, contains
			// ".." segments, or is an absolute path.
			continue
		}

		// Skip symlink entries: the agent never creates links in a tenant tree.
		if zf.Mode()&os.ModeSymlink != 0 {
			continue
		}

		if zf.FileInfo().IsDir() {
			if err := ensureArchiveDir(dest, rel, o); err != nil {
				return err
			}
			continue
		}

		rc, err := zf.Open()
		if err != nil {
			return fmt.Errorf("zip open entry %s: %w", zf.Name, err)
		}
		writeErr := writeArchiveFile(dest, rel, archiveContextReader{ctx: ctx, reader: rc}, o)
		if err := errors.Join(writeErr, rc.Close()); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// ensureArchiveDir creates the directory rel below dest, and any missing
// directory on the way, with mode 0755 (nginx and php-fpm need traverse).
func ensureArchiveDir(dest *tenantfs.Dir, rel string, o owner) error {
	names, err := tenantfs.SplitPath(rel)
	if err != nil {
		return fmt.Errorf("archive directory %s: %w", rel, err)
	}
	dir, err := dest.EnsurePath(0o755, o.dirs(), names...)
	if err != nil {
		return fmt.Errorf("mkdir %s: %w", rel, err)
	}
	return dir.Close()
}

// writeArchiveFile writes the archive file rel below dest with mode 0644 so
// nginx can serve it.
func writeArchiveFile(dest *tenantfs.Dir, rel string, r io.Reader, o owner) error {
	return writeDocrootFileFrom(dest, rel, 0o644, o, func(w io.Writer) error {
		_, err := io.Copy(w, r)
		return err
	})
}

// writeDocrootFile writes data as the file rel below docroot with mode perm.
func writeDocrootFile(docroot *tenantfs.Dir, rel string, data []byte, perm os.FileMode, o owner) error {
	return writeDocrootFileFrom(docroot, rel, perm, o, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// writeDocrootFileFrom creates any missing directory on the way to rel and
// replaces the file at rel through a temporary file and a rename. A link or
// a directory already at rel is refused rather than replaced: the agent does
// not overwrite what the tenant deliberately put there. Anything else at rel,
// a stale file, a hard link or a FIFO, is replaced without being opened.
func writeDocrootFileFrom(docroot *tenantfs.Dir, rel string, perm os.FileMode, o owner, write func(io.Writer) error) (err error) {
	names, err := tenantfs.SplitPath(rel)
	if err != nil {
		return fmt.Errorf("file %s: %w", rel, err)
	}
	if len(names) == 0 {
		return fmt.Errorf("file %q names the directory itself", rel)
	}
	parent, err := docroot.EnsurePath(0o755, o.dirs(), names[:len(names)-1]...)
	if err != nil {
		return fmt.Errorf("mkdir parent of %s: %w", rel, err)
	}
	defer func() { err = errors.Join(err, parent.Close()) }()

	name := names[len(names)-1]
	info, err := parent.Lstat(name)
	switch {
	case err == nil && info.IsSymlink():
		return fmt.Errorf("%w %q", tenantfs.ErrSymlink, filepath.Join(parent.Path(), name))
	case err == nil && info.IsDir():
		return fmt.Errorf("create %s: a directory is in the way", filepath.Join(parent.Path(), name))
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return parent.ReplaceFile(name, tenantfs.ReplaceOptions{
		TempPrefix: ".phpanel-install-",
		Perm:       perm,
		Chown:      o.files(),
	}, write)
}
