// Package apps installs pre-canned web applications inside an
// existing tenant's home directory. The first (and so far only)
// supported app is WordPress; the agent's AppInstallerService RPC
// surface invokes this from the panel.
package apps

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pidginhost/ph-panel-agent/internal/state"
	"github.com/pidginhost/ph-panel-agent/internal/tenantcmd"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// WordPressInstaller drives `wp-cli` to install WordPress into a
// tenant's docroot. It does NOT provision the database — that's
// the panel's job (it pushes a Database CREATE ApplyChange before
// calling the installer). It only configures wp-config.php and
// runs the schema + admin-user setup.
type WordPressInstaller struct {
	// HTTPClient downloads the wordpress.org tarball. tests
	// inject a stub serving an in-memory tarball so the install
	// path is exercised without network.
	HTTPClient *http.Client

	// CacheDir is where the latest WP tarball gets cached so
	// repeated installs don't redownload. Default: /var/cache/phpanel.
	CacheDir string

	// TarballURL points at wordpress.org's latest tarball.
	// Overridable for tests / air-gapped deployments.
	TarballURL string

	// Now is the wall clock; tests override.
	Now func() time.Time
}

var (
	// A second installer must wait until the first has either finished setup
	// or removed its provisional config. All installer instances share this.
	wordPressRoots          state.TenantLocks
	wordpressExtractTimeout = 2 * time.Minute
	wordpressWPCLITimeout   = 10 * time.Minute
)

const (
	// wpCLIOutputLimit bounds what the agent keeps of each wp-cli output
	// stream; a plugin list is a few hundred kilobytes at most.
	wpCLIOutputLimit = 4 << 20
	// Without PHP's readline extension, wp-cli's prompt reads at most
	// 1024 bytes with stream_get_line. Longer passwords would be truncated.
	wpAdminPasswordMaxBytes = 1024
	// wpMarkerFileMaxBytes bounds the read of a tenant .htaccess or
	// index.php when uninstall checks whether it is WordPress's own; the
	// shipped files are a few hundred bytes.
	wpMarkerFileMaxBytes = 1 << 20
)

// siteURLOrFallback returns siteURL when set, otherwise builds
// the legacy "http://<domain>" form. Used in two spots
// (wp core install --url and the returned login URL); keeping it
// as a helper avoids repeated copy-paste of the fallback string.
func siteURLOrFallback(siteURL, domain string) string {
	if siteURL != "" {
		return siteURL
	}
	return "http://" + domain
}

// NewWordPressInstaller returns an installer with production
// defaults. Override fields on the returned struct for tests.
func NewWordPressInstaller() *WordPressInstaller {
	return &WordPressInstaller{
		HTTPClient: &http.Client{Timeout: 90 * time.Second},
		CacheDir:   "/var/cache/phpanel",
		TarballURL: "https://wordpress.org/latest.tar.gz",
		Now:        time.Now,
	}
}

// InstallRequest is the resolved parameter set the installer
// needs. The caller (server-side RPC handler) maps the proto
// fields onto this struct and applies defaults like the docroot
// fallback.
type InstallRequest struct {
	// Tenant is the account wp-cli runs as.
	Tenant tenantcmd.Tenant
	// TenantUID and TenantGID own every file the install writes.
	TenantUID int
	TenantGID int
	// HomeDir is the tenant's home directory, the trust anchor for every
	// root write: DocumentRoot must be HomeDir or lie below it, and it is
	// reached through a handle on HomeDir without following links.
	HomeDir      string
	DocumentRoot string
	Domain       string
	// SiteURL is the URL the install answers on, including any
	// sub-path (e.g. "https://example.com/blog"). Used as
	// wp-cli's --url and stored in WP_HOME / WP_SITEURL. Empty
	// falls back to "http://<Domain>".
	SiteURL       string
	DBName        string
	DBUser        string
	DBPassword    string
	DBHost        string
	SiteTitle     string
	AdminUser     string
	AdminEmail    string
	AdminPassword string
	AdminLocale   string
}

// WPInstallResult mirrors InstallWordPressResponse.
type WPInstallResult struct {
	AlreadyInstalled bool
	LoginURL         string
	Message          string
}

// UninstallRequest controls a WordPress removal. Uninstall reaches
// DocumentRoot through a handle on HomeDir without following links,
// checks that wp-config.php exists, and sweeps the canonical WP file set.
type UninstallRequest struct {
	// HomeDir is the tenant's home directory; DocumentRoot must be
	// HomeDir or lie below it.
	HomeDir      string
	DocumentRoot string

	// RemoveRoot, when true, deletes DocumentRoot itself after
	// wiping its contents. Used for sub-path installs (the dir was
	// created solely for the WP install). For root-level installs
	// that share docroot with other tenant content the caller
	// passes false and only the WP file set is removed.
	RemoveRoot bool
}

// UninstallResult mirrors UninstallWordPressResponse.
type UninstallResult struct {
	AlreadyUninstalled bool
	Message            string
}

// UpdateRequest controls an in-place WordPress update. The panel
// takes the pre-update backup; the agent only verifies this looks
// like an existing install and then runs wp-cli as the tenant.
type UpdateRequest struct {
	Tenant       tenantcmd.Tenant
	DocumentRoot string
}

type UpdateResult struct {
	Message string
}

type InventoryRequest struct {
	Tenant       tenantcmd.Tenant
	DocumentRoot string
}

type ExtensionInfo struct {
	Name            string
	Title           string
	Version         string
	Status          string
	UpdateAvailable bool
	UpdateVersion   string
}

type InventoryResult struct {
	Plugins []ExtensionInfo
	Themes  []ExtensionInfo
	Message string
}

// Install drives the full WP setup. Idempotent: returns
// AlreadyInstalled=true when wp-config.php already exists at the
// target docroot and makes no changes.
//
// Install runs as root inside a tree the tenant controls. The docroot
// is reached from the tenant home one entry at a time without following
// a link, and every root write is relative to it: the tarball is
// extracted with Extract and wp-config.php is written by ReplaceFile,
// both handing what they create to the tenant through its descriptor.
func (i *WordPressInstaller) Install(ctx context.Context, req InstallRequest) (result *WPInstallResult, retErr error) {
	if err := req.validate(); err != nil {
		return nil, err
	}
	docrootNames, err := docrootEntries(req.HomeDir, req.DocumentRoot)
	if err != nil {
		return nil, err
	}
	unlock, err := wordPressRoots.Lock(ctx, filepath.Clean(req.DocumentRoot))
	if err != nil {
		return nil, err
	}
	defer unlock()
	home, err := tenantfs.OpenRoot(req.HomeDir)
	if err != nil {
		return nil, fmt.Errorf("open tenant home: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, home.Close()) }()

	configPath := filepath.Join(req.DocumentRoot, "wp-config.php")
	installed, err := wordPressConfigured(home, docrootNames)
	if err != nil {
		return nil, err
	}
	if installed {
		return &WPInstallResult{
			AlreadyInstalled: true,
			Message:          fmt.Sprintf("wp-config.php already at %s; install skipped", configPath),
		}, nil
	}

	if _, err := exec.LookPath("wp"); err != nil {
		return nil, fmt.Errorf("wp-cli not installed (apt install wp-cli or fetch from https://wp-cli.org/): %w", err)
	}

	// 0755: nginx and php-fpm need traverse on every directory to the docroot.
	o := owner{uid: req.TenantUID, gid: req.TenantGID}
	docroot, err := home.EnsurePath(0o755, o.dirs(), docrootNames...)
	if err != nil {
		return nil, fmt.Errorf("open docroot %s: %w", req.DocumentRoot, err)
	}
	defer func() { retErr = errors.Join(retErr, docroot.Close()) }()

	if err := i.fetchTarball(ctx); err != nil {
		return nil, fmt.Errorf("fetch wordpress tarball: %w", err)
	}

	// Extract replaces entries. Refuse an existing setup page before it can
	// be overwritten, including a link, FIFO or directory at that name.
	if err := checkSetupAbsent(docroot); err != nil {
		return nil, fmt.Errorf("extract wordpress: %w", err)
	}

	// Strip the tarball's wordpress/ top level so the layout is
	// <docroot>/index.php rather than <docroot>/wordpress/index.php.
	extractCtx, cancel := context.WithTimeout(ctx, wordpressExtractTimeout)
	extractErr := Extract(extractCtx, docroot, i.cachedTarball(), 1, req.TenantUID, req.TenantGID)
	cancel()
	// Even a partial extraction may have published the setup page.
	admin, err := docroot.OpenDir("wp-admin")
	if err == nil {
		defer func() { retErr = errors.Join(retErr, admin.Close()) }()
		page, info, openErr := admin.OpenFile(setupPage)
		if openErr == nil {
			defer func() {
				retErr = errors.Join(retErr, finishInstallFile(admin, setupPage, page, info, retErr))
			}()
		} else if !errors.Is(openErr, fs.ErrNotExist) {
			err = openErr
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err := errors.Join(extractErr, err); err != nil {
		return nil, fmt.Errorf("extract wordpress: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("extract wordpress: %w", err)
	}

	written, err := i.writeConfig(docroot, req)
	if written != nil {
		file, info, openErr := docroot.OpenFile("wp-config.php")
		if openErr != nil {
			return nil, errors.Join(err, fmt.Errorf("inspect wp-config.php: %w", openErr))
		}
		current, statErr := file.Stat()
		if statErr != nil || !os.SameFile(current, written) {
			return nil, errors.Join(err, errors.New("wp-config.php changed during installation"), statErr, file.Close())
		}
		defer func() {
			retErr = errors.Join(retErr, finishInstallFile(docroot, "wp-config.php", file, info, retErr))
		}()
	}
	if err != nil {
		return nil, fmt.Errorf("write wp-config.php: %w", err)
	}

	if err := i.runCoreInstall(ctx, req); err != nil {
		return nil, fmt.Errorf("wp core install: %w", err)
	}

	loginURL := siteURLOrFallback(req.SiteURL, req.Domain) + "/wp-login.php"
	return &WPInstallResult{
		LoginURL: loginURL,
		Message:  fmt.Sprintf("WordPress installed at %s", req.DocumentRoot),
	}, nil
}

// setupPage is the wp-admin page that asks a visitor for database settings
// when there is no wp-config.php.
const setupPage = "setup-config.php"

// Keep the inode open through wp-cli so its number cannot be recycled.
// On failure remove only the same entry in the same held directory.
func finishInstallFile(dir *tenantfs.Dir, name string, file *os.File, written tenantfs.Info, failure error) error {
	var err error
	if failure != nil {
		var current tenantfs.Info
		current, err = dir.Lstat(name)
		if err == nil && tenantfs.SameFile(current, written) {
			err = dir.Remove(name)
		}
		if errors.Is(err, fs.ErrNotExist) {
			err = nil
		}
	}
	return errors.Join(err, file.Close())
}

func checkSetupAbsent(docroot *tenantfs.Dir) (err error) {
	admin, err := docroot.OpenDir("wp-admin")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open wp-admin: %w", err)
	}
	defer func() { err = errors.Join(err, admin.Close()) }()
	_, err = admin.Lstat(setupPage)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		return errors.New("wp-admin/setup-config.php already exists")
	}
	return err
}

// wordPressConfigured reports whether the docroot holds a wp-config.php.
// A missing docroot or config means no install. The docroot is reached
// without following links and the config is inspected with lstat: a
// config that is a link, or anything but a regular file, is refused,
// because root can neither vouch for it without following it nor write
// over it without being redirected.
func wordPressConfigured(home *tenantfs.Dir, docrootNames []string) (bool, error) {
	docroot, err := home.OpenPath(docrootNames...)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open docroot: %w", err)
	}
	info, statErr := docroot.Lstat("wp-config.php")
	closeErr := docroot.Close()
	switch {
	case errors.Is(statErr, fs.ErrNotExist):
		return false, closeErr
	case statErr != nil:
		return false, errors.Join(fmt.Errorf("stat wp-config.php: %w", statErr), closeErr)
	case !info.IsRegular():
		return false, errors.Join(fmt.Errorf("wp-config.php in the docroot is not a regular file (%s)", info.Mode.Type()), closeErr)
	}
	return true, closeErr
}

func (i *WordPressInstaller) Update(ctx context.Context, req UpdateRequest) (*UpdateResult, error) {
	if err := validateExistingWordPress(req.Tenant, req.DocumentRoot); err != nil {
		return nil, err
	}
	if _, err := exec.LookPath("wp"); err != nil {
		return nil, fmt.Errorf("wp-cli not installed (apt install wp-cli or fetch from https://wp-cli.org/): %w", err)
	}

	steps := [][]string{
		{"core", "update"},
		{"plugin", "update", "--all"},
		{"theme", "update", "--all"},
	}
	for _, step := range steps {
		if err := runWPCLI(ctx, req.Tenant, req.DocumentRoot, step...); err != nil {
			return nil, err
		}
	}
	return &UpdateResult{Message: fmt.Sprintf("WordPress updated at %s", req.DocumentRoot)}, nil
}

func (i *WordPressInstaller) Inventory(ctx context.Context, req InventoryRequest) (*InventoryResult, error) {
	if err := validateExistingWordPress(req.Tenant, req.DocumentRoot); err != nil {
		return nil, err
	}
	if _, err := exec.LookPath("wp"); err != nil {
		return nil, fmt.Errorf("wp-cli not installed (apt install wp-cli or fetch from https://wp-cli.org/): %w", err)
	}
	plugins, err := listWordPressExtensions(ctx, req.Tenant, req.DocumentRoot, "plugin")
	if err != nil {
		return nil, err
	}
	themes, err := listWordPressExtensions(ctx, req.Tenant, req.DocumentRoot, "theme")
	if err != nil {
		return nil, err
	}
	return &InventoryResult{
		Plugins: plugins,
		Themes:  themes,
		Message: fmt.Sprintf("WordPress inventory read at %s", req.DocumentRoot),
	}, nil
}

func validateExistingWordPress(tenant tenantcmd.Tenant, documentRoot string) error {
	if tenant.Username() == "" {
		return fmt.Errorf("tenant account is required")
	}
	if documentRoot == "" {
		return fmt.Errorf("document_root is required")
	}
	if !filepath.IsAbs(documentRoot) {
		return fmt.Errorf("document_root must be absolute, got %q", documentRoot)
	}
	configPath := filepath.Join(documentRoot, "wp-config.php")
	if _, err := os.Stat(configPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("wp-config.php missing at %s", configPath)
		}
		return fmt.Errorf("stat wp-config.php: %w", err)
	}
	return nil
}

func listWordPressExtensions(ctx context.Context, tenant tenantcmd.Tenant, documentRoot, kind string) ([]ExtensionInfo, error) {
	out, err := runWPCLIOutput(ctx, tenant, documentRoot, kind, "list", "--format=json", "--fields=name,title,version,status,update,update_version")
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Name          string `json:"name"`
		Title         string `json:"title"`
		Version       string `json:"version"`
		Status        string `json:"status"`
		Update        string `json:"update"`
		UpdateVersion string `json:"update_version"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("parse wp %s list: %w", kind, err)
	}
	items := make([]ExtensionInfo, 0, len(rows))
	for _, row := range rows {
		items = append(items, ExtensionInfo{
			Name:            row.Name,
			Title:           row.Title,
			Version:         row.Version,
			Status:          row.Status,
			UpdateAvailable: strings.EqualFold(row.Update, "available"),
			UpdateVersion:   row.UpdateVersion,
		})
	}
	return items, nil
}

// Uninstall removes the WordPress filesystem layout from
// req.DocumentRoot. Idempotent: a missing wp-config.php returns
// AlreadyUninstalled=true and makes no changes. The canonical WP
// file set is hard-coded — wp-config.php, the wp-admin / wp-content
// / wp-includes directories, every wp-*.php at the docroot, plus
// .htaccess and index.php that come from the official tarball.
// Anything else the operator added (uploads outside wp-content,
// custom .htaccess overrides) survives unless RemoveRoot=true, in
// which case the docroot itself is deleted after the sweep.
//
// The docroot is reached from the tenant home one entry at a time
// without following a link, and every removal is relative to it, so a
// link the tenant planted is removed as a link and never followed to its
// target.
func (i *WordPressInstaller) Uninstall(ctx context.Context, req UninstallRequest) (result *UninstallResult, retErr error) {
	if req.DocumentRoot == "" {
		return nil, fmt.Errorf("document_root is required")
	}
	if !filepath.IsAbs(req.DocumentRoot) {
		return nil, fmt.Errorf("document_root must be absolute, got %q", req.DocumentRoot)
	}
	if !filepath.IsAbs(req.HomeDir) {
		return nil, fmt.Errorf("home_dir must be absolute, got %q", req.HomeDir)
	}
	docrootNames, err := docrootEntries(req.HomeDir, req.DocumentRoot)
	if err != nil {
		return nil, err
	}
	if req.RemoveRoot && len(docrootNames) == 0 {
		return nil, fmt.Errorf("remove_root would remove the tenant home itself")
	}
	unlock, err := wordPressRoots.Lock(ctx, filepath.Clean(req.DocumentRoot))
	if err != nil {
		return nil, err
	}
	defer unlock()
	home, err := tenantfs.OpenRoot(req.HomeDir)
	if err != nil {
		return nil, fmt.Errorf("open tenant home: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, home.Close()) }()

	configPath := filepath.Join(req.DocumentRoot, "wp-config.php")
	installed, err := wordPressConfigured(home, docrootNames)
	if err != nil {
		return nil, err
	}
	if !installed {
		return &UninstallResult{
			AlreadyUninstalled: true,
			Message:            fmt.Sprintf("wp-config.php missing at %s; nothing to do", configPath),
		}, nil
	}

	if err := sweepWordPress(home, docrootNames); err != nil {
		return nil, err
	}

	if req.RemoveRoot {
		// Drop the docroot dir itself; removes only an empty directory
		// so we abort if any operator content lingers: uninstall
		// must not silently take user files with it.
		last := len(docrootNames) - 1
		parent, err := home.OpenPath(docrootNames[:last]...)
		if err != nil {
			return nil, fmt.Errorf("open docroot parent: %w", err)
		}
		removeErr := parent.RemoveEmptyDir(docrootNames[last])
		closeErr := parent.Close()
		if removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			return nil, errors.Join(fmt.Errorf("remove docroot: %w (operator content remains)", removeErr), closeErr)
		}
		if closeErr != nil {
			return nil, closeErr
		}
	}

	return &UninstallResult{
		Message: fmt.Sprintf("WordPress removed from %s", req.DocumentRoot),
	}, nil
}

// sweepWordPress removes the canonical WP file set from the docroot.
// Any remove failure is wrapped and surfaced: partial removal would
// leave the docroot in a half-installed state which is worse than
// refusing the operation outright.
func sweepWordPress(home *tenantfs.Dir, docrootNames []string) (retErr error) {
	docroot, err := home.OpenPath(docrootNames...)
	if err != nil {
		return fmt.Errorf("open docroot: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, docroot.Close()) }()

	// RemoveAll unlinks a link named like a canonical directory as the
	// link itself, and never descends through a link below a real one.
	for _, d := range []string{"wp-admin", "wp-content", "wp-includes"} {
		if err := docroot.RemoveAll(d); err != nil {
			return fmt.Errorf("remove %s: %w", d, err)
		}
	}

	names, err := docroot.ReadDirNames()
	if err != nil {
		return fmt.Errorf("read docroot: %w", err)
	}
	for _, name := range names {
		isWPFile := strings.HasPrefix(name, "wp-") &&
			(strings.HasSuffix(name, ".php") || name == "wp-config.php")
		if !isWPFile && name != ".htaccess" && name != "index.php" && name != "license.txt" && name != "readme.html" && name != "xmlrpc.php" {
			continue
		}
		info, err := docroot.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("stat %s: %w", name, err)
		}
		if info.IsDir() {
			// A directory is not one of the files WordPress ships.
			continue
		}
		// .htaccess and index.php are only removed when they look
		// like the canonical WP-shipped versions — operator-edited
		// rewrites should survive an uninstall. Cheap heuristic:
		// the canonical files reference WordPress core constants.
		if name == ".htaccess" || name == "index.php" {
			// Some non-regular files (notably Unix sockets) cannot be
			// opened at all. Leave them alone before attempting OpenFile,
			// which still rechecks the opened inode against tenant swaps.
			if !info.IsRegular() {
				continue
			}
			canonical, err := isCanonicalWPFile(docroot, name)
			if err != nil {
				return fmt.Errorf("inspect %s: %w", name, err)
			}
			if !canonical {
				continue
			}
		}
		if err := docroot.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", name, err)
		}
	}
	return nil
}

// isCanonicalWPFile reports whether name is a regular file carrying the
// markers of the WP-shipped version. Anything else, a link included, is
// left in place: vouching for it would mean following it. OpenFile never
// follows a link and does not block on a FIFO, and the content read is
// that of the file it checked. The tenant decides how large the file is, so
// at most wpMarkerFileMaxBytes are read; a larger file is not WordPress's.
func isCanonicalWPFile(docroot *tenantfs.Dir, name string) (bool, error) {
	f, info, err := docroot.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, tenantfs.ErrSymlink) || errors.Is(err, tenantfs.ErrNotRegular) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Size > wpMarkerFileMaxBytes {
		return false, f.Close()
	}
	body, readErr := io.ReadAll(io.LimitReader(f, wpMarkerFileMaxBytes+1))
	if err := errors.Join(readErr, f.Close()); err != nil {
		return false, err
	}
	if len(body) > wpMarkerFileMaxBytes {
		return false, nil
	}
	return looksLikeWPFile(body), nil
}

// looksLikeWPFile checks for canonical WordPress markers in the
// content of files we'd otherwise hesitate to delete (.htaccess,
// index.php). Hits the BEGIN WordPress block in .htaccess and
// `wp-blog-header.php` in index.php — both shipped verbatim by
// the official tarball.
func looksLikeWPFile(body []byte) bool {
	s := string(body)
	return strings.Contains(s, "BEGIN WordPress") || strings.Contains(s, "wp-blog-header.php")
}

func (req InstallRequest) validate() error {
	missing := []string{}
	if req.Tenant.Username() == "" {
		missing = append(missing, "tenant")
	}
	if req.HomeDir == "" {
		missing = append(missing, "home_dir")
	} else if !filepath.IsAbs(req.HomeDir) {
		return fmt.Errorf("home_dir must be absolute, got %q", req.HomeDir)
	}
	if req.DocumentRoot == "" {
		missing = append(missing, "document_root")
	}
	if !filepath.IsAbs(req.DocumentRoot) {
		return fmt.Errorf("document_root must be absolute, got %q", req.DocumentRoot)
	}
	if req.Domain == "" {
		missing = append(missing, "domain")
	}
	if req.DBName == "" {
		missing = append(missing, "db_name")
	}
	if req.DBUser == "" {
		missing = append(missing, "db_user")
	}
	if req.AdminUser == "" {
		missing = append(missing, "admin_user")
	}
	if req.AdminEmail == "" {
		missing = append(missing, "admin_email")
	}
	if req.AdminPassword == "" {
		missing = append(missing, "admin_password")
	}
	if len(missing) > 0 {
		return fmt.Errorf("install request missing required fields: %s", strings.Join(missing, ", "))
	}
	// Both wp-cli prompt readers must preserve the supplied password:
	// readline truncates at NUL, and the fallback has a byte limit.
	// Refuse unsupported input before installing files; never echo it.
	if len(req.AdminPassword) > wpAdminPasswordMaxBytes || strings.ContainsAny(req.AdminPassword, "\x00\r\n") || strings.TrimSpace(req.AdminPassword) != req.AdminPassword {
		return errors.New("admin_password must be at most 1024 bytes, one line without NUL or leading or trailing whitespace")
	}
	return nil
}

func (i *WordPressInstaller) fetchTarball(ctx context.Context) error {
	if err := os.MkdirAll(i.CacheDir, 0755); err != nil { // #nosec G301 -- WordPress tarball cache, public artifact
		return fmt.Errorf("mkdir cache dir: %w", err)
	}
	cached := i.cachedTarball()
	// Reuse cached tarball if it's <24h old. wordpress.org doesn't
	// version the URL so this is a best-effort freshness signal.
	if info, err := os.Stat(cached); err == nil && i.Now().Sub(info.ModTime()) < 24*time.Hour {
		return nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, i.TarballURL, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	resp, err := i.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("get tarball: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("get tarball: status %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp(i.CacheDir, "wp-dl-*")
	if err != nil {
		return fmt.Errorf("temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := io.Copy(tmp, resp.Body); err != nil {
		return fmt.Errorf("write tarball: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close tarball: %w", err)
	}
	if err := os.Rename(tmpName, cached); err != nil {
		return fmt.Errorf("rename tarball: %w", err)
	}
	cleanup = false
	return nil
}

// cachedTarball is where fetchTarball keeps the latest WordPress tarball.
// CacheDir is agent-owned, outside every tenant home.
func (i *WordPressInstaller) cachedTarball() string {
	return filepath.Join(i.CacheDir, "wordpress-latest.tar.gz")
}

func (i *WordPressInstaller) writeConfig(docroot *tenantfs.Dir, req InstallRequest) (os.FileInfo, error) {
	salts, err := generateSalts()
	if err != nil {
		return nil, err
	}
	dbHost := req.DBHost
	if dbHost == "" {
		dbHost = "localhost"
	}
	locale := req.AdminLocale
	if locale == "" {
		locale = "en_US"
	}

	cfg := fmt.Sprintf(`<?php
// Generated by phpanel-agent at install time. Hand edits are
// permitted but will be preserved across reinstalls only if
// wp-config.php still exists.
define( 'DB_NAME', %q );
define( 'DB_USER', %q );
define( 'DB_PASSWORD', %q );
define( 'DB_HOST', %q );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );
$table_prefix = 'wp_';

%s

define( 'WP_DEBUG', false );
define( 'WPLANG', %q );

if ( ! defined( 'ABSPATH' ) ) {
    define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
`,
		req.DBName, req.DBUser, req.DBPassword, dbHost, salts, locale,
	)

	// Mode 0640: wp-config.php carries DB creds, so group-readable
	// (tenant + nginx via group membership) but not world-readable.
	// The tenant must own it before it appears. Without that, wp-cli
	// running as the tenant via `sudo -u` can't read the config
	// (root-owned, group=root, mode 0640) and `wp core install` dies
	// with "Strange wp-config.php file" (caught 2026-04-30).
	o := owner{uid: req.TenantUID, gid: req.TenantGID}
	var written os.FileInfo
	err = docroot.ReplaceFile("wp-config.php", tenantfs.ReplaceOptions{
		Exclusive:  true,
		TempPrefix: ".phpanel-install-",
		Perm:       0o640,
		Chown: func(f *os.File) error {
			if chown := o.files(); chown != nil {
				if err := chown(f); err != nil {
					return err
				}
			}
			var statErr error
			written, statErr = f.Stat()
			return statErr
		},
	}, func(w io.Writer) error {
		_, err := io.WriteString(w, cfg)
		return err
	})
	return written, err
}

// generateSalts emits the 8 WordPress salt define()s. WP's own
// /wp-admin/setup-config.php reads from api.wordpress.org/secret-
// key/1.1/salt/ to populate these; we generate equivalently strong
// values locally so the install path doesn't require an extra
// outbound HTTP call.
func generateSalts() (string, error) {
	keys := []string{
		"AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
		"AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT",
	}
	var b strings.Builder
	for _, k := range keys {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("rand: %w", err)
		}
		fmt.Fprintf(&b, "define( '%s', '%s' );\n", k, hex.EncodeToString(buf))
	}
	return b.String(), nil
}

func (i *WordPressInstaller) runCoreInstall(ctx context.Context, req InstallRequest) error {
	// Run wp-cli as the tenant user via `sudo -u <tenant> -- wp ...`
	// so file ownership is correct from the start. wp-cli refuses to
	// run as root unless --allow-root is passed; we go through sudo
	// instead because that also preserves the tenant's environment
	// for any plugin that reads $_SERVER on install.
	siteURL := req.SiteURL
	if siteURL == "" {
		siteURL = "http://" + req.Domain
	}
	args := []string{
		"core", "install",
		"--path=" + req.DocumentRoot,
		"--url=" + siteURL,
		"--title=" + req.SiteTitle,
		"--admin_user=" + req.AdminUser,
		"--admin_email=" + req.AdminEmail,
		// The password is read from stdin: on the command line every
		// local user could read it from /proc and sudo would log it.
		"--prompt=admin_password",
		// Older wp-cli releases log the complete prompted command,
		// including its password, unless quiet mode suppresses WP_CLI::log.
		"--quiet",
		"--skip-email",
	}
	_, err := runWPCLIInput(ctx, req.Tenant, req.DocumentRoot, strings.NewReader(req.AdminPassword+"\n"), args...)
	return err
}

func runWPCLI(ctx context.Context, tenant tenantcmd.Tenant, documentRoot string, args ...string) error {
	_, err := runWPCLIOutput(ctx, tenant, documentRoot, args...)
	return err
}

func runWPCLIOutput(ctx context.Context, tenant tenantcmd.Tenant, documentRoot string, args ...string) ([]byte, error) {
	return runWPCLIInput(ctx, tenant, documentRoot, nil, args...)
}

// runWPCLIInput runs wp-cli as the tenant with sensitive input on stdin;
// nil input means an empty stdin. Output from a credential-bearing command
// is never returned, since wp-cli or tenant PHP may echo or transform it.
func runWPCLIInput(ctx context.Context, tenant tenantcmd.Tenant, documentRoot string, input io.Reader, args ...string) ([]byte, error) {
	wpArgs := append([]string(nil), args...)
	hasPath := false
	for _, arg := range args {
		if strings.HasPrefix(arg, "--path=") {
			hasPath = true
			break
		}
	}
	if !hasPath {
		wpArgs = append(wpArgs, "--path="+documentRoot)
	}
	// wp-cli runs the tenant's plugins and themes, which decide how much
	// it prints; keep a bounded amount of either stream.
	stdout, stderr, err := tenantcmd.RunAsTenant(ctx, tenant, tenantcmd.Spec{
		Timeout:     wordpressWPCLITimeout,
		Stdin:       input,
		StdoutLimit: wpCLIOutputLimit,
		StderrLimit: wpCLIOutputLimit,
	}, "wp", wpArgs...)
	if input != nil {
		if err != nil {
			return nil, fmt.Errorf("wp-cli: %w (output withheld because stdin contains credentials)", err)
		}
		return nil, nil
	}
	if err != nil {
		detail := tenantcmd.ExitOutput(stderr)
		if detail == "" {
			detail = tenantcmd.ExitOutput(stdout)
		}
		return nil, fmt.Errorf("wp-cli: %w (%s)", err, detail)
	}
	return []byte(stdout), nil
}
