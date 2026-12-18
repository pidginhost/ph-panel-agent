package nginx

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
)

const maxErrorPageContentBytes = 64 * 1024

// errorPageStatusCodes is the closed set of statuses a tenant may
// override. Kept in lockstep with the panel's validation so a value
// that slips past one layer is still rejected here.
var errorPageStatusCodes = map[uint32]struct{}{403: {}, 404: {}, 500: {}}

// errorPageData carries one rendered error page into the vhost
// template. FileName is the basename under the per-domain error
// directory (e.g. "404.html").
type errorPageData struct {
	StatusCode uint32
	FileName   string
	TryRelease bool
	Variant    bool // Written and retained alongside the primary file, never a separate error_page route.
}

// errorPageFile is one custom error page: its vhost entry and the HTML the
// web provisioner writes for it.
type errorPageFile struct {
	errorPageData
	body []byte
}

// errorPageDir returns the per-domain directory that holds a tenant's
// custom error HTML. It lives under the agent config tree (next to the
// .auth htpasswd material), not in the tenant document root, so the
// files stay root-owned and out of the browsable webroot.
func (p *Provisioner) errorPageDir(tenant *provisioner.TenantInfo, domain string) (string, error) {
	return confinedErrorPagePath(p.configDir, tenant, errorPageDirName(domain))
}

func (p *Provisioner) errorPageTenantDir(tenant *provisioner.TenantInfo) (string, error) {
	return confinedErrorPagePath(p.configDir, tenant)
}

func confinedErrorPagePath(configDir string, tenant *provisioner.TenantInfo, elems ...string) (string, error) {
	if err := validateErrorPageTenant(tenant); err != nil {
		return "", err
	}
	if strings.TrimSpace(configDir) == "" {
		return "", fmt.Errorf("error page config dir is empty")
	}
	root := filepath.Clean(configDir)
	parts := append([]string{root, ".errorpages", tenant.Username}, elems...)
	path := filepath.Join(parts...)
	if !pathWithin(root, path) {
		return "", fmt.Errorf("error page path escapes config dir")
	}
	return path, nil
}

func validateErrorPageTenant(tenant *provisioner.TenantInfo) error {
	if tenant == nil {
		return fmt.Errorf("error page tenant is nil")
	}
	username := strings.TrimSpace(tenant.Username)
	if username == "" || username != tenant.Username {
		return fmt.Errorf("error page tenant username is invalid")
	}
	if username == "." || username == ".." || strings.ContainsAny(username, "/\\\x00") {
		return fmt.Errorf("error page tenant username is invalid")
	}
	return nil
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

func errorPageDirName(domain string) string {
	normalized := strings.ToLower(strings.TrimSpace(domain))
	sum := sha256.Sum256([]byte(normalized))
	digest := hex.EncodeToString(sum[:])
	stem := safeAuthStem(normalized)
	const maxFileNameLen = 255
	maxStemLen := maxFileNameLen - len(digest) - 1
	if len(stem) > maxStemLen {
		stem = strings.TrimRight(stem[:maxStemLen], "-")
		if stem == "" {
			stem = "domain"
		}
	}
	return stem + "-" + digest
}

// planErrorPages validates a domain's custom error pages and returns their
// per-domain directory under configDir and each page's vhost entry and body,
// sorted by status code, without touching the filesystem. The web
// provisioner writes the pages from this plan and RenderVHostWithDirs
// renders from it, so the web vhost and the SSL provisioner's TLS rewrite
// cannot disagree. The directory is returned even when no page applies.
func planErrorPages(configDir string, tenant *provisioner.TenantInfo, domain provisioner.DomainInfo) (string, []errorPageFile, error) {
	pages, err := prepareErrorPages(domain)
	if err != nil {
		return "", nil, err
	}
	dir, err := confinedErrorPagePath(configDir, tenant, errorPageDirName(domain.Name))
	if err != nil {
		return "", nil, err
	}
	if domain.StaticSite != nil {
		pages, err = staticDefaults(tenant.Branding, domain, pages)
		if err != nil {
			return "", nil, err
		}
	}
	return dir, pages, nil
}

// errorPageEntries returns the vhost entries of planned error pages.
func errorPageEntries(planned []errorPageFile) []errorPageData {
	out := make([]errorPageData, 0, len(planned))
	for _, page := range planned {
		out = append(out, page.errorPageData)
	}
	return out
}

// Stale pages stay until the new vhost is accepted and reloaded, since a
// rejected change can restore a vhost that still references them.
func (p *Provisioner) writeErrorPageFiles(tenant *provisioner.TenantInfo, domain provisioner.DomainInfo) (string, []errorPageData, error) {
	dir, planned, err := planErrorPages(p.configDir, tenant, domain)
	if err != nil {
		return "", nil, err
	}
	if err := rejectSymlinkComponents(p.configDir, dir, false); err != nil {
		return "", nil, err
	}

	if len(planned) == 0 {
		return dir, nil, nil
	}

	// Anything but a real directory at the leaf (a link included) is
	// replaced, never written through.
	info, err := os.Lstat(dir)
	switch {
	case err == nil && !info.IsDir():
		if err := os.RemoveAll(dir); err != nil {
			return "", nil, fmt.Errorf("replace error page dir %s: %w", dir, err)
		}
	case err != nil && !os.IsNotExist(err):
		return "", nil, fmt.Errorf("stat error page dir %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- nginx workers (non-root) must traverse to read error pages
		return "", nil, fmt.Errorf("create error page dir: %w", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { // #nosec G302 -- nginx workers (non-root) must traverse to read error pages
		return "", nil, fmt.Errorf("chmod error page dir: %w", err)
	}
	for _, page := range planned {
		file := filepath.Join(dir, page.FileName)
		// Rename replaces files and links, but cannot replace a directory.
		// Repair that drift explicitly without clearing the other pages or
		// following any links inside the unexpected directory.
		info, err := os.Lstat(file)
		if err != nil && !os.IsNotExist(err) {
			return "", nil, fmt.Errorf("stat error page %s: %w", file, err)
		}
		if err == nil && info.IsDir() {
			if err := os.RemoveAll(file); err != nil {
				return "", nil, fmt.Errorf("replace error page directory %s: %w", file, err)
			}
		}
		// 0644: nginx workers need read access; the content is tenant HTML, not a secret.
		if _, err := writeManagedFileAtomically(file, page.body, 0o644); err != nil {
			return "", nil, fmt.Errorf("write error page %s: %w", file, err)
		}
	}
	return dir, errorPageEntries(planned), nil
}

func prepareErrorPages(domain provisioner.DomainInfo) ([]errorPageFile, error) {
	pages := make([]errorPageFile, 0, len(domain.ErrorPages))
	seen := make(map[uint32]struct{}, len(domain.ErrorPages))
	for _, page := range domain.ErrorPages {
		if _, ok := errorPageStatusCodes[page.StatusCode]; !ok {
			return nil, fmt.Errorf("error page %s: unsupported status code %d", domain.Name, page.StatusCode)
		}
		if _, dup := seen[page.StatusCode]; dup {
			return nil, fmt.Errorf("error page %s: duplicate status code %d", domain.Name, page.StatusCode)
		}
		seen[page.StatusCode] = struct{}{}
		if len(page.Content) > maxErrorPageContentBytes {
			return nil, fmt.Errorf("error page %s: content for status %d exceeds %d bytes", domain.Name, page.StatusCode, maxErrorPageContentBytes)
		}
		if !utf8.ValidString(page.Content) {
			return nil, fmt.Errorf("error page %s: content for status %d is not valid UTF-8", domain.Name, page.StatusCode)
		}
		// Empty content clears the override for that code.
		if strings.TrimSpace(page.Content) == "" {
			continue
		}
		pages = append(pages, errorPageFile{
			errorPageData: errorPageData{
				StatusCode: page.StatusCode,
				FileName:   fmt.Sprintf("%d.html", page.StatusCode),
			},
			body: []byte(page.Content),
		})
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].StatusCode < pages[j].StatusCode })
	return pages, nil
}

func hasRenderableErrorPage(pages []provisioner.ErrorPageInfo) bool {
	for _, page := range pages {
		if strings.TrimSpace(page.Content) != "" {
			return true
		}
	}
	return false
}

// Cleanup follows reload so restored vhosts retain every referenced page.
func (p *Provisioner) cleanupErrorPageFiles(tenant *provisioner.TenantInfo, keep map[string][]errorPageData) error {
	base, err := p.errorPageTenantDir(tenant)
	if err != nil {
		return err
	}
	if err := rejectSymlinkComponents(p.configDir, base, true); err != nil {
		return err
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read error page dir: %w", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(base, entry.Name())
		if pages, ok := keep[path]; ok {
			if err := cleanupErrorPageDir(path, pages); err != nil {
				return err
			}
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove stale error page dir %s: %w", path, err)
		}
	}
	return nil
}

func cleanupErrorPageDir(dir string, pages []errorPageData) error {
	keep := make(map[string]struct{}, len(pages))
	for _, page := range pages {
		keep[page.FileName] = struct{}{}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read error page dir %s: %w", dir, err)
	}
	for _, entry := range entries {
		if _, ok := keep[entry.Name()]; ok {
			continue
		}
		stale := filepath.Join(dir, entry.Name())
		if err := os.RemoveAll(stale); err != nil {
			return fmt.Errorf("remove stale error page %s: %w", stale, err)
		}
	}
	return nil
}

func rejectSymlinkComponents(root, path string, includeLeaf bool) error {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("check error page path: %w", err)
	}
	if rel == "." {
		return nil
	}
	parts := strings.Split(rel, string(filepath.Separator))
	limit := len(parts)
	if !includeLeaf {
		limit--
	}
	current := filepath.Clean(root)
	for i := 0; i < limit; i++ {
		if parts[i] == "" || parts[i] == "." {
			continue
		}
		current = filepath.Join(current, parts[i])
		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("lstat error page path %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("error page path %s uses a symlink", current)
		}
	}
	return nil
}
