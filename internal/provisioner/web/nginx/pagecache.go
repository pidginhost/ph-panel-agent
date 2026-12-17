package nginx

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pidginhost/ph-panel-agent/internal/platform"
	"github.com/pidginhost/ph-panel-agent/internal/provisioner"
	"github.com/pidginhost/ph-panel-agent/internal/tenantfs"
)

// DefaultPageCacheDir holds one nginx page cache directory per tenant. It is
// outside every home and jail: nginx creates and owns each tenant leaf.
const DefaultPageCacheDir = "/var/cache/nginx/phpanel"

// pageCacheKey is the fastcgi_cache_key of every vhost. Purges parse it, so
// its fields are separated by a character no host or method contains.
const pageCacheKey = "$document_root $scheme|$request_method|$host|$request_uri"

// pageCacheHTTPFile holds the bypass rules shared by every cached vhost.
const pageCacheHTTPFile = "phpanel-page-cache.conf"

// pageCacheHTTPConfig marks requests the page cache must neither answer nor
// store: logged-in, commenting, cart and session cookies, admin and API
// paths, shop pages and any query string. The server snapshots the map before
// try_files changes the decoded URI. Include authorization in the map so
// even the value "0" produces a true bypass flag.
const pageCacheHTTPConfig = `# Managed by phpanel-agent. Included in nginx http {} context.
map $http_cookie $ph_cache_cookie {
    default 0;
    "~*(wordpress_logged_in|wordpress_sec_|wp-postpass|comment_author|woocommerce_items_in_cart|woocommerce_cart_hash|wp_woocommerce_session|edd_items_in_cart|edd_cart|PHPSESSID)" 1;
}
map $uri $ph_cache_uri {
    default 0;
    "~*/(wp-login\.php|xmlrpc\.php|wp-cron\.php)" 1;
    "~*/(wp-admin|wp-json|cart|checkout|my-account)(/|$)" 1;
}
map $request_uri $ph_cache_args {
    default 0;
    "~[?]" 1;
}
map "$ph_cache_cookie$ph_cache_uri$ph_cache_args$http_authorization" $ph_cache_skip {
    default 1;
    "000" 0;
}
`

// ErrInvalidPurge marks a purge request naming an unusable domain or URL.
var ErrInvalidPurge = errors.New("invalid page cache purge")

// pageCacheZoneSize is the keys_zone of a tenant: about 8000 cached pages.
const pageCacheZoneSize = "1m"

// WithPageCacheDir overrides DefaultPageCacheDir. Tests point it at a temp dir.
func (p *Provisioner) WithPageCacheDir(dir string) *Provisioner {
	if strings.TrimSpace(dir) != "" {
		p.pageCacheDir = dir
	}
	return p
}

// PageCacheDir is the base of the tenant page cache directories.
func (p *Provisioner) PageCacheDir() string { return p.pageCacheDir }

func pageCacheConfigPath(configDir, username string) string {
	return filepath.Join(confDPath(configDir), "phpanel-pagecache-"+username+".conf")
}

// tenantPageCacheDir returns the tenant's cache directory below base.
func tenantPageCacheDir(base, username string) (string, error) {
	if err := platform.ValidateAccountName(username); err != nil {
		return "", fmt.Errorf("page cache: %w", err)
	}
	return filepath.Join(base, username), nil
}

// The nginx master opens the leaf by name, and the agent removes it as
// root. Neither operation may go through a link or a writable cache base.
func (p *Provisioner) pageCacheBase(create bool) (*tenantfs.Dir, error) {
	base := p.pageCacheDir
	if !filepath.IsAbs(base) || base == "/" || filepath.Clean(base) != base {
		return nil, errors.New("invalid page cache base")
	}
	parentPath := filepath.Dir(base)
	anchor := filepath.Dir(parentPath)
	if create {
		if err := os.MkdirAll(anchor, 0o755); err != nil { // #nosec G301 -- workers must traverse the system cache directory
			return nil, fmt.Errorf("create cache parent: %w", err)
		}
	}
	parent, err := tenantfs.OpenRoot(anchor)
	if err != nil {
		return nil, err
	}
	components := []string{filepath.Base(parentPath), filepath.Base(base)}
	var dir *tenantfs.Dir
	if create {
		dir, err = parent.EnsurePath(0o711, nil, components...)
	} else {
		dir, err = parent.OpenPath(components...)
	}
	if err = errors.Join(err, parent.Close()); err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	info, err := dir.Stat()
	if err == nil && (info.UID != os.Geteuid() || info.Mode.Perm()&0o022 != 0) {
		err = fmt.Errorf("unsafe owner or mode on page cache base %s", base)
	}
	if err == nil && create && info.Mode.Perm() != 0o711 {
		err = dir.Chmod(0o711)
	}
	if err != nil {
		return nil, errors.Join(err, dir.Close())
	}
	return dir, nil
}

func (p *Provisioner) removePageCacheConfig(change *ConfigChange, username string) (bool, error) {
	removed, err := change.Remove(pageCacheConfigPath(p.configDir, username))
	if err != nil {
		return false, fmt.Errorf("remove page cache config: %w", err)
	}
	p.markReloadPending(removed)
	return removed, nil
}

// nginx creates the tenant directory itself, owned by its worker user.
func (p *Provisioner) writeTenantPageCacheConfig(change *ConfigChange, tenant *provisioner.TenantInfo) (changed bool, retErr error) {
	path := pageCacheConfigPath(p.configDir, tenant.Username)
	dir, err := tenantPageCacheDir(p.pageCacheDir, tenant.Username)
	if err != nil {
		return false, err
	}
	base, err := p.pageCacheBase(true)
	if err != nil {
		return false, fmt.Errorf("prepare page cache base: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, base.Close()) }()
	info, err := base.Lstat(tenant.Username)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if err == nil && !info.IsDir() {
		return false, fmt.Errorf("invalid page cache directory %s", dir)
	}
	conf := fmt.Sprintf("# Managed by phpanel-agent. Included in nginx http {} context.\n"+
		"fastcgi_cache_path %s levels=1:2 keys_zone=%s:%s max_size=%d inactive=60m use_temp_path=off;\n",
		dir, provisioner.PageCacheZone(tenant.Username), pageCacheZoneSize, tenant.Limits.PageCacheMaxBytes)
	return change.Write(path, []byte(conf), 0o644)
}

// removeTenantPageCache deletes the tenant's cached pages. Call it only once
// nginx no longer loads a zone for the directory.
func (p *Provisioner) removeTenantPageCache(username string) (retErr error) {
	dir, err := tenantPageCacheDir(p.pageCacheDir, username)
	if err != nil {
		return err
	}
	base, err := p.pageCacheBase(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open page cache base: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, base.Close()) }()
	if err := base.RemoveAll(username); err != nil {
		return fmt.Errorf("remove page cache %s: %w", dir, err)
	}
	return nil
}

// PurgePageCache deletes cached pages of the tenant: every page when
// domains and urls are empty, else the pages of each domain and the names
// below it, and the given URLs. It returns how many entries it deleted.
// nginx answers the next request for a deleted entry from PHP.
func (p *Provisioner) PurgePageCache(ctx context.Context, username string, domains, urls []string) (removed int, retErr error) {
	if err := platform.ValidateUsername(username); err != nil {
		return 0, fmt.Errorf("page cache: %w", err)
	}
	hosts := make([]string, 0, len(domains))
	for _, d := range domains {
		host := strings.TrimSpace(d)
		if err := validateHostname(host); err != nil {
			return 0, fmt.Errorf("%w: domain: %w", ErrInvalidPurge, err)
		}
		hosts = append(hosts, strings.TrimSuffix(strings.ToLower(host), "."))
	}
	keys := make(map[string]bool)
	for _, raw := range urls {
		targets, err := pageCacheURLKeys(raw)
		if err != nil {
			return 0, err
		}
		for _, key := range targets {
			keys[key] = true
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	base, err := p.pageCacheBase(false)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("open page cache base: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, base.Close()) }()
	root, err := base.OpenDir(username)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("open page cache: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()
	// Vary variants have different file names but share the same KEY line.
	// Reuse the read buffer across the walk, including for large keys.
	head := make([]byte, pageCacheEntryHeadLimit)
	err = walkPageCache(ctx, root, func(dir *tenantfs.Dir, name string) error {
		if len(hosts) > 0 || len(keys) > 0 {
			n, err := readPageCacheHead(dir, name, head)
			if err != nil {
				return err
			}
			if !keys[pageCacheEntryKey(head[:n])] && !hostMatches(pageCacheKeyHost(head[:n]), hosts) {
				return nil
			}
		}
		if err := dir.Remove(name); err != nil {
			return err
		}
		removed++
		return nil
	})
	if err != nil {
		return removed, fmt.Errorf("purge page cache: %w", err)
	}
	return removed, nil
}

// Entries can disappear during eviction. Never descend through links, open
// special files, or count an entry removed by another writer.
func walkPageCache(ctx context.Context, dir *tenantfs.Dir, visit func(*tenantfs.Dir, string) error) error {
	names, err := dir.ReadDirNames()
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := dir.Lstat(name)
		if err == nil {
			switch {
			case info.IsDir():
				var child *tenantfs.Dir
				child, err = dir.OpenDir(name)
				if err == nil {
					err = errors.Join(walkPageCache(ctx, child, visit), child.Close())
				}
			case info.IsRegular() && isPageCacheFileName(name):
				err = visit(dir, name)
			}
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// pageCacheURLKeys returns the cache keys a URL can be stored under: both
// schemes and both cached methods, with nginx's lowercase $host.
func pageCacheURLKeys(raw string) ([]string, error) {
	// Never echo input or url.Parse errors: a rejected URL may contain
	// credentials or sensitive query parameters.
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		validateHostname(u.Hostname()) != nil || strings.HasSuffix(u.Host, ":") {
		return nil, fmt.Errorf("%w: expected an http or https URL with a host", ErrInvalidPurge)
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, fmt.Errorf("%w: invalid URL port", ErrInvalidPurge)
		}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	var keys []string
	for _, scheme := range []string{"http", "https"} {
		for _, method := range []string{"GET", "HEAD"} {
			keys = append(keys, scheme+"|"+method+"|"+host+"|"+u.RequestURI())
		}
	}
	return keys, nil
}

func isPageCacheFileName(name string) bool {
	if len(name) != 32 {
		return false
	}
	_, err := hex.DecodeString(name)
	return err == nil && strings.ToLower(name) == name
}

// nginx stores the end offset of the cache key in a 16-bit header field.
const pageCacheEntryHeadLimit = 1 << 16

func readPageCacheHead(dir *tenantfs.Dir, name string, head []byte) (int, error) {
	f, _, err := dir.OpenFile(name)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	// The usual key fits in the first block. Avoid reading response bodies.
	n, err := io.ReadFull(f, head[:4096])
	if err == nil && pageCacheEntryKey(head[:n]) == "" {
		var more int
		more, err = io.ReadFull(f, head[n:])
		n += more
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return 0, fmt.Errorf("read %s: %w", name, err)
	}
	return n, nil
}

func pageCacheEntryKey(head []byte) string {
	_, rest, found := bytes.Cut(head, []byte("\nKEY: "))
	key, _, complete := bytes.Cut(rest, []byte("\n"))
	if !found || !complete {
		return ""
	}
	// ResolveDocumentRoot rejects whitespace. Old entries without the
	// document root prefix must remain purgeable after an upgrade.
	if bytes.HasPrefix(key, []byte("/")) {
		_, key, _ = bytes.Cut(key, []byte(" "))
	}
	return string(key)
}

func pageCacheKeyHost(head []byte) string {
	fields := strings.SplitN(pageCacheEntryKey(head), "|", 4)
	if len(fields) < 4 {
		return ""
	}
	return fields[2]
}

// hostMatches reports whether host is one of the domains or a name below one.
func hostMatches(host string, domains []string) bool {
	if host == "" {
		return false
	}
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
